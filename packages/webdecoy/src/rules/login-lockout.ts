/**
 * Escalating login lockouts, with network aggregation.
 *
 * Your login handler knows whether a password was right; the SDK does not. So
 * this rule is half of a pair: the application reports each failed login with
 * `recordFailure(decision.key)`, and the rule refuses further login attempts
 * from a caller that failed too often.
 *
 * - Five failures in 15 minutes lock the caller out for 10 minutes, then an
 *   hour, then a day. The ladder resets after a quiet day, counted from when
 *   the last lockout ended.
 * - Failures are also counted for the caller's network (/24 for IPv4, /64 for
 *   IPv6). A network is locked at four times the per-caller limit, and only
 *   when at least three different addresses failed, so one person behind an
 *   office or carrier NAT cannot lock out everyone sharing it.
 * - A successful login clears the caller's failure count, not its ladder.
 *
 * The caller is the decision's characteristic key, the same key `rateLimit()`
 * uses, which is the client IP unless you configured `characteristics`.
 * Network aggregation applies only when the key is an IP address.
 *
 * The refusal is a THROTTLE by default: a 429 with `Retry-After` set to when
 * the lockout ends. The same values as the WebDecoy WordPress plugin.
 *
 * STATE
 *
 * In memory by default, which is right for one process and wrong for two: each
 * replica would count its own failures. Pass a shared `store` (any key-value
 * store with expiry, such as Redis) when you run more than one.
 */

import { stripTrailingSlashes } from '../path-utils';
import { networkOf } from '../client-ip';
import type { Rule, RuleContext, RuleResult } from './types';

/** A key-value store with expiry. Methods may be synchronous or async. */
export interface LockoutStore {
  get(key: string): unknown | Promise<unknown>;
  set(key: string, value: unknown, ttlSeconds: number): void | Promise<void>;
  delete(key: string): void | Promise<void>;
}

/** In-memory {@link LockoutStore}, bounded so a flood of keys cannot grow it without limit. */
export class MemoryLockoutStore implements LockoutStore {
  private readonly entries = new Map<string, { value: unknown; expires: number }>();

  constructor(
    private readonly maxEntries = 50_000,
    private readonly now: () => number = Date.now
  ) {}

  get(key: string): unknown {
    const entry = this.entries.get(key);
    if (!entry) return undefined;
    if (entry.expires <= this.now()) {
      this.entries.delete(key);
      return undefined;
    }
    return entry.value;
  }

  set(key: string, value: unknown, ttlSeconds: number): void {
    this.entries.delete(key);
    this.entries.set(key, { value, expires: this.now() + Math.max(1, ttlSeconds) * 1000 });
    while (this.entries.size > this.maxEntries) {
      const oldest = this.entries.keys().next().value as string;
      this.entries.delete(oldest);
    }
  }

  delete(key: string): void {
    this.entries.delete(key);
  }
}

export interface LoginLockoutConfig {
  /**
   * Login endpoints. A request is refused only when its path is one of these,
   * or below one (`/api/auth` covers `/api/auth/callback/credentials`).
   * Omit to refuse every request this rule sees from a locked caller.
   */
  paths?: string[];
  /** Methods refused while locked. Viewing the login page stays possible. @default ['POST'] */
  methods?: string[];
  /** Failures allowed within `windowSeconds` before a lockout. @default 5 */
  maxFailures?: number;
  /** @default 900 (15 minutes) */
  windowSeconds?: number;
  /** Lockout lengths for the first, second and later lockouts. @default [600, 3600, 86400] */
  durations?: number[];
  /** The ladder resets after this long without a lockout. @default 86400 */
  decaySeconds?: number;
  /** Aggregate failures by /24 or /64 network. @default true */
  network?: boolean;
  /** Shared state for more than one process. @default in memory */
  store?: LockoutStore;
  /** @default 'THROTTLE' (429 with Retry-After) */
  action?: 'DENY' | 'THROTTLE';
  /** Record what would be refused, refuse nothing. */
  dryRun?: boolean;
  /** Clock, in milliseconds. For tests. */
  now?: () => number;
}

export interface LockoutState {
  locked: boolean;
  /** `'caller'` or `'network'`, when locked. */
  scope?: 'caller' | 'network';
  /** The caller key or network that is locked. */
  key?: string;
  /** When the lockout ends, in Unix milliseconds. */
  until?: number;
  /** Which lockout this is on the ladder, 1-based. */
  offense?: number;
}

const NETWORK_MIN_ADDRESSES = 3;
const NETWORK_MULTIPLIER = 4;
const MAX_TRACKED = 50;
const PREPARED = 'login-lockout';

interface Failures {
  first: number;
  n: number;
  ips: string[];
}

interface Offense {
  count: number;
  last: number;
}

export class LoginLockoutRule implements Rule {
  readonly name = 'login-lockout';
  private readonly paths: readonly string[] | null;
  private readonly methods: ReadonlySet<string>;
  private readonly maxFailures: number;
  private readonly windowMs: number;
  private readonly durations: readonly number[];
  private readonly decayMs: number;
  private readonly network: boolean;
  private readonly store: LockoutStore;
  private readonly sync: MemoryLockoutStore | null;
  private readonly action: 'DENY' | 'THROTTLE';
  private readonly dryRun: boolean;
  private readonly now: () => number;

  constructor(config: LoginLockoutConfig = {}) {
    this.paths = config.paths ? config.paths.map((p) => stripTrailingSlashes(p) || '/') : null;
    this.methods = new Set((config.methods ?? ['POST']).map((m) => m.toUpperCase()));
    this.maxFailures = Math.max(1, Math.floor(config.maxFailures ?? 5));
    this.windowMs = Math.max(1, config.windowSeconds ?? 900) * 1000;
    const durations = (config.durations ?? [600, 3600, 86400]).filter((d) => d > 0);
    this.durations = durations.length ? durations : [600];
    this.decayMs = Math.max(0, config.decaySeconds ?? 86400) * 1000;
    this.network = config.network ?? true;
    this.now = config.now ?? Date.now;
    this.store = config.store ?? new MemoryLockoutStore(50_000, this.now);
    this.sync = this.store instanceof MemoryLockoutStore ? this.store : null;
    this.action = config.action ?? 'THROTTLE';
    this.dryRun = config.dryRun ?? false;
  }

  /** Whether this request is one the rule would refuse from a locked caller. */
  applies(context: Pick<RuleContext, 'path' | 'method'>): boolean {
    if (!this.methods.has((context.method ?? '').toUpperCase())) return false;
    if (!this.paths) return true;
    const path = stripTrailingSlashes((context.path ?? '').split('?')[0]) || '/';
    return this.paths.some((p) => path === p || path.startsWith(p === '/' ? '/' : p + '/'));
  }

  async prepare(context: RuleContext): Promise<void> {
    if (this.sync || !this.applies(context)) return;
    const state = await this.lockState(callerKey(context));
    context.prepared = { ...(context.prepared ?? {}), [PREPARED]: state };
  }

  evaluate(context: RuleContext): RuleResult {
    if (!this.applies(context)) return { action: 'ALLOW', rule: this.name };
    const state = this.sync
      ? this.lockStateSync(callerKey(context))
      : (context.prepared?.[PREPARED] as LockoutState | undefined);
    if (!state?.locked || state.until === undefined) return { action: 'ALLOW', rule: this.name };
    const retryAfter = Math.max(1, Math.ceil((state.until - this.now()) / 1000));
    return {
      action: this.dryRun ? 'ALLOW' : this.action,
      rule: this.name,
      reason:
        state.scope === 'network'
          ? 'Too many failed logins from this network'
          : 'Too many failed logins',
      metadata: { scope: state.scope, retryAfter, until: state.until, dryRun: this.dryRun },
    };
  }

  /**
   * Record a failed login for a caller: pass `decision.key`. Returns the
   * lockout it caused, if any.
   */
  async recordFailure(key: string | undefined): Promise<LockoutState> {
    if (!key) return { locked: false };
    const now = this.now();
    const own = await this.bumpFailures(`ip:${key}`, key, now);
    if (own.n >= this.maxFailures) return this.lock('caller', key, now);

    const net = this.network ? networkOf(key) : null;
    if (net) {
      const failures = await this.bumpFailures(`net:${net}`, key, now);
      if (
        failures.n >= this.maxFailures * NETWORK_MULTIPLIER &&
        failures.ips.length >= NETWORK_MIN_ADDRESSES
      ) {
        return this.lock('network', net, now);
      }
    }
    return { locked: false };
  }

  /** A successful login clears the caller's failure count, not its ladder. */
  async recordSuccess(key: string | undefined): Promise<void> {
    if (key) await this.store.delete(k('fail', `ip:${key}`));
  }

  /** Lift every lockout and count for a caller and its network. */
  async unlock(key: string): Promise<void> {
    const net = networkOf(key);
    const keys = [k('fail', `ip:${key}`), k('lock', key), k('off', key)];
    if (net) keys.push(k('fail', `net:${net}`), k('lock', net), k('off', net));
    for (const each of keys) await this.store.delete(each);
  }

  /** Whether a caller is locked out now, and until when. */
  async lockState(key: string): Promise<LockoutState> {
    for (const [scope, id] of this.scopes(key)) {
      const until = Number(await this.store.get(k('lock', id)));
      if (until > this.now()) return { locked: true, scope, key: id, until };
    }
    return { locked: false };
  }

  private lockStateSync(key: string): LockoutState {
    for (const [scope, id] of this.scopes(key)) {
      const until = Number(this.sync!.get(k('lock', id)));
      if (until > this.now()) return { locked: true, scope, key: id, until };
    }
    return { locked: false };
  }

  private scopes(key: string): ['caller' | 'network', string][] {
    const out: ['caller' | 'network', string][] = [['caller', key]];
    const net = this.network ? networkOf(key) : null;
    if (net) out.push(['network', net]);
    return out;
  }

  private async bumpFailures(id: string, ip: string, now: number): Promise<Failures> {
    const key = k('fail', id);
    let state = (await this.store.get(key)) as Failures | undefined;
    if (!state || typeof state !== 'object' || now - state.first > this.windowMs) {
      state = { first: now, n: 0, ips: [] };
    }
    const ips = state.ips.filter((each) => each !== ip);
    ips.push(ip);
    const next: Failures = { first: state.first, n: state.n + 1, ips: ips.slice(-MAX_TRACKED) };
    await this.store.set(key, next, Math.ceil(this.windowMs / 1000));
    return next;
  }

  private async lock(scope: 'caller' | 'network', id: string, now: number): Promise<LockoutState> {
    const offenseKey = k('off', id);
    const previous = (await this.store.get(offenseKey)) as Offense | undefined;
    const count =
      (previous && typeof previous === 'object' && now - previous.last <= this.decayMs
        ? previous.count
        : 0) + 1;
    const seconds = this.durations[Math.min(count, this.durations.length) - 1];
    const until = now + seconds * 1000;
    await this.store.set(k('lock', id), until, seconds);
    // The quiet period counts from when this lockout ends.
    await this.store.set(
      offenseKey,
      { count, last: until },
      seconds + Math.ceil(this.decayMs / 1000)
    );
    // A fresh set of failures is needed for the next lockout.
    await this.store.delete(k('fail', `${scope === 'caller' ? 'ip' : 'net'}:${id}`));
    return { locked: true, scope, key: id, until, offense: count };
  }
}

function callerKey(context: RuleContext): string {
  return context.key ?? context.ip;
}

function k(kind: string, id: string): string {
  return `webdecoy:lockout:${kind}:${id}`;
}

/**
 * Escalating login lockouts. Add the returned rule to `rules`, and report each
 * failed login from your handler.
 *
 * @example
 * ```typescript
 * import { WebDecoy, loginLockout } from '@webdecoy/node';
 *
 * const lockout = loginLockout({ paths: ['/login'] });
 * const sdk = new WebDecoy({ rules: [lockout] });
 *
 * app.post('/login', async (req, res) => {
 *   const ok = await checkPassword(req.body);
 *   // The Express middleware puts the decision on req.webdecoyDecision.
 *   const key = req.webdecoyDecision?.key;
 *   if (ok) await lockout.recordSuccess(key);
 *   else await lockout.recordFailure(key);
 * });
 * ```
 */
export function loginLockout(config: LoginLockoutConfig = {}): LoginLockoutRule {
  return new LoginLockoutRule(config);
}
