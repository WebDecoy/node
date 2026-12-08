/**
 * Personal Agent Protocol (Poppy 1.0) verification.
 *
 * A Poppy agent (Meta's Muse today) sends a `Poppy-Session` JWT on each
 * request, signed with a short-lived P-256 key. That key is authorized by a
 * delegation JWT (in the session's `poppy_dlg` header) signed with one of the
 * agent's published keys. A verified session proves which agent sent the
 * request and that it acts for a user. It never identifies the user: `sub` is
 * a per-site pseudonym this module never returns.
 *
 * Spec: https://personalagentprotocol.org/docs/1.0/spec (sections 5.2, 5.3).
 *
 * The same verification runs in WebDecoy's ingest service and edge
 * validators, and every implementation replays the same vectors
 * (poppy-vectors.json).
 *
 * Not checked: `aud` (the business's OAuth issuer, which middleware cannot
 * know; htu and iat already bind a session to this URL and this minute) and
 * `jti` reuse (optional in the spec).
 */

export interface PoppyJWK {
  kty: string;
  crv?: string;
  x?: string;
  y?: string;
  n?: string;
  e?: string;
  kid?: string;
  alg?: string;
  d?: string;
}

export interface PoppyAgent {
  client_id: string;
  name: string;
  category: string; // ai_crawlers | search_engines | monitoring
  keys: PoppyJWK[];
}

export type PoppyResult =
  | {
      status: 'verified';
      name: string;
      category: string;
      client_id: string;
      operator: string;
      keyid: string;
      delegated: true;
    }
  /** Names a trusted agent and fails a check: forgery evidence. */
  | { status: 'invalid'; client_id: string; operator: string; reason: string }
  /** Cannot be judged: an untrusted agent, a key we do not hold, or a header
   *  that does not parse far enough to name anyone. Unproven, not forged. */
  | { status: 'unknown_key'; reason: string }
  | { status: 'none' };

const SESSION_TYP = 'poppy-session+jwt';
const DELEGATION_TYP = 'poppy-delegation+jwt';
const MAX_DELEGATION_SECONDS = 24 * 60 * 60;
const IAT_MAX_AGE = 60;
const CLOCK_SKEW = 30;
const MAX_HEADER_BYTES = 16 * 1024;

interface Jws {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signingInput: string;
  sig: Uint8Array<ArrayBuffer>;
}

/** Verify the request's Poppy-Session against the delivered agents. */
export async function verifyPoppy(
  request: Request,
  agents: PoppyAgent[] | undefined | null,
  nowSeconds: number = Date.now() / 1000
): Promise<PoppyResult> {
  return verifyPoppyParts(
    {
      method: request.method,
      url: request.url,
      session: request.headers.get('poppy-session') ?? '',
      authorization: request.headers.get('authorization') ?? '',
    },
    agents,
    nowSeconds
  );
}

/** The request-independent core, exported for the shared vectors. */
export async function verifyPoppyParts(
  req: { method: string; url: string; session: string; authorization?: string },
  agents: PoppyAgent[] | undefined | null,
  now: number
): Promise<PoppyResult> {
  const session = req.session.trim();
  if (!session) return { status: 'none' };
  if (session.length > MAX_HEADER_BYTES) return { status: 'unknown_key', reason: 'session header too large' };

  const sess = parseJws(session);
  if (!sess) return { status: 'unknown_key', reason: 'session: not a compact JWS' };
  const iss = sess.payload.iss;
  if (typeof iss !== 'string' || !iss) return { status: 'unknown_key', reason: 'session: no iss' };

  const agent = (agents ?? []).find((a) => a.client_id === iss);
  if (!agent) return { status: 'unknown_key', reason: 'untrusted agent' };
  const operator = operatorOf(agent.client_id);
  const invalid = (reason: string): PoppyResult => ({ status: 'invalid', client_id: agent.client_id, operator, reason });

  // ---- Session header ----
  const sh = sess.header;
  if (sh.typ !== SESSION_TYP) return invalid('session typ');
  if (sh.alg !== 'ES256') return invalid('session alg');
  if (typeof sh.poppy_dlg !== 'string' || !sh.poppy_dlg) return invalid('session has no poppy_dlg');

  // ---- Delegation ----
  const dlg = parseJws(sh.poppy_dlg);
  if (!dlg) return invalid('delegation: not a compact JWS');
  const dh = dlg.header;
  if (dh.typ !== DELEGATION_TYP) return invalid('delegation typ');
  if (dh.alg !== 'ES256' && dh.alg !== 'PS384') return invalid('delegation alg');
  const signer = typeof dh.kid === 'string' && dh.kid ? agent.keys.find((k) => k.kid === dh.kid) : undefined;
  if (!signer) return { status: 'unknown_key', reason: 'unknown delegation kid' };
  if (signer.alg && signer.alg !== dh.alg) return invalid('delegation alg does not match key');
  if (!(await verifyJws(dlg, dh.alg, signer))) return invalid('delegation signature');

  const dc = dlg.payload;
  if (dc.iss !== iss) return invalid('delegation iss does not match session iss');
  if (typeof dc.iat !== 'number' || typeof dc.exp !== 'number') return invalid('delegation missing iat or exp');
  const dIat = Math.trunc(dc.iat);
  const dExp = Math.trunc(dc.exp);
  if (dExp <= dIat) return invalid('delegation exp is not after iat');
  if (dExp - dIat > MAX_DELEGATION_SECONDS) return invalid('delegation lifetime exceeds 24h');
  if (now > dExp + CLOCK_SKEW) return invalid('delegation expired');
  if (dIat > now + CLOCK_SKEW) return invalid('delegation iat in the future');
  const cnf = (dc.cnf as { jwk?: PoppyJWK } | undefined)?.jwk;
  if (!cnf || typeof cnf !== 'object') return invalid('delegation has no cnf.jwk');
  if (cnf.d !== undefined && cnf.d !== '') return invalid('cnf.jwk contains private key material');
  if (cnf.kty !== 'EC' || cnf.crv !== 'P-256') return invalid('cnf.jwk is not an EC P-256 key');

  // ---- Session signature, by the delegated key ----
  const tp = await thumbprint(cnf);
  if (!tp || sh.kid !== tp) return invalid('session kid is not the delegated key thumbprint');
  if (!(await verifyJws(sess, 'ES256', cnf))) return invalid('session signature');

  // ---- Session claims, bound to this request ----
  const sc = sess.payload;
  if (!nonEmpty(sc.sid) || !nonEmpty(sc.sub) || !nonEmpty(sc.jti)) return invalid('session missing sid, sub or jti');
  if (sc.htm !== req.method) return invalid('htm does not match method');
  const want = normalizeHtu(req.url);
  const got = typeof sc.htu === 'string' ? normalizeHtu(sc.htu) : null;
  if (!want || !got || got !== want) return invalid('htu does not match request');
  if (typeof sc.iat !== 'number') return invalid('session missing iat');
  const sIat = Math.trunc(sc.iat);
  if (sIat > now + CLOCK_SKEW) return invalid('session iat in the future');
  if (now - sIat > IAT_MAX_AGE + CLOCK_SKEW) return invalid('session iat too old');
  if (sIat > dExp + CLOCK_SKEW) return invalid('session signed after its delegation expired');

  // ath binds the access token. A present Authorization with no ath may be the
  // site's own credential, so that alone is not a failure.
  const token = accessToken(req.authorization ?? '');
  if (sc.ath !== undefined && sc.ath !== '') {
    if (!token) return invalid('ath present without an access token');
    const sum = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token)));
    if (sc.ath !== b64urlEncode(sum)) return invalid('ath does not match the access token');
  }

  return {
    status: 'verified',
    name: agent.name,
    category: agent.category,
    client_id: agent.client_id,
    operator,
    keyid: dh.kid as string,
    delegated: true,
  };
}

function nonEmpty(v: unknown): boolean {
  return typeof v === 'string' && v.length > 0;
}

function operatorOf(clientId: string): string {
  try {
    return new URL(clientId).hostname.toLowerCase();
  } catch {
    return '';
  }
}

function parseJws(s: string): Jws | null {
  const parts = s.split('.');
  if (parts.length !== 3) return null;
  try {
    const header = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[0])));
    const payload = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1])));
    if (!isObject(header) || !isObject(payload)) return null;
    return { header, payload, signingInput: `${parts[0]}.${parts[1]}`, sig: b64urlDecode(parts[2]) };
  } catch {
    return null;
  }
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

async function verifyJws(t: Jws, alg: unknown, key: PoppyJWK): Promise<boolean> {
  const data = new TextEncoder().encode(t.signingInput);
  try {
    if (alg === 'ES256') {
      if (key.kty !== 'EC' || key.crv !== 'P-256' || t.sig.length !== 64) return false;
      const pub = await crypto.subtle.importKey(
        'jwk',
        { kty: 'EC', crv: 'P-256', x: key.x, y: key.y, ext: true },
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['verify']
      );
      return await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pub, t.sig, data);
    }
    if (alg === 'PS384') {
      if (key.kty !== 'RSA' || !key.n || !key.e) return false;
      const bits = b64urlDecode(key.n).length * 8;
      if (bits < 2048 || bits > 4096) return false;
      const pub = await crypto.subtle.importKey(
        'jwk',
        { kty: 'RSA', n: key.n, e: key.e, alg: 'PS384', ext: true },
        { name: 'RSA-PSS', hash: 'SHA-384' },
        false,
        ['verify']
      );
      return await crypto.subtle.verify({ name: 'RSA-PSS', saltLength: 48 }, pub, t.sig, data);
    }
  } catch {
    return false;
  }
  return false;
}

/** RFC 7638 SHA-256 thumbprint of an EC or RSA public key, base64url. */
export async function thumbprint(k: PoppyJWK): Promise<string | null> {
  let canon: string;
  if (k.kty === 'EC' && k.crv && k.x && k.y) {
    canon = `{"crv":${JSON.stringify(k.crv)},"kty":"EC","x":${JSON.stringify(k.x)},"y":${JSON.stringify(k.y)}}`;
  } else if (k.kty === 'RSA' && k.n && k.e) {
    canon = `{"e":${JSON.stringify(k.e)},"kty":"RSA","n":${JSON.stringify(k.n)}}`;
  } else {
    return null;
  }
  const sum = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canon)));
  return b64urlEncode(sum);
}

/** RFC 9449 §4.3 form: lowercase scheme and host, no default port, empty path
 *  as "/", no query or fragment. Percent-encoding compared as sent. */
export function normalizeHtu(raw: string): string | null {
  const s = raw.trim();
  const m = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/?#]*)([^?#]*)/.exec(s);
  if (!m) return null;
  const scheme = m[1].toLowerCase();
  if (scheme !== 'https' && scheme !== 'http') return null;
  let authority = m[2];
  const at = authority.lastIndexOf('@');
  if (at >= 0) authority = authority.slice(at + 1);
  let host = authority;
  let port = '';
  const pm = /^(.*):(\d*)$/.exec(authority);
  if (pm && !authority.endsWith(']')) {
    host = pm[1];
    port = pm[2];
  }
  host = host.toLowerCase();
  if (!host) return null;
  if ((scheme === 'https' && port === '443') || (scheme === 'http' && port === '80')) port = '';
  const path = m[3] === '' ? '/' : m[3];
  return `${scheme}://${host}${port ? `:${port}` : ''}${path}`;
}

function accessToken(authz: string): string {
  const s = authz.trim();
  const sp = s.indexOf(' ');
  if (sp < 0) return '';
  const scheme = s.slice(0, sp).toLowerCase();
  if (scheme !== 'bearer' && scheme !== 'dpop') return '';
  return s.slice(sp + 1).trim();
}

function b64urlDecode(s: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('bad base64url');
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64urlEncode(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** A curated Poppy agent, identified by its client_id (agent metadata URL). */
export interface PoppyAgentSource {
  /** e.g. `https://muse.ai/poppy/agent.json`. */
  clientId: string;
  name: string;
  category: string;
}

/**
 * The default curated Poppy agents. Meta's Muse is the only agent with a
 * published client_id as of December 2026.
 */
export const DEFAULT_POPPY_AGENTS: PoppyAgentSource[] = [
  { clientId: 'https://muse.ai/poppy/agent.json', name: 'Meta Muse', category: 'ai_crawlers' },
];

const POPPY_COLD_RETRY_MS = 30_000;
const POPPY_UNKNOWN_KID_RETRY_MS = 5 * 60_000;
const MAX_DOC_BYTES = 64 * 1024;

/**
 * Fetches the curated agents' keys: the metadata at client_id (redirects
 * refused, client_id must echo its own URL), then the JWKS at its jwks_uri
 * (https, same host). Only the configured client_ids are ever fetched; the
 * client_id a request names never chooses a fetch target.
 *
 * Stale-while-revalidate like the Web Bot Auth directory cache: a populated
 * cache never blocks on the network; a cold one blocks once.
 */
export class PoppyKeyCache {
  private agents: PoppyAgent[] = [];
  private refreshedAt = 0;
  private nextRetryAt = 0;
  private inflight: Promise<void> | null = null;

  constructor(
    private readonly opts: {
      sources: PoppyAgentSource[];
      cacheTtlMs: number;
      fetchTimeoutMs: number;
      fetchImpl: typeof fetch;
      debug: boolean;
    },
  ) {}

  /** Current agents, refreshing as needed. */
  async current(): Promise<PoppyAgent[]> {
    const now = Date.now();
    if (this.agents.length > 0) {
      if (now - this.refreshedAt > this.opts.cacheTtlMs) void this.refresh();
      return this.agents;
    }
    if (now < this.nextRetryAt) return this.agents;
    await this.refresh();
    return this.agents;
  }

  /** A trusted agent signed with a kid we do not hold: maybe a rotation. */
  noteUnknownKid(): void {
    if (Date.now() - this.refreshedAt > POPPY_UNKNOWN_KID_RETRY_MS) void this.refresh();
  }

  prime(): void {
    if (this.agents.length === 0 && Date.now() >= this.nextRetryAt) void this.refresh();
  }

  refresh(): Promise<void> {
    if (this.inflight) return this.inflight;
    this.inflight = this.doRefresh().finally(() => {
      this.inflight = null;
    });
    return this.inflight;
  }

  private async doRefresh(): Promise<void> {
    const results = await Promise.all(this.opts.sources.map((s) => this.fetchAgent(s)));
    const next: PoppyAgent[] = [];
    let fetchedAny = false;
    this.opts.sources.forEach((src, i) => {
      const fresh = results[i];
      if (fresh) {
        fetchedAny = true;
        next.push(fresh);
      } else {
        // Keep last-known-good keys for a source that failed this time.
        const old = this.agents.find((a) => a.client_id === src.clientId);
        if (old) next.push(old);
      }
    });
    this.agents = next;
    if (fetchedAny) {
      this.refreshedAt = Date.now();
      this.nextRetryAt = 0;
    } else {
      this.nextRetryAt = Date.now() + POPPY_COLD_RETRY_MS;
    }
  }

  private async fetchAgent(src: PoppyAgentSource): Promise<PoppyAgent | null> {
    try {
      const meta = (await this.getJson(src.clientId)) as { client_id?: unknown; jwks_uri?: unknown } | null;
      if (!meta || meta.client_id !== src.clientId || typeof meta.jwks_uri !== 'string') {
        this.debug(`${src.name}: metadata client_id does not match`);
        return null;
      }
      const cu = new URL(src.clientId);
      const ju = new URL(meta.jwks_uri);
      if (ju.protocol !== 'https:' || ju.hostname.toLowerCase() !== cu.hostname.toLowerCase()) {
        this.debug(`${src.name}: jwks_uri is not https on ${cu.hostname}`);
        return null;
      }
      const set = (await this.getJson(meta.jwks_uri)) as { keys?: PoppyJWK[] } | null;
      const keys: PoppyJWK[] = [];
      for (const k of set?.keys ?? []) {
        if (!k || typeof k.kid !== 'string' || !k.kid || k.d !== undefined) continue;
        if ((k as { use?: string }).use !== undefined && (k as { use?: string }).use !== 'sig') continue;
        const ec = k.kty === 'EC' && k.crv === 'P-256' && (!k.alg || k.alg === 'ES256');
        const rsa = k.kty === 'RSA' && (!k.alg || k.alg === 'PS384');
        if (!ec && !rsa) continue;
        keys.push({ kty: k.kty, crv: k.crv, x: k.x, y: k.y, n: k.n, e: k.e, kid: k.kid, alg: k.alg });
      }
      if (keys.length === 0) {
        this.debug(`${src.name}: no usable keys`);
        return null;
      }
      this.debug(`${src.name}: ${keys.length} key(s)`);
      return { client_id: src.clientId, name: src.name, category: src.category, keys };
    } catch (err) {
      this.debug(`${src.name}: fetch failed: ${(err as Error).message}`);
      return null;
    }
  }

  private async getJson(url: string): Promise<unknown> {
    if (!url.startsWith('https://')) throw new Error('not https');
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.opts.fetchTimeoutMs);
    try {
      const res = await this.opts.fetchImpl(url, {
        signal: controller.signal,
        headers: { Accept: 'application/json' },
        // The spec fetches client_id without following redirects.
        redirect: 'error',
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const text = await res.text();
      if (text.length > MAX_DOC_BYTES) throw new Error('document too large');
      return JSON.parse(text);
    } finally {
      clearTimeout(timer);
    }
  }

  private debug(msg: string): void {
    if (this.opts.debug) console.log(`[WebDecoy][poppy] ${msg}`);
  }
}
