import { loginLockout, MemoryLockoutStore, type LockoutStore } from './login-lockout';
import { networkOf } from '../client-ip';
import { createTestHarness, get, post } from '../testing';
import type { RuleContext } from './types';

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;

function clock(start = 1_800_000_000_000) {
  let t = start;
  return { now: () => t, advance: (ms: number) => (t += ms) };
}

const ctx = (ip: string, path = '/login', method = 'POST', key?: string): RuleContext => ({
  ip,
  key: key ?? ip,
  path,
  method,
  headers: {},
  timestamp: 0,
});

async function fail(lockout: ReturnType<typeof loginLockout>, key: string, times: number) {
  let last = { locked: false } as Awaited<ReturnType<typeof lockout.recordFailure>>;
  for (let i = 0; i < times; i++) last = await lockout.recordFailure(key);
  return last;
}

describe('networkOf', () => {
  it.each([
    ['203.0.113.77', '203.0.113.0/24'],
    ['::ffff:203.0.113.77', '203.0.113.0/24'],
    ['2001:db8:1:2:3:4:5:6', '2001:db8:1:2::/64'],
    ['2001:db8::1', '2001:db8:0:0::/64'],
    ['user:42', null],
    ['', null],
  ])('%s -> %s', (ip, net) => expect(networkOf(ip)).toBe(net));
});

describe('loginLockout: one caller', () => {
  it('locks after five failures for 10 minutes, then an hour, then a day', async () => {
    const c = clock();
    const lockout = loginLockout({ paths: ['/login'], now: c.now });
    expect((await fail(lockout, '198.51.100.7', 4)).locked).toBe(false);
    expect(lockout.evaluate(ctx('198.51.100.7')).action).toBe('ALLOW');

    const first = await lockout.recordFailure('198.51.100.7');
    expect(first).toMatchObject({
      locked: true,
      scope: 'caller',
      offense: 1,
      until: c.now() + 10 * MIN,
    });
    const refused = lockout.evaluate(ctx('198.51.100.7'));
    expect(refused).toMatchObject({
      action: 'THROTTLE',
      rule: 'login-lockout',
      reason: 'Too many failed logins',
    });
    expect(refused.metadata?.retryAfter).toBe(600);

    c.advance(10 * MIN + 1);
    expect(lockout.evaluate(ctx('198.51.100.7')).action).toBe('ALLOW');
    expect((await fail(lockout, '198.51.100.7', 5)).until).toBe(c.now() + HOUR);
    c.advance(HOUR + 1);
    expect((await fail(lockout, '198.51.100.7', 5)).until).toBe(c.now() + DAY);
    c.advance(DAY + 1);
    expect((await fail(lockout, '198.51.100.7', 5)).until).toBe(c.now() + DAY);
  });

  it('the ladder resets after a quiet day counted from when the lockout ended', async () => {
    const c = clock();
    const lockout = loginLockout({ now: c.now });
    await fail(lockout, '198.51.100.8', 5);
    c.advance(10 * MIN + DAY - MIN);
    expect((await fail(lockout, '198.51.100.8', 5)).offense).toBe(2);
    c.advance(HOUR + DAY + MIN);
    expect((await fail(lockout, '198.51.100.8', 5)).offense).toBe(1);
  });

  it('failures outside the window do not add up', async () => {
    const c = clock();
    const lockout = loginLockout({ now: c.now });
    await fail(lockout, '198.51.100.9', 4);
    c.advance(16 * MIN);
    expect((await fail(lockout, '198.51.100.9', 4)).locked).toBe(false);
  });

  it('a successful login clears the count, unlock clears everything', async () => {
    const c = clock();
    const lockout = loginLockout({ now: c.now });
    await fail(lockout, '198.51.100.10', 4);
    await lockout.recordSuccess('198.51.100.10');
    await fail(lockout, '198.51.100.10', 4);
    expect(lockout.evaluate(ctx('198.51.100.10')).action).toBe('ALLOW');
    await lockout.recordFailure('198.51.100.10');
    expect(lockout.evaluate(ctx('198.51.100.10')).action).toBe('THROTTLE');
    await lockout.unlock('198.51.100.10');
    expect(lockout.evaluate(ctx('198.51.100.10')).action).toBe('ALLOW');
    expect((await fail(lockout, '198.51.100.10', 5)).offense).toBe(1);
  });

  it('refuses only login attempts: configured paths, POST by default', async () => {
    const lockout = loginLockout({ paths: ['/login', '/api/auth/'] });
    await fail(lockout, '198.51.100.11', 5);
    expect(lockout.evaluate(ctx('198.51.100.11', '/login')).action).toBe('THROTTLE');
    expect(lockout.evaluate(ctx('198.51.100.11', '/login/')).action).toBe('THROTTLE');
    expect(lockout.evaluate(ctx('198.51.100.11', '/api/auth/callback/credentials')).action).toBe(
      'THROTTLE'
    );
    expect(lockout.evaluate(ctx('198.51.100.11', '/login', 'GET')).action).toBe('ALLOW');
    expect(lockout.evaluate(ctx('198.51.100.11', '/loginx')).action).toBe('ALLOW');
    expect(lockout.evaluate(ctx('198.51.100.11', '/shop')).action).toBe('ALLOW');
    expect(lockout.evaluate(ctx('198.51.100.12', '/login')).action).toBe('ALLOW');
  });

  it('dryRun and DENY', async () => {
    const dry = loginLockout({ dryRun: true });
    await fail(dry, '198.51.100.13', 5);
    expect(dry.evaluate(ctx('198.51.100.13'))).toMatchObject({
      action: 'ALLOW',
      metadata: { dryRun: true },
    });
    const deny = loginLockout({ action: 'DENY' });
    await fail(deny, '198.51.100.13', 5);
    expect(deny.evaluate(ctx('198.51.100.13')).action).toBe('DENY');
  });

  it('keys by the characteristic key; no network for a key that is not an IP', async () => {
    const lockout = loginLockout();
    await fail(lockout, 'user:42', 5);
    expect(lockout.evaluate(ctx('198.51.100.14', '/login', 'POST', 'user:42')).action).toBe(
      'THROTTLE'
    );
    expect(lockout.evaluate(ctx('198.51.100.14')).action).toBe('ALLOW');
    expect(await lockout.recordFailure(undefined)).toEqual({ locked: false });
  });
});

describe('loginLockout: networks', () => {
  it('one address behind a NAT never locks its network', async () => {
    const lockout = loginLockout();
    // 40 failures from one address, never enough at once to lock it.
    for (let i = 0; i < 10; i++) {
      await fail(lockout, '203.0.113.5', 4);
      await lockout.recordSuccess('203.0.113.5');
    }
    expect(lockout.evaluate(ctx('203.0.113.99')).action).toBe('ALLOW');
    // Two addresses are still not enough.
    for (let i = 0; i < 10; i++) {
      await fail(lockout, '203.0.113.6', 4);
      await lockout.recordSuccess('203.0.113.6');
    }
    expect(lockout.evaluate(ctx('203.0.113.99')).action).toBe('ALLOW');
  });

  it('twenty failures from three or more addresses lock the /24', async () => {
    const lockout = loginLockout();
    let last = { locked: false } as Awaited<ReturnType<typeof lockout.recordFailure>>;
    for (let i = 0; i < 19; i++) last = await lockout.recordFailure(`203.0.113.${(i % 5) + 1}`);
    expect(last.locked).toBe(false);
    expect(lockout.evaluate(ctx('203.0.113.200')).action).toBe('ALLOW');
    last = await lockout.recordFailure('203.0.113.5');
    expect(last).toMatchObject({ locked: true, scope: 'network', key: '203.0.113.0/24' });
    const refused = lockout.evaluate(ctx('203.0.113.200'));
    expect(refused).toMatchObject({
      action: 'THROTTLE',
      reason: 'Too many failed logins from this network',
    });
    expect(lockout.evaluate(ctx('203.0.114.1')).action).toBe('ALLOW');
  });

  it('IPv6 aggregates by /64, and network: false turns it off', async () => {
    const lockout = loginLockout();
    for (let i = 0; i < 20; i++) await lockout.recordFailure(`2001:db8:1:2::${(i % 5) + 1}`);
    expect(lockout.evaluate(ctx('2001:db8:1:2:ffff::1')).action).toBe('THROTTLE');
    const off = loginLockout({ network: false });
    for (let i = 0; i < 20; i++) await off.recordFailure(`2001:db8:1:2::${(i % 5) + 1}`);
    expect(off.evaluate(ctx('2001:db8:1:2:ffff::1')).action).toBe('ALLOW');
  });
});

describe('loginLockout: shared store', () => {
  /** An async store, as Redis would be: forces the prepare() path. */
  function asyncStore(): LockoutStore & { inner: MemoryLockoutStore } {
    const inner = new MemoryLockoutStore();
    return {
      inner,
      get: async (key) => inner.get(key),
      set: async (key, value, ttl) => inner.set(key, value, ttl),
      delete: async (key) => inner.delete(key),
    };
  }

  it('two processes sharing a store see each other’s failures', async () => {
    const store = asyncStore();
    const a = loginLockout({ store });
    const b = loginLockout({ store });
    await fail(a, '198.51.100.20', 3);
    await fail(b, '198.51.100.20', 2);
    const context = ctx('198.51.100.20');
    await a.prepare(context);
    expect(a.evaluate(context).action).toBe('THROTTLE');
    expect(a.evaluate(ctx('198.51.100.20')).action).toBe('ALLOW');
  });

  it('through protect(): prepare runs, the decision key is what you report', async () => {
    const lockout = loginLockout({ paths: ['/login'], store: asyncStore() });
    const wd = createTestHarness({ rules: [lockout] });
    for (let i = 0; i < 5; i++) {
      const d = await wd.protect(post('/login', 'user=a&pass=b', { ip: '198.51.100.21' }));
      expect(d.allowed).toBe(true);
      await lockout.recordFailure(d.key);
    }
    const refused = await wd.protect(post('/login', 'user=a&pass=b', { ip: '198.51.100.21' }));
    expect(refused.allowed).toBe(false);
    expect(refused.ruleResult?.action).toBe('THROTTLE');
    expect((await wd.protect(get('/login', { ip: '198.51.100.21' }))).allowed).toBe(true);
  });

  it('the memory store is bounded', () => {
    const store = new MemoryLockoutStore(3);
    for (let i = 0; i < 10; i++) store.set(`k${i}`, i, 60);
    expect([store.get('k0'), store.get('k9')]).toEqual([undefined, 9]);
  });
});
