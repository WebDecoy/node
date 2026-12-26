import { readClientTLS } from './client-tls';
import { resolveClientIp } from './client-ip';
import { toWireDetectionRequest } from './client';
import { createFetchGuard } from './fetch-guard';
import { createVercelMiddleware } from './vercel';
import { tripwire } from './rules';

const JA4 = 't13d3112h1_e8f1e7e78f70_b26ce05bbdd6';
const cf = { tlsVersion: 'TLSv1.3', tlsClientCiphersSha1: 'kXrN3VEKDdzz5cPTGRPNHCRXHAU=' };
const vercel = { 'x-vercel-ja4-digest': JA4 };

describe('readClientTLS', () => {
  it('reads the Vercel header only when the site says it runs on Vercel', () => {
    expect(readClientTLS({ headers: vercel, trustProxy: 'vercel' })).toEqual({ ja4: JA4 });
    for (const trustProxy of [undefined, false, 0, 1, 2, 'cloudflare', 'railway', ['10.0.0.0/8']] as const) {
      expect(readClientTLS({ headers: vercel, trustProxy: trustProxy as never })).toBeUndefined();
    }
  });

  it('ignores the header behind another CDN, whose handshake is not the visitor\'s', () => {
    for (const name of ['cf-ray', 'cf-connecting-ip', 'cdn-loop', 'x-amz-cf-id', 'fastly-client-ip']) {
      expect(readClientTLS({ headers: { ...vercel, [name]: 'x' }, trustProxy: 'vercel' })).toBeUndefined();
    }
  });

  it('ignores anything that is not one JA4', () => {
    for (const bad of ['', 'x', `${JA4}, ${JA4}`, `${JA4}\n`.repeat(2), JA4 + '0']) {
      expect(readClientTLS({ headers: { 'x-vercel-ja4-digest': bad }, trustProxy: 'vercel' })).toBeUndefined();
    }
  });

  it('reads request.cf on Workers, and never a header claiming the same', () => {
    const sig = `${cf.tlsVersion}|${cf.tlsClientCiphersSha1}`;
    expect(readClientTLS({ headers: {}, request: { cf } })).toEqual({ sig });
    expect(readClientTLS({ headers: { cf: JSON.stringify(cf), ...cf }, request: {} })).toBeUndefined();
    expect(readClientTLS({ headers: {}, request: { cf: { ...cf, tlsClientCiphersSha1: '' } } })).toBeUndefined();
  });
});

it("trustProxy: 'vercel' names the same client as 1", () => {
  const headers = { 'x-forwarded-for': '6.6.6.6, 203.0.113.9' };
  expect(resolveClientIp({ headers, trustProxy: 'vercel' })).toBe('203.0.113.9');
});

it('sends the fingerprint beside the metadata, not inside it', () => {
  const wire = toWireDetectionRequest({
    request_metadata: { method: 'GET', path: '/', ip: '203.0.113.9', headers: {}, client_tls: { ja4: JA4 }, timestamp: 0 },
    local_analysis: {} as never,
  });
  expect(wire.client_tls).toEqual({ ja4: JA4 });
  expect(wire.request_metadata).not.toHaveProperty('client_tls');
});

describe('what reaches WebDecoy', () => {
  const realFetch = global.fetch;
  let sent: Array<{ url: string; body: any }>;
  beforeEach(() => {
    sent = [];
    global.fetch = jest.fn(async (url: any, init: any) => {
      sent.push({ url: String(url), body: init?.body ? JSON.parse(init.body) : undefined });
      return new Response(JSON.stringify({ decision: 'allow', confidence: 0, threat_level: 'MINIMAL', bot_detected: false, detection_id: 'd', rule_enforced: false }), { status: 200 });
    }) as never;
  });
  afterEach(() => { global.fetch = realFetch; });

  const detects = () => sent.filter((s) => s.url.endsWith('/sdk/detect'));
  const events = () => sent.filter((s) => s.url.endsWith('/violations/batch')).flatMap((s) => s.body.events);

  it('an ordinary request and a trap hit on a Worker carry the same fingerprint', async () => {
    const guard = createFetchGuard({ apiKey: 'sk_test_key', honeytoken: false, checkin: false, rules: [tripwire({ paths: ['/trap'] })] });
    for (const path of ['/', '/trap']) {
      const request = Object.assign(new Request(`https://a.test${path}`, { headers: { 'user-agent': 'curl/8' } }), { cf });
      const pending: Promise<void>[] = [];
      await guard.check(request, undefined, { waitUntil: (p) => void pending.push(p) });
      await Promise.all(pending);
    }
    const sig = `${cf.tlsVersion}|${cf.tlsClientCiphersSha1}`;
    expect(detects()[0].body.client_tls).toEqual({ sig });
    expect(events().find((e) => e.rule === 'tripwire').client_tls).toEqual({ sig });
  });

  it('a forged header changes nothing in the report off Vercel, and Vercel middleware reads it by default', async () => {
    const request = () => new Request('https://a.test/', { headers: { 'user-agent': 'curl/8', ...vercel } });
    await createFetchGuard({ apiKey: 'sk_test_key', honeytoken: false, checkin: false }).check(request());
    expect(detects()).toHaveLength(1);
    expect(detects()[0].body).not.toHaveProperty('client_tls');

    await createVercelMiddleware({ apiKey: 'sk_test_key', checkin: false })(request());
    expect(detects()).toHaveLength(2);
    expect(detects()[1].body.client_tls).toEqual({ ja4: JA4 });
  });
});
