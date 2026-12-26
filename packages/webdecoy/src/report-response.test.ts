import { base64urlEncode, sha256Hex } from './webcrypto';
import { createFetchGuard } from './fetch-guard';

const verdict = (decision: 'allow' | 'block', stored: boolean) => ({
  decision,
  decision_mode: 'unified_v1',
  unified_score: decision === 'block' ? 90 : 5,
  confidence: 90,
  threat_level: decision === 'block' ? 'HIGH' : 'MINIMAL',
  bot_detected: decision === 'block',
  detection_id: '5b1f3c1e-8a0e-4d53-9d0b-2f6a1c9e7d11',
  rule_enforced: false,
  ...(stored && { stored: true }),
});

/** Answers the detect call with `body` and records every other call. */
function service(body: object) {
  const reports: { url: string; body: unknown }[] = [];
  const fetchMock = jest.fn(async (input: unknown, init?: { body?: string }) => {
    const url = String(input);
    if (url.endsWith('/api/v1/sdk/detect')) {
      return new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (url.endsWith('/api/v1/sdk/response') || url.endsWith('/api/v1/sdk/browser-check-outcome')) reports.push({ url, body: JSON.parse(init?.body ?? 'null') });
    return new Response('{}', { status: 202, headers: { 'content-type': 'application/json' } });
  });
  globalThis.fetch = fetchMock as unknown as typeof fetch;
  return reports;
}

const request = () =>
  new Request('https://shop.example/api/orders', { headers: { 'user-agent': 'python-requests/2.32', 'x-forwarded-for': '203.0.113.9' } });

const guardFor = (mode: 'monitor' | 'enforce') =>
  createFetchGuard({
    apiKey: 'sk_test_response_fixture',
    apiUrl: 'https://ingest.example',
    mode,
    rules: [],
    countAIReferrals: false,
    checkin: false,
    honeytoken: false,
    skipLocalAnalysis: true,
    logger: { debug() {}, info() {}, warn() {}, error() {} },
  });

const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

describe('reporting what the application answered', () => {
  it('reports the guard’s own refusal, with its status, through waitUntil', async () => {
    const reports = service(verdict('block', true));
    const held: Promise<void>[] = [];
    const { response } = await guardFor('enforce').check(request(), undefined, { waitUntil: (p) => held.push(p) });
    expect(response?.status).toBe(403);
    expect(held).toHaveLength(1);
    await Promise.all(held);
    expect(reports.map((r) => r.body)).toEqual([
      { detection_id: '5b1f3c1e-8a0e-4d53-9d0b-2f6a1c9e7d11', response: 'blocked', status: 403 },
    ]);
  });

  it('reports nothing by itself when it does not refuse', async () => {
    const reports = service(verdict('block', true));
    const { response } = await guardFor('monitor').check(request());
    expect(response).toBeUndefined();
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(reports).toEqual([]);
  });

  it('lets the application report its own answer to an allowed request', async () => {
    const reports = service(verdict('allow', true));
    const guard = guardFor('enforce');
    const held: Promise<void>[] = [];
    const { decision, response } = await guard.check(request());
    expect(response).toBeUndefined();
    guard.report(decision, 'challenged', 403, { waitUntil: (p) => held.push(p) });
    await Promise.all(held);
    expect(reports).toHaveLength(2);
    expect(reports.map((r) => r.body)).toContainEqual({ detection_id: '5b1f3c1e-8a0e-4d53-9d0b-2f6a1c9e7d11', response: 'challenged', status: 403 });
    expect(reports.map((r) => r.body)).toContainEqual({ outcome: 'challenged', event_id: expect.any(String), conclusion: 'ALLOW', status: 403 });
  });

  it('joins the rendered challenge to its report, independent of verdict storage', async () => {
    const reports = service(verdict('allow', false));
    const guard = guardFor('enforce');
    const { decision } = await guard.check(request());
    const second = await guard.check(request());
    const ref = guard.sdk.challengeReference(decision);
    expect(ref).toMatch(/^[a-f0-9-]{36}$/);
    expect(guard.sdk.challengeReference(decision)).toBe(ref);
    expect(guard.sdk.challengeReference(second.decision)).not.toBe(ref);
    expect(reports).toHaveLength(0);
    const held: Promise<void>[] = [];
    guard.report(decision, 'challenged', 403, { waitUntil: p => held.push(p) });
    await Promise.all(held);
    expect(reports).toHaveLength(1);
    expect(reports[0].body).toMatchObject({ outcome: 'challenged', event_id: ref });
  });

  it('reports an explicit challenge on an unstored verdict and counts retries with one id', async () => {
    const reports = service(verdict('allow', false));
    const guard = guardFor('enforce');
    const { decision } = await guard.check(request());
    const held: Promise<void>[] = [];
    for (let i=0;i<2;i++) guard.report(decision,'challenged',403,{waitUntil:p=>held.push(p)});
    await Promise.all(held);
    expect(reports).toHaveLength(2);
    expect(reports[0].body).toEqual({event_id:expect.any(String),outcome:'challenged',conclusion:'ALLOW',status:403});
    expect(reports[1]).toEqual(reports[0]);
  });

  it('reports the first served status with a recent browser-check token and keeps the token off the outcome report', async () => {
    const reports = service(verdict('allow', false));
    const guard = guardFor('enforce');
    const now=Math.floor(Date.now()/1000);
    const token=base64urlEncode(JSON.stringify({iat:now,exp:now+300,browser_check:{grant_id:'grant',report_id:'report'}}))+'.fixture';
    for(const cookie of [token,token,'malformed',base64urlEncode(JSON.stringify({iat:now,exp:now+300}))+'.fixture']){
      const req=request();
      req.headers.set('cookie','session=private; wd_clearance='+cookie);
      const {decision}=await guard.check(req);
      const held:Promise<void>[]=[];
      guard.report(decision,'served',401,{waitUntil:p=>held.push(p)});
      await Promise.all(held);
    }
    expect(reports.map(r=>r.body)).toEqual([{outcome:'served',token_digest:await sha256Hex(token),conclusion:'ALLOW',status:401}]);
  });

  it.each([[403, 1], [404, 1], [503, 2]])('stops reporting browser checks once the service answers %i', async (answer, sent) => {
    let calls = 0;
    globalThis.fetch = jest.fn(async (input: unknown) => {
      if (String(input).endsWith('/api/v1/sdk/detect')) {
        return new Response(JSON.stringify(verdict('allow', false)), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      calls++;
      return new Response(null, { status: answer });
    }) as unknown as typeof fetch;
    const guard = guardFor('enforce');
    for (let i = 0; i < 3; i++) {
      const { decision } = await guard.check(request());
      const held: Promise<void>[] = [];
      guard.report(decision, 'challenged', 403, { waitUntil: (p) => held.push(p) });
      await Promise.all(held);
    }
    expect(calls).toBe(sent);
  });

  it('sends nothing for a request that was not recorded', async () => {
    const reports = service(verdict('allow', false));
    const guard = guardFor('enforce');
    const { decision } = await guard.check(request());
    guard.report(decision, 'served', 200);
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(reports).toEqual([]);
  });

  it('leaves out a status that is not an HTTP status and ignores an unknown answer', async () => {
    const reports = service(verdict('allow', true));
    const guard = guardFor('enforce');
    const { decision } = await guard.check(request());
    const held: Promise<void>[] = [];
    guard.report(decision, 'served', 9000, { waitUntil: (p) => held.push(p) });
    guard.report(decision, 'poisoned' as never, 200, { waitUntil: (p) => held.push(p) });
    await Promise.all(held);
    expect(reports.map((r) => r.body)).toEqual([
      { detection_id: '5b1f3c1e-8a0e-4d53-9d0b-2f6a1c9e7d11', response: 'served' },
    ]);
  });

  it('never lets a failed report or a throwing lifecycle hook reach the caller', async () => {
    service(verdict('block', true));
    const guard = guardFor('enforce');
    const { decision } = await guard.check(request(), undefined, {
      waitUntil: () => {
        throw new Error('context gone');
      },
    });
    globalThis.fetch = jest.fn(async () => Promise.reject(new Error('offline'))) as unknown as typeof fetch;
    expect(() => guard.report(decision, 'blocked', 403)).not.toThrow();
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
});
