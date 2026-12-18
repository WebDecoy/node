import { toWireApplicationContext } from './application-context';
import { createFetchGuard } from './fetch-guard';
import type { ApplicationContext } from './types';

const context: ApplicationContext = {
  requestId: 'req_7f3a',
  action: 'order.create',
  outcome: 'attempted',
  accountRef: 'acct_91',
  authenticated: true,
};

describe('toWireApplicationContext', () => {
  it('shapes a valid context for the service and leaves unknowns out', () => {
    expect(toWireApplicationContext(context)).toEqual({
      request_id: 'req_7f3a',
      action: 'order.create',
      outcome: 'attempted',
      account_ref: 'acct_91',
      authenticated: true,
    });
    expect(toWireApplicationContext({ requestId: 'r', action: 'a', outcome: 'unknown' })).toEqual({
      request_id: 'r',
      action: 'a',
      outcome: 'unknown',
    });
  });

  it.each([
    ['an email as the account', { accountRef: 'pat@example.com' }],
    ['a reference with a space', { tenantRef: 'team one' }],
    ['a reference that starts with punctuation', { requestId: '-abc' }],
    ['a reference over 128 characters', { requestId: 'r'.repeat(129) }],
    ['an action over 64 characters', { action: 'a'.repeat(65) }],
    ['an empty action', { action: '' }],
    ['an outcome the service does not know', { outcome: 'done' }],
    ['a non-boolean authenticated', { authenticated: 'yes' }],
  ])('drops %s', (_name, change) => {
    expect(toWireApplicationContext({ ...context, ...change } as unknown as ApplicationContext)).toBeUndefined();
  });
});

describe('application context on a checked request', () => {
  const verdict = {
    decision_mode: 'unified_v1',
    unified_score: 10,
    decision: 'allow',
    confidence: 10,
    threat_level: 'MINIMAL',
    bot_detected: false,
    detection_id: 'detection-from-ingest',
    rule_enforced: false,
  };
  const warn = jest.fn();
  const guard = () =>
    createFetchGuard({
      apiKey: 'sk_test_context_fixture',
      apiUrl: 'https://ingest.example',
      rules: [],
      countAIReferrals: false,
      checkin: false,
      honeytoken: false,
      skipLocalAnalysis: true,
      trustProxy: 'cloudflare',
      logger: { debug() {}, info() {}, warn, error() {} },
    });
  const request = () =>
    new Request('https://shop.example/api/orders', {
      method: 'POST',
      headers: { 'cf-connecting-ip': '192.0.2.9', 'user-agent': 'python-requests/2.31.0' },
    });
  const sent = (fetch: jest.SpyInstance) =>
    JSON.parse(fetch.mock.calls.find(([url]) => String(url).endsWith('/api/v1/sdk/detect'))![1].body);

  beforeEach(() => warn.mockClear());
  afterEach(() => jest.restoreAllMocks());

  it('sends the context beside the scoring request', async () => {
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async () => new Response(JSON.stringify(verdict), { status: 200 }));
    const { decision } = await guard().check(request(), undefined, { applicationContext: context });
    expect(decision.conclusion).toBe('ALLOW');
    expect(sent(fetch).application_context).toEqual({
      request_id: 'req_7f3a',
      action: 'order.create',
      outcome: 'attempted',
      account_ref: 'acct_91',
      authenticated: true,
    });
  });

  it('still checks the request when the context is invalid, without sending it', async () => {
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async () => new Response(JSON.stringify(verdict), { status: 200 }));
    const { decision } = await guard().check(request(), undefined, {
      applicationContext: { ...context, accountRef: 'pat@example.com' },
    });
    expect(decision.conclusion).toBe('ALLOW');
    expect(sent(fetch)).not.toHaveProperty('application_context');
    expect(warn).toHaveBeenCalledTimes(1);
  });

  it('sends nothing extra when no context is given', async () => {
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async () => new Response(JSON.stringify(verdict), { status: 200 }));
    await guard().check(request());
    expect(sent(fetch)).not.toHaveProperty('application_context');
  });
});
