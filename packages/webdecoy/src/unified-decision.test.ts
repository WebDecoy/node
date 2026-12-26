import { createFetchGuard } from './fetch-guard';
import { tripwire } from './rules';
import { WebDecoy } from './sdk';
import type { RequestMetadata, SDKDetectionResponse, WebDecoyConfig } from './types';

const options = {
  apiKey: 'sk_test_decision_fixture',
  apiUrl: 'https://ingest.example',
  rules: [],
  countAIReferrals: false,
  checkin: false,
  logger: { debug() {}, info() {}, warn() {}, error() {} },
} satisfies WebDecoyConfig;

const bot: RequestMetadata = {
  method: 'GET',
  path: '/products',
  ip: '192.0.2.9',
  user_agent: 'python-requests/2.31.0',
  headers: { 'user-agent': 'python-requests/2.31.0' },
  timestamp: 1,
};

const browser: RequestMetadata = {
  ...bot,
  user_agent: 'Mozilla/5.0 Firefox/140.0',
  headers: {
    'user-agent': 'Mozilla/5.0 Firefox/140.0',
    accept: 'text/html',
    'accept-language': 'en',
    'accept-encoding': 'gzip',
  },
};

function unified(decision: SDKDetectionResponse['decision']): SDKDetectionResponse {
  const fields = {
    allow: { unified_score: 10, confidence: 20, threat_level: 'MINIMAL' },
    challenge: { unified_score: 55, confidence: 50, threat_level: 'MEDIUM' },
    block: { unified_score: 70, confidence: 70, threat_level: 'HIGH' },
  } as const;
  return {
    ...fields[decision],
    decision_mode: 'unified_v1',
    decision,
    bot_detected: decision !== 'allow',
    detection_id: 'detection-from-ingest',
    rule_enforced: false,
  };
}

function serve(body: unknown, status = 200) {
  return jest.spyOn(globalThis, 'fetch').mockImplementation(async () =>
    new Response(JSON.stringify(body), { status }),
  );
}

afterEach(() => jest.restoreAllMocks());

it('uses the opted-in verdict and exposes the synchronous score on the returned decision', async () => {
  const fetch = serve(unified('block'));
  const sdk = new WebDecoy({ ...options, decisionMode: 'unified_v1' });
  const result = await sdk.protect(bot);
  expect(result.conclusion).toBe('DENY');
  expect(result.detection).toMatchObject({ decision_mode: 'unified_v1', unified_score: 70, confidence: 70 });
  expect(fetch).toHaveBeenCalledTimes(1);
  const wire = JSON.parse(fetch.mock.calls[0][1]?.body as string);
  expect(wire.decision_mode).toBe('unified_v1');
  expect(wire.request_metadata).not.toHaveProperty('tls_info');
});

it('negotiates unified_v1 when the config names no decision mode', async () => {
  const fetch = serve(unified('block'));
  const result = await new WebDecoy(options).protect(bot);
  expect(result.conclusion).toBe('DENY');
  expect(JSON.parse(fetch.mock.calls[0][1]?.body as string).decision_mode).toBe('unified_v1');
});

it("omits the negotiation field and keeps the legacy confidence minimum with decisionMode: 'legacy'", async () => {
  const { decision_mode, unified_score, ...legacy } = unified('block');
  expect(decision_mode).toBe('unified_v1');
  expect(unified_score).toBe(70);
  const fetch = serve(legacy);
  const result = await new WebDecoy({ ...options, decisionMode: 'legacy' }).protect(bot);
  expect(result.conclusion).toBe('ALLOW');
  expect(JSON.parse(fetch.mock.calls[0][1]?.body as string)).not.toHaveProperty('decision_mode');
});

it('keeps an explicitly configured confidence minimum and the per-request override', async () => {
  serve(unified('challenge'));
  const sdk = new WebDecoy({ ...options, decisionMode: 'unified_v1', threatScoreThreshold: 60 });
  expect((await sdk.protect(bot)).conclusion).toBe('ALLOW');
  expect((await sdk.protect(bot, { threshold: 50 })).conclusion).toBe('CHALLENGE');
});

it('runs the local gate in unified mode and traces excluded requests without transmitting them', async () => {
  const fetch = serve(unified('allow'));
  const setAttribute = jest.fn();
  const tracer = { startSpan: () => ({ setAttribute, end() {} }) };
  const sdk = new WebDecoy({ ...options, decisionMode: 'unified_v1', tracer });
  expect((await sdk.protect(browser)).conclusion).toBe('ALLOW');
  expect(fetch).not.toHaveBeenCalled();
  expect(setAttribute).toHaveBeenCalledWith('webdecoy.cloud.admission', 'local_gate');
  expect(setAttribute).toHaveBeenCalledWith('webdecoy.cloud.gate_datacenter_ip', false);
  expect(setAttribute).toHaveBeenCalledWith('webdecoy.cloud.gate_missing_sec_ch_ua', true);
});

it('does not reuse a cloud block when the next request takes a different path', async () => {
  const fetch = serve(unified('allow'));
  fetch.mockResolvedValueOnce(new Response(JSON.stringify(unified('block')), { status: 200 }));
  const sdk = new WebDecoy({ ...options, decisionMode: 'unified_v1' });
  expect((await sdk.protect(bot)).conclusion).toBe('DENY');
  expect((await sdk.protect({ ...bot, path: '/help' })).conclusion).toBe('ALLOW');
  expect(fetch).toHaveBeenCalledTimes(2);
});

it('never asks the cloud for a verdict when a local rule already denied', async () => {
  const fetch = serve(unified('allow'));
  const sdk = new WebDecoy({ ...options, decisionMode: 'unified_v1', rules: [tripwire({ paths: ['/local-rule-fixture'] })] });
  try {
    const result = await sdk.protect({ ...bot, path: '/local-rule-fixture' });
    expect(result.conclusion).toBe('DENY');
    expect(result.detection.rule_enforced).toBe(true);
    expect(fetch).not.toHaveBeenCalled();
  } finally {
    await sdk.destroy();
  }
});

it.each([
  ['unavailable', { error: 'unavailable' }, 503],
  ['legacy response', { ...unified('block'), decision_mode: undefined }, 200],
  ['missing unified score', { ...unified('block'), unified_score: undefined }, 200],
  ['unknown action', { ...unified('block'), decision: 'unexpected' }, 200],
])('serves the request and reports an ERROR for %s', async (_name, body, status) => {
  const fetch = serve(body, status);
  const sdk = new WebDecoy({ ...options, decisionMode: 'unified_v1' });
  const decision = await sdk.protect(bot);
  expect(decision.conclusion).toBe('ERROR');
  expect(decision.allowed).toBe(true);
  if (status === 503) {
    expect((await sdk.protect(bot)).conclusion).toBe('ERROR');
    expect(fetch).toHaveBeenCalledTimes(1);
  }
});

it('preserves the installation trigger and sends the opted-in mode', async () => {
  const fetch = serve(unified('block'));
  const sdk = new WebDecoy({ ...options, decisionMode: 'unified_v1' });
  const result = await sdk.protect({ ...bot, user_agent: 'WebDecoy-Test/1.0' });
  expect(result.conclusion).toBe('DENY');
  expect(JSON.parse(fetch.mock.calls[0][1]?.body as string)).toMatchObject({
    decision_mode: 'unified_v1',
    local_analysis: { flags: ['test_trigger'] },
  });
});

it.each([['monitor', undefined], ['enforce', 403]] as const)(
  'fetch guard applies the unified decision in %s mode',
  async (mode, status) => {
    serve(unified('block'));
    const guard = createFetchGuard({ ...options, mode, decisionMode: 'unified_v1' });
    const { decision, response } = await guard.check(new Request('https://shop.example/products', {
      headers: { 'user-agent': bot.user_agent! },
    }));
    expect(decision.conclusion).toBe('DENY');
    expect(response?.status).toBe(status);
  },
);

describe('decisionPolicy', () => {
  const sent = (fetch: ReturnType<typeof serve>, i = 0) => JSON.parse(fetch.mock.calls[i][1]?.body as string);

  it('sends strict only when asked, and lets one request override the config', async () => {
    const fetch = serve(unified('allow'));
    await new WebDecoy(options).protect(bot);
    expect(sent(fetch)).not.toHaveProperty('decision_policy');
    const strict = new WebDecoy({ ...options, decisionPolicy: 'strict' });
    await strict.protect(bot);
    expect(sent(fetch, 1).decision_policy).toBe('strict');
    await strict.protect(bot, { decisionPolicy: 'standard' });
    expect(sent(fetch, 2)).not.toHaveProperty('decision_policy');
    await new WebDecoy(options).protect(bot, { decisionPolicy: 'strict' });
    expect(sent(fetch, 3).decision_policy).toBe('strict');
  });

  it('does not send it in legacy mode', async () => {
    const fetch = serve({ ...unified('allow'), decision_mode: undefined });
    await new WebDecoy({ ...options, decisionMode: 'legacy', decisionPolicy: 'strict' }).protect(bot);
    expect(sent(fetch)).not.toHaveProperty('decision_policy');
  });

  it('names the rule in the reason, and still works with a service that sends none', async () => {
    serve({ ...unified('challenge'), decision_rule: 'declared_automation', decision_policy: 'strict' });
    const ruled = await new WebDecoy(options).protect(bot);
    expect(ruled.conclusion).toBe('CHALLENGE');
    expect(ruled.reason).toBe('Unified verdict challenge by rule declared_automation');
    jest.restoreAllMocks();
    serve(unified('challenge'));
    expect((await new WebDecoy(options).protect(bot)).reason).toContain('score 55');
  });
});

it('passes the verdict through, and works with a service that sends none', async () => {
  const verdict = {
    automation: { value: 'automated', reason: 'declared_agent' },
    identity: { value: 'claimed', agent: 'Python-Requests', method: 'claimed' },
    behaviour: { severity: 'none', findings: [] },
  } as const;
  serve({ ...unified('allow'), verdict });
  expect((await new WebDecoy(options).protect(bot)).detection.verdict).toEqual(verdict);
  jest.restoreAllMocks();
  serve(unified('allow'));
  expect((await new WebDecoy(options).protect(bot)).detection.verdict).toBeUndefined();
});
