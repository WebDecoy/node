import { NextRequest, NextResponse } from 'next/server';
import { withWebDecoy } from './middleware';

/** Answers the detect call (blocking `bad-bot`) and records response reports. */
function stubService() {
  const reports: unknown[] = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = jest.fn(async (input: unknown, init?: { body?: string }) => {
    const sent = JSON.parse(init?.body ?? "{}");
    if (String(input).endsWith("/api/v1/sdk/response")) reports.push(sent);
    const block = String(sent.request_metadata?.user_agent).includes("bad-bot");
    return new Response(
      JSON.stringify({
        decision: block ? "block" : "allow", decision_mode: "unified_v1", unified_score: block ? 90 : 5,
        confidence: 90, threat_level: block ? "HIGH" : "MINIMAL", bot_detected: block,
        detection_id: block ? "detection-blocked" : "detection-allowed", rule_enforced: false, stored: true,
      }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  }) as unknown as typeof fetch;
  return { reports, restore: () => { globalThis.fetch = realFetch; } };
}

async function until(done: () => boolean) {
  for (let i = 0; i < 200 && !done(); i++) await new Promise((resolve) => setTimeout(resolve, 10));
}

const config = {
  apiKey: 'sk_test_next_response', apiUrl: 'https://ingest.example', mode: 'enforce' as const, rules: [],
  countAIReferrals: false, checkin: false, skipLocalAnalysis: true,
};
const from = (agent: string) => new NextRequest('https://shop.example/page', { headers: { 'user-agent': agent } });

test('Next.js middleware reports a refusal with its status and a pass without one', async () => {
  const { reports, restore } = stubService();
  try {
    const middleware = withWebDecoy(config);
    const waitUntil = jest.fn<void, [Promise<void>]>();
    expect((await middleware(from('bad-bot/1.0'), { waitUntil })).status).toBe(403);
    expect((await middleware(from('python-requests/2.32'), { waitUntil })).status).toBe(200);
    await Promise.all(waitUntil.mock.calls.map(([delivery]) => delivery));
    await until(() => reports.length === 2);
    expect(reports).toEqual([
      { detection_id: 'detection-blocked', response: 'blocked', status: 403 },
      { detection_id: 'detection-allowed', response: 'served' },
    ]);
  } finally {
    restore();
  }
});

test('a custom handler that lets a denied request through is reported as served', async () => {
  const { reports, restore } = stubService();
  try {
    const middleware = withWebDecoy({ ...config, onBlocked: () => NextResponse.next() });
    await middleware(from('bad-bot/1.0'));
    await until(() => reports.length === 1);
    expect(reports).toEqual([{ detection_id: 'detection-blocked', response: 'served' }]);
  } finally {
    restore();
  }
});
