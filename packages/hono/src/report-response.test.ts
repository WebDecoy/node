import { Hono } from 'hono';
import { webdecoy } from './index';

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

test('Hono reports the application’s answer after the guard lets a request through', async () => {
  const { reports, restore } = stubService();
  try {
    const app = new Hono();
    app.use('*', webdecoy({
      apiKey: 'sk_test_hono_response', apiUrl: 'https://ingest.example', mode: 'enforce', rules: [],
      countAIReferrals: false, checkin: false, honeytoken: false, skipLocalAnalysis: true,
    }));
    app.get('/missing', (c) => c.text('no', 404));
    app.get('*', (c) => c.text('ok'));

    expect((await app.request('/page', { headers: { 'user-agent': 'bad-bot/1.0' } })).status).toBe(403);
    await until(() => reports.length === 1);
    expect((await app.request('/missing', { headers: { 'user-agent': 'python-requests/2.32' } })).status).toBe(404);
    await until(() => reports.length === 2);
    expect(reports).toEqual([
      { detection_id: 'detection-blocked', response: 'blocked', status: 403 },
      { detection_id: 'detection-allowed', response: 'served', status: 404 },
    ]);
  } finally {
    restore();
  }
});
