import Fastify from 'fastify';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { webdecoyPlugin } from './plugin';

async function until(done: () => boolean) {
  for (let i = 0; i < 200 && !done(); i++) await new Promise((resolve) => setTimeout(resolve, 10));
}

test('Fastify reports what was answered: its own refusal, and the application’s status', async () => {
  const reports: unknown[] = [];
  const server = createServer(async (request, response) => {
    let body = '';
    for await (const chunk of request) body += chunk;
    const sent = JSON.parse(body || '{}');
    if (request.url === '/api/v1/sdk/response') reports.push(sent);
    const block = String(sent.request_metadata?.user_agent).includes('bad-bot');
    response.writeHead(200, { 'content-type': 'application/json' }).end(
      JSON.stringify({
        decision: block ? 'block' : 'allow', decision_mode: 'unified_v1', unified_score: block ? 90 : 5,
        confidence: 90, threat_level: block ? 'HIGH' : 'MINIMAL', bot_detected: block,
        detection_id: block ? 'detection-blocked' : 'detection-allowed', rule_enforced: false, stored: true,
      }),
    );
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const apiUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  const app = Fastify();
  try {
    await app.register(webdecoyPlugin, {
      apiKey: 'sk_test_fastify_response', apiUrl, mode: 'enforce', rules: [],
      countAIReferrals: false, checkin: false, honeytoken: false, skipLocalAnalysis: true,
    });
    app.get('/missing', async (_req, reply) => reply.status(404).send('no'));
    app.get('/*', async () => 'ok');

    expect((await app.inject({ url: '/page', headers: { 'user-agent': 'bad-bot/1.0' } })).statusCode).toBe(403);
    await until(() => reports.length === 1);
    expect((await app.inject({ url: '/missing', headers: { 'user-agent': 'python-requests/2.32' } })).statusCode).toBe(404);
    await until(() => reports.length === 2);
    expect(reports).toEqual([
      { detection_id: 'detection-blocked', response: 'blocked', status: 403 },
      { detection_id: 'detection-allowed', response: 'served', status: 404 },
    ]);
  } finally {
    await app.close();
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
