import express from 'express';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import { webdecoy } from './middleware';

/** A stand-in service: blocks `bad-bot`, records every response report. */
async function service() {
  const reports: unknown[] = [];
  const server = http.createServer(async (request, response) => {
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
  return {
    reports,
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: () => { server.closeAllConnections(); server.close(); },
  };
}

async function until(done: () => boolean) {
  for (let i = 0; i < 200 && !done(); i++) await new Promise((resolve) => setTimeout(resolve, 10));
}

test('Express reports what was answered: its own refusal, and the application’s status', async () => {
  const ingest = await service();
  const app = express();
  app.use(webdecoy({
    apiKey: 'sk_test_express_response', apiUrl: ingest.url, mode: 'enforce', rules: [],
    countAIReferrals: false, checkin: false, honeytoken: false, skipLocalAnalysis: true,
  }));
  app.get('/missing', (_req, res) => { res.status(404).send('no'); });
  app.get('/*splat', (_req, res) => { res.send('ok'); });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  try {
    expect((await fetch(url + '/page', { headers: { 'user-agent': 'bad-bot/1.0' } })).status).toBe(403);
    await until(() => ingest.reports.length === 1);
    expect((await fetch(url + '/missing', { headers: { 'user-agent': 'python-requests/2.32' } })).status).toBe(404);
    await until(() => ingest.reports.length === 2);
    expect(ingest.reports).toEqual([
      { detection_id: 'detection-blocked', response: 'blocked', status: 403 },
      { detection_id: 'detection-allowed', response: 'served', status: 404 },
    ]);
  } finally {
    server.closeAllConnections();
    server.close();
    ingest.close();
  }
});
