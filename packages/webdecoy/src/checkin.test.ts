import { createFetchGuard } from './fetch-guard';
import { WebDecoy } from './sdk';
import { SDK_VERSION } from './version';
import type { RequestMetadata, WebDecoyConfig } from './types';

const options = {
  apiKey: 'sk_test_checkin_fixture',
  apiUrl: 'https://ingest.example',
  rules: [],
  countAIReferrals: false,
  logger: { debug() {}, info() {}, warn() {}, error() {} },
} satisfies WebDecoyConfig;

const browser: RequestMetadata = {
  method: 'GET',
  path: '/',
  ip: '192.0.2.10',
  user_agent: 'Mozilla/5.0 Firefox/140.0',
  headers: { 'user-agent': 'Mozilla/5.0 Firefox/140.0', accept: 'text/html', 'accept-language': 'en' },
  timestamp: 1,
};

function serve() {
  return jest.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response('{}', { status: 202 }));
}

function checkins(fetch: jest.SpyInstance) {
  return fetch.mock.calls
    .filter(([url]) => String(url).endsWith('/api/v1/sdk/checkin'))
    .map(([, init]) => JSON.parse((init as RequestInit).body as string));
}

afterEach(() => jest.restoreAllMocks());

it('checks in once an hour with version, runtime and no mode on a bare WebDecoy', async () => {
  const fetch = serve();
  const sdk = new WebDecoy(options);
  await sdk.protect(browser);
  await sdk.protect(browser);
  const sent = checkins(fetch);
  expect(sent).toEqual([{ source: 'node_sdk', version: SDK_VERSION, runtime: `node ${process.versions.node}` }]);
});

it.each([
  ['enforce', 'block'],
  ['monitor', 'monitor'],
  [undefined, 'monitor'],
] as const)('an adapter in %s mode reports %s', async (mode, reported) => {
  const fetch = serve();
  const guard = createFetchGuard({ ...options, ...(mode && { mode }) });
  await guard.check(new Request('https://shop.example/', { headers: { 'user-agent': 'Mozilla/5.0 Firefox/140.0' } }), '192.0.2.10');
  expect(checkins(fetch).map((b) => b.mode)).toEqual([reported]);
});

it('sends nothing without an API key or with checkin: false', async () => {
  const fetch = serve();
  await new WebDecoy({ ...options, apiKey: undefined }).protect(browser);
  await new WebDecoy({ ...options, checkin: false }).protect(browser);
  expect(checkins(fetch)).toEqual([]);
});
