/**
 * Personal Agent Protocol (Poppy) verification.
 *
 * poppy-vectors.json is shared with every WebDecoy Poppy verifier (Go, the edge
 * validators, FCaptcha) and is generated, not hand-written: replace the file
 * rather than editing it.
 */

import { verifyPoppyParts, normalizeHtu, type PoppyAgent } from './poppy';
import { AgentVerifier, combineVerdicts } from './verifier';
import vectors from './poppy-vectors.json';

const trusted = vectors.trusted as PoppyAgent[];
const byName = (name: string) => {
  const c = vectors.cases.find((x) => x.name === name);
  if (!c) throw new Error(`no vector ${name}`);
  return c;
};

describe('Poppy shared vectors', () => {
  it('has the full set', () => expect(vectors.cases.length).toBeGreaterThanOrEqual(30));

  for (const c of vectors.cases) {
    it(c.name, async () => {
      const r = c.request as { method: string; url: string; session?: string; authorization?: string };
      const got = await verifyPoppyParts(
        { method: r.method, url: r.url, session: r.session ?? '', authorization: r.authorization },
        trusted,
        vectors.now,
      );
      expect(got.status).toBe(c.expect.status);
      const e = c.expect as { client_id?: string; operator?: string };
      if (got.status === 'verified') {
        expect(got.client_id).toBe(e.client_id);
        expect(got.operator).toBe(e.operator);
        expect(got.delegated).toBe(true);
      }
    });
  }

  it('never verifies or condemns with no trusted agents', async () => {
    for (const c of vectors.cases) {
      const r = c.request as { method: string; url: string; session?: string; authorization?: string };
      const got = await verifyPoppyParts({ ...r, session: r.session ?? '' }, [], vectors.now);
      expect(['none', 'unknown_key']).toContain(got.status);
    }
  });

  it('normalizes htu', () => {
    expect(normalizeHtu('https://Shop.Example:443/a?b=1#c')).toBe('https://shop.example/a');
    expect(normalizeHtu('https://shop.example')).toBe('https://shop.example/');
    expect(normalizeHtu('ftp://x/y')).toBeNull();
  });
});

describe('combineVerdicts', () => {
  const wbaOK = { status: 'verified' as const, method: 'signature' as const, agentName: 'Meta Muse', keyId: 'k' };
  const pOK = {
    result: { status: 'verified' as const, name: 'Meta Muse', category: 'ai_crawlers', client_id: 'c', operator: 'muse.ai', keyid: 'd', delegated: true as const },
  };
  const pBad = { result: { status: 'invalid' as const, client_id: 'c', operator: 'muse.ai', reason: 'htu' }, name: 'Meta Muse' };
  const none = { status: 'none' as const };

  it.each([
    ['poppy only', none, pOK, 'verified', 'poppy', true],
    ['both', wbaOK, pOK, 'verified', 'both', true],
    ['web bot auth verified beats poppy invalid', wbaOK, pBad, 'verified', 'web_bot_auth', undefined],
    ['poppy verified beats web bot auth impersonation', { status: 'impersonation' as const }, pOK, 'verified', 'poppy', true],
    ['poppy invalid is impersonation', none, pBad, 'impersonation', undefined, undefined],
    ['an unjudged session is only a claim', none, { result: { status: 'unknown_key' as const, reason: 'untrusted agent' } }, 'claimed', undefined, undefined],
    ['no session', none, null, 'none', undefined, undefined],
  ])('%s', (_n, wba, p, status, protocol, delegated) => {
    const got = combineVerdicts(wba, p);
    expect(got.status).toBe(status);
    expect(got.protocol).toBe(protocol);
    expect(got.delegated).toBe(delegated);
  });
});

describe('AgentVerifier with Poppy', () => {
  const agent = trusted[0];
  const meta = { client_id: agent.client_id, jwks_uri: 'https://muse.example/poppy/jwks.json' };

  function fakeFetch(overrides: Record<string, unknown> = {}) {
    const calls: { url: string; init?: RequestInit }[] = [];
    const impl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      calls.push({ url, init });
      const routes: Record<string, unknown> = {
        [agent.client_id]: meta,
        'https://muse.example/poppy/jwks.json': { keys: agent.keys },
        ...overrides,
      };
      if (!(url in routes)) return new Response('not found', { status: 404 });
      return new Response(JSON.stringify(routes[url]), { status: 200 });
    }) as typeof fetch;
    return { impl, calls };
  }

  let nowSpy: jest.SpyInstance;
  beforeEach(() => {
    nowSpy = jest.spyOn(Date, 'now').mockReturnValue(vectors.now * 1000);
  });
  afterEach(() => nowSpy.mockRestore());

  const verifier = (fetchImpl: typeof fetch) =>
    new AgentVerifier({
      directories: [],
      poppyAgents: [{ clientId: agent.client_id, name: 'Meta Muse', category: 'ai_crawlers' }],
      fetchImpl,
    });
  const request = (name: string) => {
    const c = byName(name).request as { method: string; url: string; session?: string; authorization?: string };
    const headers: Record<string, string> = {};
    if (c.session) headers['poppy-session'] = c.session;
    if (c.authorization) headers.authorization = c.authorization;
    return { method: c.method, url: c.url, headers };
  };

  it('verifies a Muse session as a delegated agent', async () => {
    const { impl, calls } = fakeFetch();
    const v = await verifier(impl).verify(request('valid signed-out GET'));
    expect(v).toMatchObject({ status: 'verified', protocol: 'poppy', delegated: true, agentName: 'Meta Muse', category: 'ai_crawlers' });
    // Redirects are refused when fetching client_id and jwks_uri.
    expect(calls.every((c) => c.init?.redirect === 'error')).toBe(true);
  });

  it('reports a forged session as impersonation', async () => {
    const { impl } = fakeFetch();
    const v = await verifier(impl).verify(request('delegation forged with trusted kid'));
    expect(v).toMatchObject({ status: 'impersonation', agentName: 'Meta Muse' });
  });

  it('never fetches the client_id a request names', async () => {
    const { impl, calls } = fakeFetch();
    await verifier(impl).verify(request('untrusted agent'));
    expect(calls.map((c) => c.url)).not.toContain('https://evil.example/poppy/agent.json');
  });

  it('does not touch the network for requests without a session', async () => {
    const { impl, calls } = fakeFetch();
    const v = await verifier(impl).verify({ method: 'GET', url: 'https://shop.example/', headers: {} });
    expect(v.status).toBe('none');
    expect(calls).toHaveLength(0);
  });

  it('refuses metadata whose client_id does not echo its URL', async () => {
    const { impl } = fakeFetch({ [agent.client_id]: { ...meta, client_id: 'https://evil.example/poppy/agent.json' } });
    const v = await verifier(impl).verify(request('valid signed-out GET'));
    expect(v.status).toBe('claimed');
  });

  it('refuses a jwks_uri on another host', async () => {
    const { impl } = fakeFetch({ [agent.client_id]: { ...meta, jwks_uri: 'https://evil.example/jwks.json' }, 'https://evil.example/jwks.json': { keys: agent.keys } });
    const v = await verifier(impl).verify(request('valid signed-out GET'));
    expect(v.status).toBe('claimed');
  });

  it('can be turned off', async () => {
    const { impl, calls } = fakeFetch();
    const v = await new AgentVerifier({ directories: [], poppyAgents: [], fetchImpl: impl }).verify(request('valid signed-out GET'));
    expect(v.status).toBe('none');
    expect(calls).toHaveLength(0);
  });
});
