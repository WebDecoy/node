/**
 * Web Bot Auth local verification tests.
 *
 * Signatures are constructed here **independently** of the verifier: the
 * RFC 9421 signature base is built by hand and signed with Node WebCrypto, so
 * a bug in the verifier's own base construction (authority canonicalization,
 * line format, @signature-params reconstruction) makes verification fail
 * rather than pass. This pins the exact byte contract, not merely
 * self-consistency.
 */

import { AgentVerifier } from './verifier';
import { DEFAULT_SIGNED_AGENT_DIRECTORIES } from './directory';
import { jwkThumbprint, rsaThumbprint } from './thumbprint';
import type { SignedAgentDirectory } from './types';
import { resolveSignatureAgent } from './identity';
import resolution from './signature-agent-resolution.json';

const enc = new TextEncoder();

function canonicalAuthority(u: URL): string {
  const host = u.hostname.toLowerCase();
  if (!u.port) return host;
  if ((u.protocol === 'https:' && u.port === '443') || (u.protocol === 'http:' && u.port === '80')) {
    return host;
  }
  return `${host}:${u.port}`;
}

function componentValue(name: string, u: URL, method: string): string {
  switch (name) {
    case '@authority':
      return canonicalAuthority(u);
    case '@method':
      return method.toUpperCase();
    case '@path':
      return u.pathname;
    case '@target-uri':
      return `${u.protocol}//${canonicalAuthority(u)}${u.pathname}${u.search}`;
    default:
      if (name.startsWith('x-h')) return 'v';
      throw new Error(`test helper: unhandled component ${name}`);
  }
}

interface SignOpts {
  privateKey: CryptoKey;
  url: string;
  method?: string;
  components?: string[];
  keyid: string;
  created?: number;
  expires?: number;
  tag?: string;
  tamper?: boolean;
  label?: string;
  /**
   * The Signature-Agent member value as serialized on the wire (an sf-string,
   * optionally with parameters). Covered as `"signature-agent";key=<label>`.
   * Defaults to the test directory; `null` sends no Signature-Agent at all.
   */
  agentMember?: string | null;
  /** Send the legacy bare-string Signature-Agent form instead. */
  legacyAgent?: string;
}

/** Produce the Signature-Input / Signature header pair for a request. */
async function signHeaders(opts: SignOpts): Promise<Record<string, string>> {
  const u = new URL(opts.url);
  const method = opts.method ?? 'GET';
  const components = opts.components ?? ['@authority'];
  const now = Math.floor(Date.now() / 1000);
  const created = opts.created ?? now;
  const expires = opts.expires ?? created + 300;
  const tag = opts.tag ?? 'web-bot-auth';
  const label = opts.label ?? 'sig1';

  const agentMember = opts.agentMember === undefined ? '"https://bot.example"' : opts.agentMember;

  const ids = components.map((c) => `"${c}"`);
  const lines = components.map((c) => `"${c}": ${componentValue(c, u, method)}`);
  if (opts.legacyAgent !== undefined) {
    ids.push('"signature-agent"');
    lines.push(`"signature-agent": "${opts.legacyAgent}"`);
  } else if (agentMember !== null) {
    ids.push(`"signature-agent";key="${label}"`);
    lines.push(`"signature-agent";key="${label}": ${agentMember}`);
  }
  const inner = '(' + ids.join(' ') + ')';
  const params = `;created=${created};expires=${expires};keyid="${opts.keyid}";tag="${tag}"`;
  const sigParamsValue = inner + params;
  lines.push(`"@signature-params": ${sigParamsValue}`);
  const base = lines.join('\n');

  const buf = await crypto.subtle.sign({ name: 'Ed25519' }, opts.privateKey, enc.encode(base));
  const bytes = new Uint8Array(buf);
  if (opts.tamper) bytes[0] ^= 0xff;
  const b64 = Buffer.from(bytes).toString('base64');

  return {
    'signature-input': `${label}=${sigParamsValue}`,
    signature: `${label}=:${b64}:`,
    ...(opts.legacyAgent !== undefined
      ? { 'signature-agent': `"${opts.legacyAgent}"` }
      : agentMember !== null
        ? { 'signature-agent': `${label}=${agentMember}` }
        : {}),
  };
}

function mockDirectory(jwks: unknown): typeof fetch {
  return (async () =>
    new Response(JSON.stringify(jwks), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })) as unknown as typeof fetch;
}

const TEST_DIR: SignedAgentDirectory = {
  name: 'TestBot',
  category: 'ai_crawlers',
  directory: 'https://bot.example',
};

async function fixture() {
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  const publicJwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
  // Directory JWKs carry only public material.
  const dirJwk = { kty: 'OKP', crv: 'Ed25519', x: publicJwk.x };
  const keyid = await jwkThumbprint(dirJwk);
  const verifier = new AgentVerifier({
    directories: [TEST_DIR],
    fetchImpl: mockDirectory({ keys: [dirJwk] }),
  });
  return { privateKey: kp.privateKey, keyid, verifier };
}

describe('AgentVerifier — Web Bot Auth', () => {
  it('verifies a valid signature and surfaces the agent name/category', async () => {
    const { privateKey, keyid, verifier } = await fixture();
    const headers = await signHeaders({ privateKey, keyid, url: 'https://bot.example/foo' });
    const req = new Request('https://bot.example/foo', { headers });

    const verdict = await verifier.verify(req);
    expect(verdict.status).toBe('verified');
    expect(verdict.agentName).toBe('TestBot');
    expect(verdict.category).toBe('ai_crawlers');
    expect(verdict.algorithm).toBe('ed25519');
    expect(verdict.method).toBe('signature');
    expect(verdict.keyId).toBe(keyid);
  });

  it('verifies a multi-component signature (@method @authority @path)', async () => {
    const { privateKey, keyid, verifier } = await fixture();
    const headers = await signHeaders({
      privateKey,
      keyid,
      url: 'https://bot.example/api/data?x=1',
      method: 'POST',
      components: ['@method', '@authority', '@path'],
    });
    const req = new Request('https://bot.example/api/data?x=1', { method: 'POST', headers });
    expect((await verifier.verify(req)).status).toBe('verified');
  });

  // Correctly signed, so only the limits refuse these.
  it('does not verify a signature that covers a component twice', async () => {
    const { privateKey, keyid, verifier } = await fixture();
    const url = 'https://bot.example/foo';
    const headers = await signHeaders({ privateKey, keyid, url, components: ['@authority', '@path', '@path'] });
    expect((await verifier.verify(new Request(url, { headers }))).status).toBe('claimed');
  });

  it('accepts four signatures on a request and refuses five', async () => {
    const { privateKey, keyid, verifier } = await fixture();
    const url = 'https://bot.example/foo';
    const status = async (n: number) => {
      const headers = await signHeaders({ privateKey, keyid, url });
      for (const name of ['signature-input', 'signature']) {
        const copies = Array.from({ length: n - 1 }, (_, i) => headers[name].replace(/^sig1=/, `other${i}=`));
        headers[name] = [headers[name], ...copies].join(', ');
      }
      return (await verifier.verify(new Request(url, { headers }))).status;
    };
    expect(await status(4)).toBe('verified');
    expect(await status(5)).toBe('claimed');
  });

  it('accepts 32 covered components and refuses 33', async () => {
    const { privateKey, keyid, verifier } = await fixture();
    const url = 'https://bot.example/foo';
    const status = async (n: number) => {
      const extra = Array.from({ length: n - 2 }, (_, i) => `x-h${i}`);
      const headers = await signHeaders({ privateKey, keyid, url, components: ['@authority', ...extra] });
      for (const name of extra) headers[name] = 'v';
      return (await verifier.verify(new Request(url, { headers }))).status;
    };
    expect(await status(32)).toBe('verified');
    expect(await status(33)).toBe('claimed');
  });

  it('flags a tampered signature over a known key as impersonation', async () => {
    const { privateKey, keyid, verifier } = await fixture();
    const headers = await signHeaders({
      privateKey,
      keyid,
      url: 'https://bot.example/foo',
      tamper: true,
    });
    const req = new Request('https://bot.example/foo', { headers });
    const verdict = await verifier.verify(req);
    expect(verdict.status).toBe('impersonation');
    expect(verdict.reason).toBe('bad-signature');
  });

  it('flags an expired signature over a known key as impersonation', async () => {
    const { privateKey, keyid, verifier } = await fixture();
    const created = Math.floor(Date.now() / 1000) - 4000;
    const headers = await signHeaders({
      privateKey,
      keyid,
      url: 'https://bot.example/foo',
      created,
      expires: created + 300, // well outside the 300s tolerance
    });
    const req = new Request('https://bot.example/foo', { headers });
    const verdict = await verifier.verify(req);
    expect(verdict.status).toBe('impersonation');
    expect(verdict.reason).toBe('expired');
  });

  it('treats a signature from an unknown key as an unverifiable claim', async () => {
    const { privateKey, verifier } = await fixture();
    const headers = await signHeaders({
      privateKey,
      keyid: 'ZmFrZS10aHVtYnByaW50LXVua25vd24', // not in the directory
      url: 'https://bot.example/foo',
    });
    const req = new Request('https://bot.example/foo', { headers });
    const verdict = await verifier.verify(req);
    expect(verdict.status).toBe('claimed');
    expect(verdict.reason).toBe('unknown-key');
  });

  it('treats a signature not binding the host as an unverifiable claim', async () => {
    const { privateKey, keyid, verifier } = await fixture();
    // Sign over @method only — no @authority / @target-uri. The profile
    // requires host binding, so the verifier must not accept it.
    const headers = await signHeaders({
      privateKey,
      keyid,
      url: 'https://bot.example/foo',
      components: ['@method'],
    });
    const req = new Request('https://bot.example/foo', { headers });
    expect((await verifier.verify(req)).status).toBe('claimed');
  });

  it('returns none for a half-present signature', async () => {
    const { verifier } = await fixture();
    const req = new Request('https://bot.example/foo', {
      headers: { 'signature-input': 'sig1=("@authority")' }, // no Signature header
    });
    expect((await verifier.verify(req)).status).toBe('claimed');
  });

  it('returns none for ordinary traffic (no signature)', async () => {
    const { verifier } = await fixture();
    const req = new Request('https://bot.example/foo', { headers: { 'user-agent': 'Mozilla/5.0' } });
    expect((await verifier.verify(req)).status).toBe('none');
  });

  it('accepts the plain { method, url, headers } request shape (Node path)', async () => {
    const { privateKey, keyid, verifier } = await fixture();
    const headers = await signHeaders({ privateKey, keyid, url: 'https://bot.example/foo' });
    const verdict = await verifier.verify({
      method: 'GET',
      url: 'https://bot.example/foo',
      headers,
    });
    expect(verdict.status).toBe('verified');
  });

  it('does not fetch the network on the warm path', async () => {
    // This used to assert a <5ms p95 wall-clock bound and nothing else — so it
    // never checked the claim in its own name, and it failed in CI at 5.92ms on
    // a contended runner. A wall clock on shared hardware measures the
    // neighbours as much as the code.
    //
    // The invariant worth protecting is that a warm verify touches no network:
    // that is what makes verification usable on a request path, and unlike a
    // duration it is exact. fetchImpl is injectable, so it can simply be
    // counted.
    const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, [
      'sign',
      'verify',
    ])) as CryptoKeyPair;
    const publicJwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
    const dirJwk = { kty: 'OKP', crv: 'Ed25519', x: publicJwk.x };
    const keyid = await jwkThumbprint(dirJwk);

    let fetches = 0;
    const counting = mockDirectory({ keys: [dirJwk] });
    const verifier = new AgentVerifier({
      directories: [TEST_DIR],
      fetchImpl: ((...args: Parameters<typeof counting>) => {
        fetches++;
        return counting(...args);
      }) as typeof counting,
    });

    const headers = await signHeaders({
      privateKey: kp.privateKey,
      keyid,
      url: 'https://bot.example/foo',
    });
    const req = new Request('https://bot.example/foo', { headers });

    // One cold fetch to populate the directory cache.
    await verifier.verify(req);
    expect(fetches).toBe(1);

    const cold = fetches;
    for (let i = 0; i < 50; i++) {
      const verdict = await verifier.verify(req);
      expect(verdict.status).toBe('verified');
    }

    // The whole point: warm verifies added no network calls at all.
    expect(fetches).toBe(cold);
  });
});

describe('JWK thumbprint', () => {
  it('matches the RFC 7638 §3.1 RSA known-answer', async () => {
    // The canonical example from RFC 7638.
    const n =
      '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw';
    expect(await rsaThumbprint(n, 'AQAB')).toBe('NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs');
  });
});

describe('DEFAULT_SIGNED_AGENT_DIRECTORIES', () => {
  // Mirrors the backend's curated signed-agent list, which the edge validator
  // is fed from. The SDK and the edge must trust the same directories, or a
  // request verified at one is "claimed" at the other.
  it('matches the curated directories the platform trusts', () => {
    expect(DEFAULT_SIGNED_AGENT_DIRECTORIES.map((d) => [d.directory, d.category])).toEqual([
      ['https://chatgpt.com', 'ai_crawlers'],
      ['https://agent.bot.goog', 'ai_crawlers'],
      ['https://muse.ai', 'ai_crawlers'],
      ['https://www.meta.com', 'ai_crawlers'],
      ['https://crawler.exa.ai', 'ai_crawlers'],
      ['https://exauser.crawler.exa.ai', 'ai_crawlers'],
      ['https://assistbot.duckduckgo.com', 'ai_crawlers'],
      ['https://shapbot.parallel.ai', 'ai_crawlers'],
      ['https://shap-user.parallel.ai', 'ai_crawlers'],
      ['https://you.com', 'ai_crawlers'],
      ['https://api.manus.im', 'ai_crawlers'],
      ['https://bot.webdecoy.com', 'monitoring'],
    ]);
  });

  it('does not list operator.openai.com, which no longer resolves', () => {
    expect(DEFAULT_SIGNED_AGENT_DIRECTORIES.map((d) => d.directory)).not.toContain(
      'https://operator.openai.com',
    );
  });

  it('is what a verifier fetches when no directories are configured', async () => {
    const fetched: string[] = [];
    const verifier = new AgentVerifier({
      fetchImpl: (async (url: string) => {
        fetched.push(String(url));
        return new Response(JSON.stringify({ keys: [] }), { status: 200 });
      }) as unknown as typeof fetch,
    });
    const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, [
      'sign',
      'verify',
    ])) as CryptoKeyPair;
    const jwk = (await crypto.subtle.exportKey('jwk', kp.publicKey)) as { kty: string; crv: string; x: string };
    const keyid = await jwkThumbprint({ kty: jwk.kty, crv: jwk.crv, x: jwk.x });
    const headers = await signHeaders({ privateKey: kp.privateKey, keyid, url: 'https://site.example/' });
    await verifier.verify(new Request('https://site.example/', { headers }));
    expect(fetched.sort()).toEqual(
      DEFAULT_SIGNED_AGENT_DIRECTORIES.map(
        (d) => `${d.directory}/.well-known/http-message-signatures-directory`,
      ).sort(),
    );
  });
});

// Draft 01 (draft-ietf-webbotauth-httpsig-protocol-01): a Signature-Agent
// value is a JWK Set URL and that URL is the agent's identity.
describe('Signature-Agent identity (draft 01)', () => {
  const sign = async (extra: Partial<SignOpts>) => {
    const f = await fixture();
    const headers = await signHeaders({ privateKey: f.privateKey, keyid: f.keyid, url: 'https://site.example/', ...extra });
    return { verdict: await f.verifier.verify(new Request('https://site.example/', { headers })), keyid: f.keyid };
  };

  it('agrees with the Go library on every shared resolution vector', () => {
    for (const v of resolution.valid) {
      expect(resolveSignatureAgent(v.value).identifier).toBe(v.identifier);
    }
    for (const bad of resolution.invalid) {
      expect(() => resolveSignatureAgent(bad)).toThrow();
    }
  });

  it('verifies the legacy bare-string form deployed signers still send', async () => {
    expect((await sign({ legacyAgent: 'https://bot.example' })).verdict.status).toBe('verified');
  });

  it('matches a curated origin when the agent sends its full well-known URL', async () => {
    const { verdict } = await sign({
      agentMember: '"https://bot.example/.well-known/http-message-signatures-directory"',
    });
    expect(verdict.status).toBe('verified');
  });

  it('does not lend a key to a different directory that reuses it', async () => {
    expect((await sign({ agentMember: '"https://mallory.example"' })).verdict.status).toBe('claimed');
  });

  it('does not lend an origin-curated key to another JWK Set URL on the same host', async () => {
    expect((await sign({ agentMember: '"https://bot.example/agents/other.json"' })).verdict.status).toBe('claimed');
  });

  it('ignores a member that carries parameters', async () => {
    const { verdict } = await sign({ agentMember: '"https://bot.example";type=directory' });
    expect(verdict.status).toBe('claimed');
  });

  it('cannot attribute a signature that carries no Signature-Agent', async () => {
    expect((await sign({ agentMember: null })).verdict.status).toBe('claimed');
  });

  it('refuses to follow directory redirects', async () => {
    const seen: RequestInit[] = [];
    const verifier = new AgentVerifier({
      directories: [TEST_DIR],
      fetchImpl: (async (_url: string, init: RequestInit) => {
        seen.push(init);
        return new Response(JSON.stringify({ keys: [] }), { status: 200 });
      }) as unknown as typeof fetch,
    });
    await verifier.verify(new Request('https://site.example/', { headers: { 'signature-input': 'x', signature: 'y' } }));
    verifier.warmup();
    await new Promise((r) => setTimeout(r, 0));
    expect(seen.length).toBeGreaterThan(0);
    expect(seen.every((i) => i.redirect === 'error')).toBe(true);
  });
});
