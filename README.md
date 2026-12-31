<p align="center">
  <img src="docs/assets/node-banner.png" alt="WebDecoy Node.js SDK: bot detection, AI agent verification and local rules for Express, Fastify, Next.js and Hono. Example tripwire verdict shown in monitor mode." width="100%">
</p>

# WebDecoy for Node.js: Bot Detection & AI Agent Verification

Add bot detection and protection to your Node.js app with honeypot tripwires, rate limiting, AI crawler policies and signed-agent verification.

```bash
npm install @webdecoy/node
```

Use local rules without an account or API key.

For hosted analysis and dashboard reporting, [create a WebDecoy account](https://app.webdecoy.com/login?intent=signup&utm_source=github&utm_medium=readme&utm_campaign=node&utm_content=hermes_github) and configure your own API key.

[![CI](https://github.com/WebDecoy/node/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/WebDecoy/node/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/%40webdecoy%2Fnode?color=dc318c)](https://www.npmjs.com/package/@webdecoy/node)
[![TypeScript](https://img.shields.io/badge/TypeScript-types_included-3178c6)](packages/webdecoy/src/index.ts)
[![License: MIT](https://img.shields.io/badge/License-MIT-dc318c)](LICENSE)

[Quick start](#quick-start--no-api-key) · [Choose your framework](#choose-your-framework) · [Verify a detection](#verify-your-first-detection) · [SDK documentation](https://docs.webdecoy.com/sdk-plugins/node-sdk/?utm_source=github&utm_medium=readme&utm_campaign=node_sdk_install&utm_content=hermes_github) · [Examples](#examples)

## See bot requests your browser analytics can miss

A request can reach your server without running your analytics tag. Try a
controlled request first, inspect the result, then add detection to your app.
WebDecoy complements the edge controls you already use; it only observes
requests that reach its middleware.

| Try it | What you will see | What you need |
| --- | --- | --- |
| [Express browser playground](https://stackblitz.com/github/WebDecoy/node/tree/main/playgrounds/express?file=app.mjs) | Send an ordinary request and a decoy request; compare the HTTP response with the local tripwire decision. | No account or API key. |
| [Next.js 16 on Vercel](https://webdecoy.com/blog/see-bots-ai-crawlers-nextjs/?utm_source=github&utm_medium=readme&utm_campaign=node_demo_to_star&utm_content=nextjs_walkthrough) | Run the downloadable diagnostic app, send a labeled test and match its record in your dashboard. | Your own server-side WebDecoy API key for reporting. |

The [25-second Vercel proof](https://youtu.be/W_mB8VX0vk0) animates the verified
HTTP response and matching **Test → Logged, not blocked** record. This is a
controlled setup test, not real AI crawler traffic or an accuracy benchmark.

### Try Express in your browser

**[Open the Express playground in StackBlitz](https://stackblitz.com/github/WebDecoy/node/tree/main/playgrounds/express?file=app.mjs)** · **[Watch the 30-second demo](https://youtu.be/4jeuH3tKeos)**

Send an ordinary request, then a decoy request. Inspect the actual HTTP response
and local tripwire verdict. Start in monitor mode; enable enforcement explicitly
in the playground to compare the response. No WebDecoy account or API key required.
StackBlitz runs the standalone Express example in a browser Node.js runtime.
See the [playground source and local alternative](playgrounds/express/README.md).

After you have tried an example, **[star WebDecoy/node](https://github.com/WebDecoy/node)** if it is useful to you. To use it in your app, [choose your framework](#choose-your-framework) below.

[![Watch the WebDecoy Express demo: send a request and inspect the decision](docs/assets/node-demo.png)](https://youtu.be/4jeuH3tKeos)

## What you can do

| Need | Start here |
| --- | --- |
| Detect requests to hidden decoys and scanner-bait paths | [Honeypot tripwires](#why-add-tripwires) |
| Limit repeated requests to your app or API | [Local rules](#more-local-rules) and [shared rate limits](#rate-limits-across-more-than-one-process) |
| Check supported signed AI-agent identities | [Web Bot Auth and Personal Agent Protocol verification](#verify-ai-agents-web-bot-auth-and-personal-agent-protocol) |
| Publish and enforce an AI crawler policy | [One bot policy](#one-bot-policy-published-and-enforced) |
| Add browser interaction evidence to server decisions | [Client signals](#catching-a-real-browser-that-isnt-a-real-user) |
| See server-side analysis and detections in a dashboard | [Optional WebDecoy platform](#optional-the-webdecoy-platform-api-key) |

WebDecoy works alongside Cloudflare and other CDN protections. Server middleware observes requests that reach your application; requests served or blocked before it runs are outside its view. A crawler name is a claim until supported identity checks establish more.

## Choose your framework

| Your app | Package and setup |
| --- | --- |
| Express | [Express middleware](packages/express/README.md) |
| Fastify | [Fastify plugin](packages/fastify/README.md) |
| Next.js | [Next.js middleware](packages/nextjs/README.md) |
| Hono, Cloudflare Workers, Bun or Deno | [Hono middleware](packages/hono/README.md) |
| Astro, SvelteKit, Remix or another fetch handler | [`createFetchGuard()`](#any-other-fetch-runtime--no-package-needed) |
| Native `node:http` server | [`createNodeHttpGuard()`](#native-nodehttp-server) |

The middleware starts in **monitor mode**: it records verdicts without blocking requests. A local rules setup needs no cloud connection; an API key is needed to send detections to the WebDecoy dashboard.

## Quick start — no API key

```bash
npm install @webdecoy/node
```

```typescript
import { WebDecoy, tripwire, honeytoken } from '@webdecoy/node';

// A hidden decoy link + the secret path it points at.
const trap = honeytoken();

const wd = new WebDecoy({
  rules: [
    // Block any request to the honeytoken path, plus built-in scanner-bait
    // paths (/.env, /.git/config, /wp-config.php, …). Runs locally — no key.
    tripwire({ paths: [trap.path] }),
  ],
});

// Inject the invisible, rel=nofollow decoy link into your HTML. Real users
// do not encounter it in the normal UI. Inspect requests to the decoy path.
html = html.replace('</body>', `${trap.linkHtml}</body>`);
```

This creates the detector and decoy link; use the [framework middleware](#framework-integration-still-no-api-key) to inspect incoming requests. Local rules run on your server without an account or outbound calls. A tripwire hit is recorded in monitor mode and can return `403` in enforce mode.

Register your own paths, prefixes, or patterns too:

```typescript
tripwire({
  paths: ['/admin-backup.zip'],
  prefixes: ['/.git/'],
  patterns: [/\/wp-admin\//],
  includeDefaults: true, // built-in scanner-bait paths (default: true)
  action: 'DENY',        // or 'THROTTLE'
  dryRun: false,         // log only, don't block (observe before enforcing)
});
```

## Why add tripwires

Scraping frameworks can use real browsers and alter browser signals. Tripwires add evidence from requested paths alongside other detection methods.

A tripwire evaluates whether a request matches a decoy or scanner-bait path. A hit is a reason to investigate; legitimate crawlers, link scanners and accidental requests still need consideration.

- **Deterministic.** A hit isn't a probability; it's a request for a path that only exists to trap automation.
- **Reviewable.** See [false positives](#what-counts-as-a-false-positive) before enforcing; hidden links and `rel=nofollow` do not guarantee that every requester is malicious.
- **Independent of browser appearance.** A matching request still matches when the requester uses a real browser.
- **Instant.** Evaluated locally before any scoring, model, or network call.

## Framework integration (still no API key)

The middleware evaluates tripwires and other [local rules](#more-local-rules). The default monitor mode records verdicts without blocking; enable enforcement only after reviewing your traffic.

### Express

```bash
npm install @webdecoy/express @webdecoy/node
```

Install `@webdecoy/node` alongside every adapter: `tripwire()`, `rateLimit()` and the other rules are imported from it.

The SDK and adapters do not read `WEBDECOY_API_KEY` from the environment. Without an `apiKey` option they run local rules only; to report to the dashboard, pass `apiKey: process.env.WEBDECOY_API_KEY`.

```typescript
import express from 'express';
import { webdecoy } from '@webdecoy/express';
import { tripwire, rateLimit } from '@webdecoy/node';

const app = express();

app.use(
  webdecoy({
    // No apiKey → purely local rules (tripwires + rate limiting).
    rules: [
      tripwire({ paths: ['/.env', '/wp-config.php'] }),
      rateLimit({ max: 100, window: 60 }),
    ],
    skipPaths: ['/health', '/public'],
  })
);
```

Fastify (`@webdecoy/fastify`), Next.js (`@webdecoy/nextjs`) and Hono (`@webdecoy/hono`) expose the same rule-based middleware.

### Verify your first detection

After mounting the Express middleware above, log `req.webdecoyDecision` from a route after the middleware, then send a controlled request to your **local development app**:

```bash
curl -i http://localhost:3000/.env
curl -i http://localhost:3000/
```

The first request should produce a tripwire verdict; inspect `req.webdecoyDecision?.deniedBy('tripwire')` and `.results`. Monitor mode leaves your route’s HTTP response unchanged, so a `200` or `404` alone does not tell you whether a rule matched. Compare the ordinary `/` request too. Review real traffic before choosing `mode: 'enforce'`.

Need the cloud dashboard? Configure your own API key. A keyless local verdict is not a cloud detection.

### Hono — Workers, Bun, Deno

```bash
npm install @webdecoy/hono @webdecoy/node
```

```typescript
import { Hono } from 'hono';
import { webdecoy } from '@webdecoy/hono';
import { tripwire } from '@webdecoy/node';

const app = new Hono();
app.use('*', webdecoy({ rules: [tripwire()], skipPaths: ['/health'] }));
```

`c.get('webdecoy')` carries the decision — in monitor mode, which is the default,
that is the only place the verdict surfaces.

### Any other fetch runtime — no package needed

Bun, Deno, Astro, Nitro, SvelteKit and Remix all hand you a WHATWG `Request` and
want a `Response`. `createFetchGuard()` is the same implementation the Hono
adapter wraps:

```typescript
import { createFetchGuard, tripwire } from '@webdecoy/node';

const guard = createFetchGuard({ mode: 'enforce', rules: [tripwire()] });

export default {
  async fetch(request: Request): Promise<Response> {
    const { response } = await guard.check(request);
    if (response) return response;              // denied
    return guard.decorate(await handle(request)); // injects the honeytoken link
  },
};
```

### Native `node:http` server

Use `createNodeHttpGuard()` from `@webdecoy/node` in a plain Node.js server.
The guard defaults to monitor mode and returns the verdict to your handler.

```typescript
import { createServer } from 'node:http';
import { createNodeHttpGuard, tripwire } from '@webdecoy/node';

const guard = createNodeHttpGuard({ rules: [tripwire()], skipPaths: ['/health'] });

createServer(async (req, res) => {
  const outcome = await guard.check(req);
  if (outcome?.response) {
    const { status, headers, body } = outcome.response;
    res.writeHead(status, headers).end(JSON.stringify(body));
    return;
  }
  if (outcome?.decision.deniedBy('tripwire')) {
    console.info('Tripwire matched', outcome.decision.id);
  }
  res.end('OK');
}).listen(3000);
```

The request body stays available to your application. Set `mode: 'enforce'`
once you've reviewed the verdicts. When a trusted reverse proxy sits in front
of your server, configure [`trustProxy`](#client-ip-behind-a-proxy) for that proxy.

## More local rules

Rules run locally (no API key) before any server verification; the first `DENY`/`THROTTLE` wins and short-circuits the request.

```typescript
import { WebDecoy, rateLimit, tripwire, filter } from '@webdecoy/node';

const wd = new WebDecoy({
  rules: [
    rateLimit({ max: 100, window: 60 }),                        // 100 req / 60s per IP
    tripwire({ paths: ['/.env', '/wp-config.php'] }),           // honeypot paths
    filter({ expression: 'ip.tor or ip.vpn', action: 'DENY' }), // needs an API key (IP enrichment)
  ],
});
```

- **`rateLimit({ max, window, algorithm?, action?, keyBy?, store? })`** — fixed or sliding window, keyed by IP (or a custom function). No key. See [shared rate limits](#rate-limits-across-more-than-one-process) before you run two replicas.
- **`tripwire({ paths?, prefixes?, patterns?, includeDefaults? })`** — deterministic honeypot-path detection. No key.
- **`webBotAuth({ onImpersonation?, onClaimed?, allowCategories? })`** — verify AI-agent signatures (Web Bot Auth / RFC 9421, and Personal Agent Protocol sessions) locally; deny impersonators of known agents. No key.
- **`filter({ expression, action? })`** — an expression language over IP reputation/geo (e.g. `ip.tor`, `ip.country in ["CN", "RU"]`). Requires an API key for enrichment.
- **`attackSignatures({ inspect?, exclude?, action? })`** — deny requests carrying unambiguous injection payloads. No key. See [attack signatures](#attack-signatures).
- **`exploitPaths({ groups?, exclude?, action?, dryRun? })`** — deny requests for secret files, dumps and debug endpoints (`.env` in every variant, `.git`, cloud credential files, `docker-compose.yml`, `/actuator`, Vite's `/@fs/`). No key. See [exploit paths](#exploit-paths).
- **`loginLockout({ paths?, maxFailures?, store? })`** — escalating login lockouts (10 minutes, an hour, a day) with /24 and /64 network aggregation. You report failed logins; the rule refuses the next attempts. No key. See [login lockouts](#login-lockouts).

## Verify AI agents (Web Bot Auth and Personal Agent Protocol)

Some AI agents support **cryptographically signed** requests
([Web Bot Auth](https://datatracker.ietf.org/wg/webbotauth/about/), RFC 9421).
Personal agents that act for one user, such as Meta's Muse, also send a
[Personal Agent Protocol](https://personalagentprotocol.org/docs/1.0/spec)
(Poppy) session on each request. WebDecoy verifies both **locally**, on Node and
on the edge, with no API key and no network on the warm path, so you can tell a
real verified agent from someone forging its identity.

```typescript
import { WebDecoy } from '@webdecoy/node';

const wd = new WebDecoy({});

const verdict = await wd.detectBot(request); // a WHATWG Request, or { method, url, headers }
// verdict.status: 'verified' | 'impersonation' | 'claimed' | 'none'
if (verdict.status === 'impersonation') return new Response('Forbidden', { status: 403 });
if (verdict.status === 'verified') console.log('verified agent:', verdict.agentName, verdict.category);
// verdict.protocol: 'web_bot_auth' | 'poppy' | 'both'
// verdict.delegated: true when a Poppy session says the agent acts for a user
```

A delegated session never identifies the user, and it is not permission to buy,
refund or change anything on their behalf: keep your own checks on those actions.
Trusted signers are curated: 12 Web Bot Auth directories
(`DEFAULT_SIGNED_AGENT_DIRECTORIES`) and Muse's Poppy client
(`DEFAULT_POPPY_AGENTS`). Only those are ever fetched.

Or drop it into the rules engine to deny impersonation automatically:

```typescript
const wd = new WebDecoy({ rules: [webBotAuth()] }); // denies known-agent impersonation
```

Full guide: [**Verify AI agents with Web Bot Auth in Next.js**](docs/verify-ai-agents-web-bot-auth.md).

[Run the signed-agent proof](playgrounds/signed-agent/README.md): generated Ed25519
signatures, a tampered target, an expired signature, an unknown signer and an
unsigned control. Uses the published SDK with a controlled public-key directory;
no provider traffic or detection-accuracy claim.

## Clearance enforcement on Vercel

With a WebDecoy account, the paths you protect can require a clearance token, checked in middleware before the page renders. A real browser earns one automatically; a scraper that never runs JavaScript never gets the page. It works with any framework on Vercel, follows the site's WebDecoy mode (monitor until you switch to enforce) and fails open.

```typescript
// middleware.ts (Astro, SvelteKit, Nuxt, Remix, static)
export { default } from '@webdecoy/node/vercel';

// middleware.ts (Next.js)
import { withClearance } from '@webdecoy/nextjs';
export default withClearance();
```

Set `WEBDECOY_SITE_KEY`, `WEBDECOY_SCANNER_ID` and `WEBDECOY_SENSOR_KEY` from **Enforcement, Setup**. Full guide: [Vercel middleware](https://docs.webdecoy.com/installation/vercel-middleware/).

## What counts as a false positive?

Tripwire matching is deterministic, but a match does not guarantee malicious intent. Review these edge cases before enforcing:

- **The honeytoken link** is rendered hidden and `rel=nofollow`, outside your normal sitemap and navigation. Those properties reduce ordinary discovery; they do not guarantee that legitimate software will never request it, or that a scraper will follow it.
- **Aggressive link-prefetchers and unfurl/preview bots** (e.g. some browsers' speculative prefetch, chat link previews) *can* fetch a hidden link. If you serve link previews or use prefetching, start with `dryRun: true` to measure before enforcing, or scope the trap to paths those bots won't touch.
- **The default scanner-bait paths** (`/.env`, `/.git/config`, …) can also be requested by your own security scanners, uptime checks or users troubleshooting a site. Exclude known legitimate activity or run `dryRun` first.

The honest rule of thumb: enforce tripwires you control the surface of, and use `dryRun` to observe any path you're unsure about.

## Optional: the WebDecoy platform (API key)

The local rules above run without an account. Add an API key to turn on the hosted platform when you want deeper detection and visibility:

- **`protect()`** — full server-side analysis (a threat score + allow/block/challenge decision), not just local rules.
- **TLS fingerprinting** — when you pass the client's TLS ClientHello details in `tls_info`, the server computes a JA3 fingerprint, matches it against known automation (curl, wget, Selenium, …) and checks it against the claimed browser (TLS↔UA mismatch). The adapters do not fill `tls_info`, because Node does not expose the client's ClientHello; this applies when your own TLS terminator can supply it.
- **IP enrichment** — reputation, geo, and Tor/VPN/proxy/hosting detection that powers `filter()` expressions.
- **Dashboard & analytics** — every tripwire hit and violation, tracked over time.

```typescript
import { WebDecoy } from '@webdecoy/node';

const wd = new WebDecoy({
  apiKey: process.env.WEBDECOY_API_KEY, // not read automatically: pass it
});

const result = await wd.protect({
  method: 'GET',
  path: '/api/data',
  ip: '203.0.113.42',
  user_agent: req.headers['user-agent'],
  headers: req.headers,
  timestamp: Date.now(),
});

// result.conclusion: 'ALLOW' | 'DENY' | 'CHALLENGE' | 'ERROR'.
// protect() blocks nothing itself; refuse only once you have reviewed decisions.
if (!result.allowed) {
  return res.status(403).json({ error: 'Access denied' });
}
```

### Confirm an SSRF callback

For a route that intentionally performs a server-side fetch, mint a short-lived
canary and report its initiation immediately before the fetch:

```typescript
const canary = await wd.createSSRFCanary({
  routeTemplate: '/api/fetch/:id',
  test: true, // controlled validation; excluded from production threat metrics
});

await wd.reportSSRFInitiation(canary);
await applicationFetch(canary.callbackUrl);
```

Use the callback URL only as the controlled destination for the fetch you are
testing. WebDecoy never fetches a supplied URL. A confirmed finding requires
both the trusted initiation and the matching single-use callback within 15
minutes; either edge alone is not confirmed SSRF. Open the callback detection
in WebDecoy to see its **Correlated activity** evidence.

### Correlate an inert decoy credential

Create a credential that grants no access, place its bearer in a decoy, and
keep only the safe handle after placement:

```typescript
const created = await wd.createHoneyCredential({ test: true });
await putInDecoyConfig(created.bearer);

// Call from the decoy's delivery hook, only when that decoy is actually read.
await wd.reportHoneyCredentialRetrieval(created.handle, '/decoy/config');

// Run only after your application has parsed a credential candidate.
const result = await wd.observeHoneyCredentialPresentation(
  candidate,
  created.handle,
  '/login',
);
```

The bearer and every non-matching candidate remain local. WebDecoy receives
only the property-scoped token ID and keyed fingerprint, and the presentation
event is sent only after an exact constant-time local match. Retrieval alone
does not create a reuse finding. The SDK never authorizes this token, applies a
block, or gives it access to a provider or financial account.

### Getting an API key

1. Sign up at [app.webdecoy.com](https://app.webdecoy.com)
2. Add your site
3. Create an API key on the **API Keys** page (`sk_live_` for production, `sk_test_` for testing)

## How it works

| Tier | What | Needs a key? |
|------|------|:---:|
| **0 — Tripwires** | Requests for decoy and scanner-bait paths match before any scoring (recorded in monitor mode, refused in enforce mode). Deterministic matching; see [false positives](#what-counts-as-a-false-positive). | No |
| **1 — Local analysis** | Fast on-server heuristics: suspicious/missing headers, datacenter IPs, known bot user-agents, missing `Sec-CH-UA`. | No |
| **2 — Server verification** | Known-bot database, IP reputation, GeoIP (Tor/VPN/proxy), and JA3 TLS fingerprinting with TLS↔UA mismatch when `tls_info` is supplied. | Yes |

## Packages

| Package | Version | Description |
|---------|---------|-------------|
| [@webdecoy/node](https://www.npmjs.com/package/@webdecoy/node) | [![npm](https://img.shields.io/npm/v/@webdecoy/node.svg)](https://www.npmjs.com/package/@webdecoy/node) | Core SDK + local rules (tripwire, rateLimit, filter) |
| [@webdecoy/express](https://www.npmjs.com/package/@webdecoy/express) | [![npm](https://img.shields.io/npm/v/@webdecoy/express.svg)](https://www.npmjs.com/package/@webdecoy/express) | Express.js middleware |
| [@webdecoy/fastify](https://www.npmjs.com/package/@webdecoy/fastify) | [![npm](https://img.shields.io/npm/v/@webdecoy/fastify.svg)](https://www.npmjs.com/package/@webdecoy/fastify) | Fastify plugin |
| [@webdecoy/nextjs](https://www.npmjs.com/package/@webdecoy/nextjs) | [![npm](https://img.shields.io/npm/v/@webdecoy/nextjs.svg)](https://www.npmjs.com/package/@webdecoy/nextjs) | Next.js middleware |
| [@webdecoy/hono](https://www.npmjs.com/package/@webdecoy/hono) | [![npm](https://img.shields.io/npm/v/@webdecoy/hono.svg)](https://www.npmjs.com/package/@webdecoy/hono) | Hono middleware (Workers, Bun, Deno) |
| [@webdecoy/client](https://www.npmjs.com/package/@webdecoy/client) | [![npm](https://img.shields.io/npm/v/@webdecoy/client.svg)](https://www.npmjs.com/package/@webdecoy/client) | Browser-side signal collector |

## Browser session clearance

`@webdecoy/client` 0.18.5 or later keeps browser clearance renewing during long
sessions, including startup with an existing cookie. It coalesces repeated
startup, bounds mint failures with a timeout and backoff, and stops automatic
attempts when the server refuses clearance. Application fetch/XHR requests are
not intercepted or replayed globally. Version 0.19.0 adds an opt-in
`createClearanceFetch()` helper for one GET/HEAD retry through your own clearance
flow; mutations and policy refusals never recover automatically. See the [browser client guide](packages/client/README.md#session-clearance).

## One bot policy, published and enforced

`botPolicy()` produces both the `robots.txt` you publish and the rule that
enforces it, from one object — so they cannot drift:

```typescript
import { WebDecoy, botPolicy } from '@webdecoy/node';

const policy = botPolicy({
  deny: ['training_crawler'],     // or 'ai', a category, or an agent name
  allow: ['perplexitybot'],
});

app.get('/robots.txt', (_req, res) => res.type('text/plain').send(policy.robotsTxt()));

const wd = new WebDecoy({ rules: [policy.rule()] });
```

A `robots.txt` that disallows GPTBot while the middleware lets it through is a
policy you believe is in force and is not. The reverse — enforcing against a
crawler the published file invites — is how a site quietly leaves a search index.

`robots.txt` is a request, honoured at the crawler's discretion. The registry
records whether each operator *documents* honouring it, and the generated file
names the ones in your deny set that do not:

```
# These do not document honouring robots.txt, so the lines below are a
# request only. The bots() rule is what actually stops them:
#   ByteSpider (ByteDance)
#   Webz.io (Webz.io)
```

`policy.unenforceable` is the same list, in code. Requires no API key.

## Catching a real browser that isn't a real user

A Playwright-driven Chrome that browses only the links a human would presents a
genuine fingerprint, follows no hidden links and requests no honeypot paths — the
one thing a tripwire cannot see. What it cannot fake is having a person behind
it.

```typescript
import { MemoryClientSignalStore, clientSignals, tripwire } from '@webdecoy/node';

const signalStore = new MemoryClientSignalStore();

app.use(webdecoyCaptcha({ secret: process.env.WEBDECOY_SECRET, signalStore }));
app.use(webdecoy({
  rules: [
    tripwire(),                                          // intent — deterministic
    clientSignals({ store: signalStore, dryRun: true }), // interaction — probabilistic
  ],
}));
```

Configure the browser client to score against the same HTTPS origin as the
protected application. After verifying the browser's proof and committed signals,
`/score` stores the verdict and sends a host-only, HttpOnly cookie. Subsequent
requests can use the verdict through `clientSignals()` for up to 15 minutes.
Set `clientSignals({ store: signalStore, siteKey })` when multiple site keys
share one request host.

**A request with no session is `NOT_RUN`, never a denial** — curl and Googlebot
both send nothing, and scoring silence would deny exactly the crawlers you most
need to keep. This augments the keyless rules; it does not replace them.

Full guide: [**Catching a real browser that isn't a real user**](docs/client-signals.md).

Before changing an embedded CAPTCHA scoring policy, follow the
[scoring-policy migration and rollback guide](docs/captcha-scoring-policy-migration.md).
It keeps new observations comparison-only until independent evidence supports
promotion and preserves an explicit compatibility pin for fast rollback.

## Attack signatures

Tripwires catch scanners by the path they ask for. `attackSignatures()` looks at
what they send:

```typescript
attackSignatures({
  inspect: ['path', 'query'],  // default; 'body' and 'headers' are opt-in
  exclude: ['traversal'],      // signature ids
  dryRun: false,
});
```

**This is not a WAF, and should not become one.** A WAF's value is breadth, and
breadth is bought with false positives. This is a small curated set — SQL
injection, XSS, traversal, command injection, `${jndi:` — chosen because each has
no innocent reading in a path or query string. It composes with the deterministic
signals: a request carrying an injection payload *and* walking into a tripwire is
much stronger evidence than either alone.

Bodies and headers are off by default, because a CMS saving an article and a URL
passed as a query parameter both legitimately contain things that look like
attacks. Turn them on with `dryRun: true` first. The `Cookie` header is never
inspected at all — session tokens are opaque, and one that trips a signature logs
a user out for a reason nobody can explain.

## Exploit paths

`tripwire()` matches a short list of exact bait paths. `exploitPaths()` covers the
probes that come in a hundred disguises: `/.env.production`, `/api/.env`,
`/%2eenv`, `/.git/HEAD`, `/credentials.json`, `/docker-compose.yml`,
`/@fs/etc/passwd`, `/actuator/env`.

```typescript
const sdk = new WebDecoy({
  // tripwire() first, so a bait path it names is reported as a tripwire.
  rules: [tripwire(), exploitPaths({ dryRun: true }), attackSignatures()],
});
```

Groups are `secret_files`, `backups_and_logs` and `exploit_paths`; `exclude`
takes pattern ids (`EXPLOIT_PATH_PATTERN_IDS`), for example `['sql_dump']` if
your app really serves `.sql` files. Only the path is inspected, decoded at most
twice. Root-only names stay root-only, runtime config such as `/env.json` is never
matched, and Vite's `/@fs/` and `/@id/` are skipped when `NODE_ENV` is
`development`, where they are the dev server's own requests.

## Login lockouts

Your login handler knows whether the password was right; the SDK does not. So
`loginLockout()` is a rule plus two calls you make from the handler:

```typescript
const lockout = loginLockout({ paths: ['/login'] });
const sdk = new WebDecoy({ rules: [tripwire(), lockout] });

app.post('/login', async (req, res) => {
  const ok = await checkPassword(req.body);
  const key = req.webdecoyDecision?.key; // the decision's caller key
  if (ok) await lockout.recordSuccess(key);
  else await lockout.recordFailure(key);
  // ...
});
```

- Five failures in 15 minutes lock the caller out for 10 minutes, then an hour,
  then a day. The ladder resets after a quiet day.
- Failures also count for the caller's network (/24 or /64). A network is locked
  at 20 failures, and only when at least three addresses failed, so one person
  behind a NAT cannot lock out everyone sharing it. `network: false` turns this off.
- Only `POST` to `paths` is refused, as a 429 with `Retry-After`. The login page
  itself still loads. `action: 'DENY'` for a 403, `dryRun: true` to watch first.
- `recordSuccess()` clears the count, not the ladder. `unlock(key)` lifts
  everything for a caller and its network.
- The caller is the decision's characteristic key (the IP unless you set
  `characteristics`), the same key `rateLimit()` uses.

State is in memory by default. With more than one process, pass a shared
`store`: any object with `get(key)`, `set(key, value, ttlSeconds)` and
`delete(key)`, sync or async, for example a thin wrapper over Redis.

## Rate limits across more than one process

`rateLimit()` counts in this process's memory by default. That is correct for a
single process and wrong the moment you run two: the effective limit becomes
`max × instances`, and on Vercel or Lambda it also resets on every cold start.

Point the rule at a shared store to make one limit one limit:

```typescript
import { rateLimit, upstashRateLimitStore } from '@webdecoy/node';

const store = upstashRateLimitStore({
  url: process.env.UPSTASH_REDIS_REST_URL!,
  token: process.env.UPSTASH_REDIS_REST_TOKEN!,
});

const wd = new WebDecoy({
  rules: [rateLimit({ max: 100, window: 60, store })],
});
```

Upstash speaks Redis over HTTP, so this works on Vercel Edge, Cloudflare Workers
and Deno, where an ordinary Redis client cannot open a socket. It uses `fetch`
directly — no `@upstash/redis` dependency.

If Redis is unreachable the store **fails open** and the request is allowed; pass
`onError: 'closed'` to deny instead. Either way the outcome appears in
`decision.results`, so it does not look like a normal evaluation.

Any object implementing `RateLimitStore` works. A store that returns promises is
consumed during `protect()`'s async pre-fetch; a `sync` store is consumed inline.
The synchronous `evaluateRules()` cannot consume a networked store, and reports
`NOT_RUN` rather than allowing silently.

## Client IP behind a proxy

Rate limits, IP enrichment and every detection we record are keyed on the caller's address, so it matters that the address is real. `X-Forwarded-For` is written by the client for the first hop — the leftmost value in it is whatever the caller decided to send — so the middleware believes it only as far as you say it should, counted from the **right** of the chain, which is the end your own infrastructure wrote.

```typescript
app.use(webdecoy({
  trustProxy: 1,   // one proxy in front of this app
}));
```

| `trustProxy` | Meaning |
|---|---|
| `false` | Read no forwarding headers. The socket address is the client. |
| `1`, `2`, … | The number of proxies between the client and this app. |
| `'cloudflare'` | Use `CF-Connecting-IP`. Only safe if the origin is unreachable except through Cloudflare. |
| `['10.0.0.0/8', …]` | CIDRs of proxies you run. The chain is walked right to left and the first address that isn't yours is the client. |

**Defaults.** Express and Fastify defer to `req.ip` / `request.ip`, which already honour the framework's own trust-proxy setting and otherwise resolve to the socket address — so if you've configured `app.set('trust proxy', …)` there's nothing to do here. Next.js middleware has no socket to fall back on, so it defaults to `1` trusted hop, which is correct on Vercel and on any single-proxy deployment.

If your app sits behind a proxy and neither of those is configured, set `trustProxy` — otherwise every request is attributed to the proxy and rate limits apply to your whole site at once.

The same option is accepted by `webdecoyCaptcha()` / `createCaptchaHandler()`, and `getIP` still overrides all of it. To derive the address yourself the same way, `@webdecoy/node` exports `resolveClientIp()`, `normalizeIp()` and `ipInCidr()`.

## Configuration (platform options)

```typescript
const wd = new WebDecoy({
  apiKey: process.env.WEBDECOY_API_KEY,    // optional — only for platform features
  apiUrl: 'https://in.webdecoy.com',       // optional (this is the default)
  enableTLSFingerprinting: true,           // optional (default: true)
  threatScoreThreshold: 80,                // optional minimum confidence; default 80 in legacy mode only
  timeout: 5000,                           // optional, ms (default: 5000)
  debug: false,                            // optional (default: false)
  tlsRejectUnauthorized: true,             // optional (default: true)
});
```

## API reference

### `tripwire(config?)` / `honeytoken(options?)`

Deterministic honeypot-path detection. `tripwire()` returns a `Rule` for the `rules` array; `honeytoken()` returns `{ path, linkHtml }` — a hidden decoy link and the tripwire path it points at.

### `rateLimit(config)` / `filter(config)`

Additional local rules for the `rules` array. `filter()` requires an API key for IP enrichment.

### `webBotAuth(config?)` / `detectBot(request)`

Local Web Bot Auth (RFC 9421) and Personal Agent Protocol verification. `webBotAuth()` returns a `Rule` that denies agent impersonation; `detectBot(request)` returns the verdict directly for custom handling. See the [Web Bot Auth guide](docs/verify-ai-agents-web-bot-auth.md). Exports: `DEFAULT_SIGNED_AGENT_DIRECTORIES`, `DEFAULT_POPPY_AGENTS`; types `AgentVerdict`, `AgentStatus`, `AgentCategory`, `WebBotAuthConfig`, `AgentVerifierOptions`, `SignedAgentDirectory`, `PoppyAgentSource`.

### `protect(metadata, options?): Promise<Decision>`

Full analysis of a request. Returns a typed decision:

```typescript
const d = await wd.protect(metadata);

d.conclusion            // 'ALLOW' | 'DENY' | 'CHALLENGE' | 'ERROR'
d.allowed               // true for ALLOW and ERROR (fail open)
d.id                    // 'dec_…', correlates with the dashboard
d.isDenied()            // narrowing helpers
d.deniedBy('tripwire')  // which rule, without string-matching
d.results               // every rule, in order, and what it concluded
d.detection             // the service's response, as before
d.edge                  // what the edge validator said
```

`results` is the part worth knowing about. Every configured rule appears, with a
`state`:

| `state` | Meaning |
|---|---|
| `RUN` | Evaluated, and its conclusion counts. |
| `DRY_RUN` | Evaluated; conclusion recorded but not enforced. |
| `NOT_RUN` | Could not evaluate — a signal it needs was absent (a `filter()` with no IP enrichment, a `webBotAuth()` on a request with no host). |
| `CACHED` | Not evaluated; a prior decision for this key was reused. |

`NOT_RUN` is the one that used to be invisible: such a rule reported ALLOW, which
reads as "checked and fine" rather than "never checked". A dry-run rule that
matched reports `conclusion: 'DENY'` with `state: 'DRY_RUN'` — what it *would*
have done is the reason you turned it on.

`ERROR` is not a synonym for `DENY`. It means no verdict was reached, and the
request is allowed through.

### `characteristics` — what counts as the same caller

Rate limits and the decision cache key on the client IP by default. On an
authenticated API that is usually the wrong subject:

```typescript
const wd = new WebDecoy({
  characteristics: [(ctx) => ctx.headers['x-api-key']],
  rules: [rateLimit({ max: 100, window: 60 })],
});
```

Built-ins are `'ip'`, `'path'`, `'method'`, `'userAgent'`; a function derives
anything else. A rule's own `keyBy` still wins. If a characteristic is absent on
a request the key falls back to the IP, rather than bucketing every request
missing that field together.

All TypeScript types are exported (`WebDecoyConfig`, `RequestMetadata`, `ProtectResult`, `Rule`, `TripwireConfig`, `RateLimitConfig`, `FilterConfig`, `Honeytoken`, …).

## Testing your rules

```typescript
import { createTestHarness, get, expectDenied, expectAllowed } from '@webdecoy/node/testing';
import { tripwire } from '@webdecoy/node';

const wd = createTestHarness({ rules: [tripwire()] });

test('a scanner is denied and a visitor is not', async () => {
  expectDenied(await wd.protect(get('/.env')), { rule: 'tripwire' });
  expectAllowed(await wd.protect(get('/')));
});
```

The harness is **offline by default** — an API key in the environment is ignored
unless you pass `allowNetwork: true`, so a unit test never turns into a live call
or files test traffic as a real detection. Each harness gets its own rule state,
so rate-limit counters do not leak between cases.

`protectMany(sdk, request, n)` runs a rate limit to its edge without sleeping.
Assertion failures print every rule and its state, because "expected false to be
true" tells you nothing about which of six rules was supposed to fire.

## Logging

Diagnostics default to `console`, with everything below `warn` gated on `debug`.
Pass any object with `debug`/`info`/`warn`/`error`:

```typescript
new WebDecoy({ logger: myLogger });
new WebDecoy({ logger: fromPino(pino()) });  // pino's argument order is reversed
```

`fromPino()` exists because passing a pino instance directly type-checks and then
silently drops every structured field.

## Tracing

Pass an OpenTelemetry tracer and `protect()` emits a span, with a child span for
rule evaluation:

```typescript
import { trace } from '@opentelemetry/api';

new WebDecoy({ tracer: trace.getTracer('webdecoy') });
```

The tracer is **injected, not imported** — this package has no dependencies and
runs on Workers and Vercel Edge, where a stray transitive import is expensive.
The `Tracer` type is a structural subset of OpenTelemetry's, so
`trace.getTracer()` satisfies it with no adapter. Omit it and there are no spans,
no dependency, and no behaviour change.

Attributes are the questions an operator actually asks: `decision.id` (which
joins the span to the dashboard row), `decision.conclusion`, `decision.rule`,
`rules.evaluated`, and `webdecoy.remote` — whether the request cost a round trip
to ingest or was settled locally.

A tracer that throws cannot fail a request. Observability that can take the
request path down is worse than none.

## Examples

See [examples](./examples) for complete working setups — e.g. [express-basic](./examples/express-basic).

Small examples that run locally without an API key: [Express](./examples/express), [Fastify](./examples/fastify), [Next.js](./examples/nextjs) and [Hono](./examples/hono).

The [Astro SSR and Fastify playground](./playgrounds/astro-fastify) shows which requests reach the Node origin and how to verify monitor-mode decisions locally.

## FAQ

**Will this slow down my app?** Local rules (tripwires, in-memory rate limiting) run in-process and make no network calls. With an API key, a request goes to WebDecoy only when local analysis flags it for verification; that call is awaited, bounded by `timeout` (default 5000 ms), and fails open. Requests local analysis does not flag make no call.

**What if the WebDecoy service is down?** Local rules are unaffected (they never call out). Platform `protect()` fails open by default, so requests continue.

**Behind a CDN or load balancer?** Yes, but tell the middleware how many proxies are in front of it. See [Client IP behind a proxy](#client-ip-behind-a-proxy).

## Support

- **Website**: [webdecoy.com](https://webdecoy.com)
- **Dashboard**: [app.webdecoy.com](https://app.webdecoy.com)
- **Issues**: [github.com/WebDecoy/node/issues](https://github.com/WebDecoy/node/issues)
- **Email**: support@webdecoy.com

## Contributing

Contributions welcome — please read the [Contributing Guide](./CONTRIBUTING.md) first.

## License

MIT — see [LICENSE](./LICENSE).
