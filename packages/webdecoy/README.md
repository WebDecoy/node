<p align="center">
  <img src="https://raw.githubusercontent.com/WebDecoy/node/main/docs/assets/node-banner.png" alt="WebDecoy for Node.js: bot detection, AI agent verification and local rules" width="100%">
</p>

# @webdecoy/node

TypeScript bot detection and protection for Node.js and edge runtimes. Run honeypot tripwires, rate limits, AI crawler policies and signed-agent verification locally without an account or API key. Add optional hosted analysis and WebDecoy dashboard reporting when you need them.

[![npm version](https://img.shields.io/npm/v/@webdecoy/node.svg)](https://www.npmjs.com/package/@webdecoy/node)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

Full documentation: [docs.webdecoy.com/sdk-plugins/node-sdk](https://docs.webdecoy.com/sdk-plugins/node-sdk/). Copy-paste install snippets for every stack: [docs.webdecoy.com/installation/install-with-ai](https://docs.webdecoy.com/installation/install-with-ai/).

Want dashboard reporting? [Create a free WebDecoy account](https://app.webdecoy.com/login?intent=signup&utm_source=npm&utm_medium=package_readme&utm_campaign=node_sdk_install), add your site, and configure a server-side API key. Local rules do not require an account or key.

**[Try the Express playground in your browser](https://stackblitz.com/github/WebDecoy/node/tree/main/playgrounds/express?file=app.mjs)** · [Watch the 30-second demo](https://youtu.be/4jeuH3tKeos)

## Using a framework? Install its adapter

Most apps should install a framework adapter alongside this package. The adapters handle request mapping, client IP, monitor mode and honeytoken injection for you. Install `@webdecoy/node` too: it is where `tripwire()`, `rateLimit()` and the other rules are imported from.

| Framework | Install |
|---|---|
| Express | `npm install @webdecoy/express @webdecoy/node` ([README](https://www.npmjs.com/package/@webdecoy/express)) |
| Fastify | `npm install @webdecoy/fastify @webdecoy/node` ([README](https://www.npmjs.com/package/@webdecoy/fastify)) |
| Next.js | `npm install @webdecoy/nextjs @webdecoy/node` ([README](https://www.npmjs.com/package/@webdecoy/nextjs)) |
| Hono (Workers, Bun, Deno, Node) | `npm install @webdecoy/hono @webdecoy/node` ([README](https://www.npmjs.com/package/@webdecoy/hono)) |
| Any other server or fetch runtime | `npm install @webdecoy/node` (this page) |

## Installation

```bash
npm install @webdecoy/node
```

## Quick start

```js
import http from 'node:http';
import { WebDecoy } from '@webdecoy/node';

const wd = new WebDecoy({ apiKey: process.env.WEBDECOY_API_KEY });

http.createServer(async (req, res) => {
  const decision = await wd.protect({
    method: req.method,
    path: new URL(req.url, 'http://localhost').pathname,
    ip: req.socket.remoteAddress ?? '',
    user_agent: req.headers['user-agent'],
    headers: Object.fromEntries(
      Object.entries(req.headers).map(([name, value]) => [name, String(value)])
    ),
    timestamp: Date.now(),
  });

  // protect() returns a decision and blocks nothing itself.
  // Log decision.conclusion ('ALLOW', 'DENY', 'CHALLENGE' or 'ERROR') first;
  // refuse with a 403 when decision.allowed is false only once you are ready.
  res.end('ok');
}).listen(3000);
```

Behind a proxy, `req.socket.remoteAddress` is the proxy. Use `resolveClientIp()` from this package to read the real client address (see [Client IP behind a proxy](#client-ip-behind-a-proxy)).

### The API key is optional

`apiKey` is optional. Without it the SDK runs **local rules only** (tripwires by default, plus any rules you add), makes no network calls, and reports nothing to the dashboard. With it, the SDK also sends suspicious requests for server-side detection and reports rule hits to your dashboard.

`new WebDecoy()` does **not** read `WEBDECOY_API_KEY` from the environment by itself (only the Vercel middleware does). Pass it as `apiKey`, as above.

To get a key: sign up at [app.webdecoy.com](https://app.webdecoy.com), add your site, then create a key on the **API Keys** page. Keys start with `sk_live_` (production) or `sk_test_` (testing); any other prefix throws when the SDK is constructed. Keep the key on the server and out of committed files.

### Confirm an SSRF callback

```ts
const canary = await wd.createSSRFCanary({
  routeTemplate: '/api/fetch/:id',
  test: true,
});
await wd.reportSSRFInitiation(canary);
await applicationFetch(canary.callbackUrl);
```

The marker is property-scoped, single-use, and expires after 15 minutes. The
SDK reports only its marker ID and route template on the initiation edge.
WebDecoy never fetches a supplied URL; a finding is created only after the
matching callback arrives. Use `test: true` for controlled validation so it is
kept out of production threat metrics.

### Correlate an inert decoy credential

```ts
const created = await wd.createHoneyCredential({ test: true });
await putInDecoyConfig(created.bearer);

// Call from the decoy's delivery hook, only when that decoy is actually read.
await wd.reportHoneyCredentialRetrieval(created.handle, '/decoy/config');

const result = await wd.observeHoneyCredentialPresentation(candidate, created.handle, '/login');
```

Discard `created.bearer` after placing it in the decoy and retain only the
handle. A keyed fingerprint is registered; neither the bearer nor a candidate
credential is sent. A presentation request is made only when the candidate is
an exact local match for the inert token. Retrieval alone remains an ordinary
decoy event, and this API never blocks or grants access.

### Correlate an offensive model toolchain

Instrument an authorized model/MCP gateway with the reviewed helper. It maps
known tool names into generic families and sends only bounded counts and
digests. Raw prompts, arguments, results, targets, credentials, and run IDs are
not included. Use a deployment-held random secret of at least 32 characters for
`correlationSecret`; do not reuse an API key.

```ts
const result = await wd.reportOffensiveToolchain({
  sensor: 'mcp-gateway',
  runId: internalRunId,
  correlationSecret: process.env.WEBDECOY_CORRELATION_SECRET!,
  invocations: [
    { tool: 'nmap_scan', redactedArgumentCount: 2 },
    { tool: 'nuclei_scan', redactedArgumentCount: 1 },
  ],
});
```

One tool family is retained for coverage but does not create a correlation.
Two or more reviewed families can create a generic toolchain association. Set
`orchestrator: 'hexstrike_ai'` only inside an integration that has independently
verified the official `hexstrike-ai-mcp` orchestrator; common Nmap or Nuclei use
alone never becomes HexStrike attribution. This API records evidence and never
blocks or grants access.

### Monitor first

`protect()` only returns a decision. It never writes a response, so nothing is blocked until your code acts on `decision.allowed`. The framework adapters and `createFetchGuard()` follow the same rule: they start in **monitor mode** (`mode: 'monitor'`), record the decision and serve every request. Set `mode: 'enforce'` only after you have reviewed what would have been blocked.

## The decision

`protect(metadata, options?)` returns a `Decision`:

```ts
const decision = await wd.protect(metadata);

decision.conclusion            // 'ALLOW' | 'DENY' | 'CHALLENGE' | 'ERROR'
decision.allowed               // true for ALLOW and ERROR (fails open), false for DENY and CHALLENGE
decision.id                    // 'dec_...'
decision.isDenied()            // also isAllowed(), isChallenged(), isErrored()
decision.deniedBy('tripwire')  // whether a named rule denied the request
decision.results               // every configured rule, its state and its conclusion
decision.reason                // the deciding reason, when there is one
decision.detection             // { decision, confidence, threat_level, bot_detected, bot_type?, detection_id, rule_enforced }
decision.error                 // set when conclusion is 'ERROR'
decision.edge                  // what a WebDecoy edge validator said about this request, if one fronted it
```

Each entry in `results` has a `state`:

| `state` | Meaning |
|---|---|
| `RUN` | Evaluated, and its conclusion counts. |
| `DRY_RUN` | Evaluated; the conclusion is recorded but not enforced. |
| `NOT_RUN` | Could not evaluate because a signal it needs was absent (for example a `filter()` rule with no IP enrichment). |
| `CACHED` | Not evaluated; a prior decision for this key was reused. |

`ERROR` is not a denial. It means no verdict was reached (for example WebDecoy could not be reached, or the request had no IP), and `allowed` is `true`.

`ProtectResult` is the exported interface type for this decision.

## Local rules

Rules run in-process, in order, before any server call. The first `DENY` or `THROTTLE` decides. When you pass no `rules`, the SDK arms `tripwire()` with its built-in scanner-bait paths; pass `rules: []` to opt out.

```ts
import { WebDecoy, tripwire, rateLimit, filter } from '@webdecoy/node';

const wd = new WebDecoy({
  rules: [
    tripwire({ paths: ['/admin-backup.zip'] }), // plus built-in paths such as /.env
    rateLimit({ max: 100, window: 60 }),        // 100 requests per 60 s per IP
    filter({ expression: 'ip.tor or ip.vpn' }), // needs an apiKey (IP enrichment)
  ],
});
```

| Rule | What it does | Needs an API key? |
|---|---|---|
| `tripwire({ paths?, prefixes?, patterns?, includeDefaults?, action?, dryRun? })` | Matches requests for decoy and scanner-bait paths. | No |
| `honeytoken()` | Returns `{ path, linkHtml }`: a hidden decoy link and the path to arm with `tripwire({ paths: [path] })`. | No |
| `rateLimit({ max, window, algorithm?, keyBy?, store?, action?, dryRun? })` | Fixed or sliding window, keyed by IP by default. In-memory unless you pass a shared `store` (for example `upstashRateLimitStore()`). | No |
| `attackSignatures({ inspect?, exclude?, action?, dryRun? })` | Denies requests carrying unambiguous injection payloads. | No |
| `loginLockout({ paths?, methods?, maxFailures?, store?, network?, action?, dryRun? })` | Escalating login lockouts with network aggregation. Report failures with `recordFailure(decision.key)`. | No |
| `exploitPaths({ groups?, exclude?, action?, dryRun? })` | Denies requests for secret files, dumps and debug endpoints: `.env` variants, `.git`, cloud credential files, `/actuator`, Vite's `/@fs/`. | No |
| `webBotAuth()` | Verifies Web Bot Auth (RFC 9421) agent signatures and Personal Agent Protocol sessions, and denies impersonators of known agents. | No |
| `botPolicy({ deny, allow })` | One crawler policy that produces both your `robots.txt` and the rule that enforces it. | No |
| `filter({ expression, action?, dryRun? })` | Expressions over IP reputation and geo, such as `ip.tor` or `ip.country in ["CN", "RU"]`. | Yes |

A tripwire match is evidence, not proof of intent: link prefetchers, preview bots and your own security scanners can request a hidden or scanner-bait path. Use `dryRun: true` on a rule to observe it before enforcing.

### Rule violation delivery

Local rules decide the request before the SDK reports their events. With an API key, the SDK sends rule violations to ingest in batches. Rate limits and rule dry runs are violation events. Framework adapters mark monitor-mode violations as dry runs and omit tripwire clearance tokens. A tripwire event also carries the request's header names, `Accept-Language` and `Accept-Encoding`, so the hit joins the same actor as the client's other requests. No other header value is sent. An enforced tripwire denial can also appear in Detections.

For a long-lived SDK instance, call `getViolationDeliveryStats()` for counts of events acknowledged by ingest, failed batches, discarded events, and events waiting for an attempt. Call `await sdk.destroy()` during graceful shutdown to finish an in-flight send and attempt the remaining queue. Reporting has a fixed in-memory buffer. When the client pauses after a failure, unattempted events stay buffered. An attempted batch with an uncertain acknowledgment is discarded to avoid replaying its server-side effects.

Each event carries a unique `eventId`. Ingest stores an event once per id, so a batch that reaches it twice, for example through a proxy retry, adds no second violation and no second detection, and the repeat is still acknowledged. If the process exits without `destroy()`, the reporter keeps it open for at most one flush interval plus the request timeout to attempt the events it holds. It never keeps the process open while the client is paused after a failure. The Fastify plugin sends its remaining events when `fastify.close()` runs, and the Hono middleware hands each send to `executionCtx.waitUntil` on runtimes that provide one, such as Cloudflare Workers.

## Fetch runtimes (Bun, Deno, Workers, Astro, SvelteKit, Remix)

`createFetchGuard()` wraps the SDK for any runtime that hands you a WHATWG `Request`. It is the same implementation `@webdecoy/hono` uses.

```ts
import { createFetchGuard } from '@webdecoy/node';

const guard = createFetchGuard({ apiKey: process.env.WEBDECOY_API_KEY });

export default {
  async fetch(request: Request): Promise<Response> {
    const { response } = await guard.check(request);
    if (response) return response; // only ever set in enforce mode
    return guard.decorate(await handle(request)); // handle() is your app
  },
};
```

Options: everything in [Configuration](#configuration), plus `mode` (default `'monitor'`), `skipPaths`, `trustProxy` (default `1`), `getIP`, `honeytoken` (default on when an `apiKey` is set; injects a hidden trap link into HTML through `decorate()`) and `onBlocked`.

### Report the account and action behind a request

Pass `applicationContext` to show, beside a stored detection in the dashboard, which account and action your application saw. It needs a property-scoped API key. It never changes the score or the decision.

```ts
const { response } = await guard.check(request, undefined, {
  waitUntil: (task) => ctx.waitUntil(task),
  applicationContext: {
    requestId: crypto.randomUUID(), // the reference you write to your own log
    action: 'order.create',
    outcome: 'attempted', // checked before the handler ran
    accountRef: session?.accountId, // an opaque id, never an email
    authenticated: !!session,
  },
});
```

Resolve the session before calling `check`, from your own verified cookie or token and never from a header the visitor controls. References are 1 to 128 letters, digits, dots, underscores, colons or hyphens. A context outside that contract is left out of the report and logged as a warning; the request is still checked. `sdk.protect(metadata, { applicationContext })` takes the same option.

## Report what your application answered

WebDecoy gives its verdict before your response exists, and your code may overrule it. The dashboard can only show what happened to a request if your application says so.

The Express, Fastify, Next.js and Hono adapters report this for you. With the fetch guard, its own refusals in `enforce` mode are reported, and your code reports the rest:

```ts
const { decision, response } = await guard.check(request, undefined, { waitUntil });
if (response) return response; // the guard refused and reported it

if (needsBrowserCheck(request)) {
  guard.report(decision, 'challenged', 403, { waitUntil });
  return challengePage();
}
const served = await handle(request);
guard.report(decision, 'served', served.status, { waitUntil });
return served;
```

The answer is `'blocked'`, `'challenged'` or `'served'`. With a site-scoped key, an explicit challenge appears in Requests even when the detection was not stored. The clearance service records a graded browser-check grant. When your application reports serving a request with that recent clearance, Requests shows the first reported HTTP status and the SDK verdict. Ordinary served visits generate no extra event. A report never throws and never delays the response. `sdk.reportResponse(decision, answer, { status, waitUntil })` does the same without the guard.

### Connect a browser check to its result

When your app renders a scored WebDecoy challenge, call `guard.sdk.challengeReference(decision)` and supply the returned UUID as the renderer’s `challengeRef`. Pass the same decision to `guard.report(decision, 'challenged', 403, { waitUntil })` after selecting the response. The reference identifies one challenge across verification retries. It grants no access. Reporting ordinary responses is unchanged.

## Use the decision in Stripe Radar

`stripeMetadata(decision)` turns a decision into Stripe metadata, so a Radar rule can block or review a payment a bot created. Attach it where your server creates the payment:

```ts
import { stripeMetadata } from '@webdecoy/node';

app.post('/create-payment-intent', async (req, res) => {
  const intent = await stripe.paymentIntents.create({
    amount: 2000,
    currency: 'usd',
    metadata: { order_id: orderId, ...stripeMetadata(req.webdecoyDecision) },
  });
  res.json({ clientSecret: intent.client_secret });
});
```

With Stripe Checkout in payment mode, pass it as `payment_intent_data.metadata`. Then add rules in Radar. Custom rules need Radar Plus or Radar Pro:

```text
Block if ::webdecoy_decision:: = 'deny'
Request 3D Secure if ::webdecoy_decision:: = 'challenge'
```

| Key | Values |
|---|---|
| `webdecoy_decision` | `allow`, `challenge`, `deny` or `error` (no verdict was reached) |
| `webdecoy_rule` | The rule behind the decision, such as `forged_identity` |
| `webdecoy_automation` | `automated`, `likely_automated` or `unknown` |
| `webdecoy_identity` | `verified`, `claimed`, `forged` or `none` |
| `webdecoy_agent` | The agent it says it is, such as `Googlebot`. Trust it only when the identity is `verified`. |
| `webdecoy_behaviour` | `none`, `suspicious` or `hostile` |
| `webdecoy_detection_id` | The detection in your WebDecoy dashboard, when it was stored |

A key is left out when there is no answer for it, and a Radar comparison against a missing key never matches, so payments without the metadata are unaffected. The metadata describes the request that created the payment, not later attempts to confirm it. In `enforce` mode a denied or challenged request never reaches your handler, so these rules do their work in `monitor` mode.

## Vercel middleware: detection and clearance

One Routing Middleware file for Astro, SvelteKit, Nuxt, Remix or a static site on Vercel. It reports bots to WebDecoy and runs the clearance gate on the paths you protect, both configured from the project's environment.

```ts
// middleware.ts (project root)
export { default } from '@webdecoy/node/vercel';

export const config = {
  // Everything but static assets. Keep /.well-known: the challenge uses it.
  matcher: ['/((?!_astro/|_next/static/|favicon.ico|.*\\.(?:css|js|png|jpg|svg|webp|woff2?)$).*)'],
};
```

| Variable | Turns on | Secret? |
|---|---|---|
| `WEBDECOY_API_KEY` | Detection: bots, tripwire hits and agents the bot registry names are reported to your dashboard. From the **API Keys** page. | Yes |
| `WEBDECOY_SITE_KEY`, `WEBDECOY_SCANNER_ID` | The clearance gate, with the sensor key. From **Enforcement, Setup**. | No |
| `WEBDECOY_SENSOR_KEY` | The clearance gate. From **Enforcement, Setup**. | Yes |

Either half works without the other; with neither, every request passes. Detection starts in monitor mode (the request is served and the verdict rides on the request as `x-webdecoy-decision`, `x-webdecoy-detection-id` and `x-webdecoy-would-block`), and the gate follows the site's mode in WebDecoy, monitor until you switch it. Every failure, WebDecoy unreachable included, lets the request through. Without `WEBDECOY_API_KEY` the middleware is the clearance gate alone, exactly as before.

To customize it, use `createVercelMiddleware(options)` from `@webdecoy/node/vercel`: it takes the core [Configuration](#configuration) options (`rules`, `threatScoreThreshold`, ...), `mode`, `skipPaths`, `trustProxy` and the gate's `siteKey`, `scannerId`, `sensorKey` and `ingest`, each defaulting to the environment. `clearanceMiddleware()` is the gate alone. Next.js sites use `@webdecoy/nextjs/vercel`, the same middleware in Next's types. Guide: [Vercel middleware](https://docs.webdecoy.com/installation/vercel-middleware/).

Verify it with the reserved test User-Agent; a detection labeled **Test** appears within a few seconds:

```bash
curl -A "WebDecoy-Test/1.0" https://your-site.vercel.app/
```

## Environment variables

The SDK reads only these, and only in the features named:

| Variable | Read by |
|---|---|
| `WEBDECOY_API_KEY` | The Vercel middleware (`@webdecoy/node/vercel`, `createDetectAndGate()`), when `apiKey` is not passed. |
| `WEBDECOY_SITE_KEY`, `WEBDECOY_SCANNER_ID`, `WEBDECOY_SENSOR_KEY` | The clearance gate (`@webdecoy/node/vercel`, `createClearanceGate()`), when the matching option is not passed. |
| `WEBDECOY_INGEST` | The clearance gate, to override its ingest endpoint. Optional. |
| `NODE_ENV` | The self-hosted captcha: with `production`, a missing or default `secret` throws. |

Everywhere else `WEBDECOY_API_KEY` is a naming convention used in these docs: pass its value as `apiKey`.

## Configuration

```ts
const wd = new WebDecoy({
  apiKey: process.env.WEBDECOY_API_KEY, // optional; without it, local rules only
  rules: [tripwire()],                  // optional; default [tripwire()], [] to opt out
  apiUrl: 'https://in.webdecoy.com',    // optional (default shown)
  decisionMode: 'unified_v1',           // optional (default shown); 'legacy' for the older decision
  threatScoreThreshold: 80,             // optional minimum confidence; default 80 in legacy mode only
  timeout: 5000,                        // optional, ms (default 5000)
  enableTLSFingerprinting: true,        // optional (default true)
  tlsRejectUnauthorized: true,          // optional (default true)
  countAIReferrals: true,               // optional (default true; aggregate counts, only with an apiKey)
  checkin: true,                        // optional (default true; hourly version, runtime and monitor/enforce mode, only with an apiKey)
  debug: false,                         // optional (default false)
});
```

Also accepted: `characteristics` (what identifies the same caller for rate limits and caching; default the client IP), `decisionCache`, `webBotAuth`, `logger` (any object with `debug`/`info`/`warn`/`error`; `fromPino()` adapts pino) and `tracer` (an OpenTelemetry tracer).

`protect()` also takes per-request options: `decisionPolicy`, `threshold`, `skipLocalAnalysis` and `metadata`.

### Unified cloud decisions

Since 0.40.0 this is the default for `WebDecoy`, `createFetchGuard()`, and the Express, Fastify, Hono, and Next.js adapters: the SDK acts on the decision WebDecoy returns, and `decision.detection.decision_rule` names the one rule behind it. Set `decisionMode: 'legacy'` to keep the older ingest decision and its default 80 confidence minimum. Adapter monitor mode exposes the verdict on `webdecoyDecision` while serving the request. `decision.detection.unified_score` is the score at request time. Later enrichment can update the detection in the dashboard.

Every decision comes from a short list of rules. An attack, a request for a secret file or a forged crawler identity is blocked. A trap hit or an automated browser is challenged. A verified agent passes. A program that did nothing wrong, such as curl, is allowed by default. To challenge it as well, set `decisionPolicy: 'strict'` on routes no script has business on:

```typescript
app.use(['/login', '/signup', '/checkout'], webdecoy({ apiKey, mode: 'enforce', decisionPolicy: 'strict' }));
```

Do not set it on a whole site or an API: webhooks and uptime checks would be challenged too.

`decision.detection.verdict` has the three answers behind the decision, so your code can branch on them instead of a score:

```typescript
const { verdict } = decision.detection;

if (verdict?.behaviour.severity === 'hostile') alertSecurity(decision.id);
if (verdict?.identity.value === 'verified') serveCrawlerVersion(verdict.identity.agent);
if (verdict?.automation.value === 'automated') skipAnalytics();
```

`verdict` is absent when a local rule or an outage settled the request. An `automation` of `unknown` means nothing proves automation, not that the visitor is a person.

An explicit `threshold`, `threatScoreThreshold`, or Next.js Pages `blockThreshold` can add a minimum confidence. Cloud-eligible requests each get their own unified verdict, including repeats from the same caller. During a cloud outage or an invalid response, the request proceeds with an `ERROR` decision.

Local rules decide first. The cloud gate forwards requests with a local bot signal, TLS material, or an explicit `skipLocalAnalysis` bypass. A datacenter IP or a missing Sec-CH-UA alone stays local. With `tracer` configured, count `webdecoy.cloud.admission` by `webdecoy.cloud.decision_mode`. The `local_gate` outcome includes two booleans for the datacenter and missing Sec-CH-UA observations. `cloud` records requests handed to the client and `backoff` records calls skipped during an outage. These attributes contain only bounded outcomes and booleans.

Without an API key no request leaves your server. With one, a request goes to WebDecoy only when local analysis flags it as needing verification (or carries TLS details); that call is awaited, bounded by `timeout`, and fails open on error.

## Client IP behind a proxy

Rate limits and detections are keyed on the client address. `X-Forwarded-For` is partly written by the client, so read it only as far as your own infrastructure wrote it:

```ts
import { resolveClientIp } from '@webdecoy/node';

const ip = resolveClientIp({
  headers: req.headers,
  peer: req.socket.remoteAddress,
  trustProxy: 1, // proxies in front of this app; or 'cloudflare', 'railway', 'vercel', or your proxies' CIDRs
});
```

`trustProxy` defaults to `false` here (believe no forwarding header). The adapters accept the same option.

## Self-hosted captcha and detection engine

The SDK also ships an in-process captcha: it scores behavioral, environmental and fingerprint signals collected by [`@webdecoy/client`](https://www.npmjs.com/package/@webdecoy/client), verifies a SHA-256 proof of work, and issues a signed session token. No remote call is needed.

Mount the endpoints with your adapter (`webdecoyCaptcha` in Express, `webdecoyCaptchaPlugin` in Fastify, `createCaptchaHandler` in Next.js) or with `createCaptchaEndpoints()`. They serve `GET /__webdecoy/challenge`, `POST /__webdecoy/verify`, `POST /__webdecoy/score` and `POST /__webdecoy/token/verify`.

When the browser provides usable scroll samples, `/verify` and `/score` return an `observations` entry with the ID `large-scroll-step-v1`. It summarizes the sample count and largest step in CSS pixels for diagnostics.

The browser collector also supplies `pointer-press-provenance-v1` after at
least three eligible primary-mouse presses. This observe-only entry contains
bounded counts and ratios for pressure, fresh move-to-press approaches, and
coarse repeated placement. It never contains coordinates, selectors, targets,
DOM content, or raw paths. Touch, pen, keyboard activation, missing, truncated,
and malformed data stay unknown, and the entry never changes scoring or the
recommendation.

`hidden-page-input-v1` describes trusted pointer presses and keyboard actions
delivered while `document.visibilityState` was `hidden`. It retains at most 64
actions per page lifecycle as counts and the coarse kinds `pointer` and
`keyboard`; no keys, text, coordinates, selectors, targets, or page content are
kept. Foreground and script-dispatched events are excluded. Absence,
unsupported browsers, and malformed summaries remain `unknown`, never
`clear`. The observation has no score or recommendation effect.

The default `weighted-mean-v1` policy preserves the original SDK behavior and
is the recommended explicit policy for new integrations while the independent
human-control panel remains incomplete. Pass `onScoringComparison` to the
server adapter, `Captcha`, or `DetectionEngine` to receive that baseline and
the `noisy-or-floors-v1` score and recommendation on the server. Both scores use
your configured category weights. The noisy-OR policy applies a decisive score
floor to explicit WebDriver declarations and known driver injection signals in
enabled categories. It also applies a corroboration floor when measured
interaction and known driver findings agree.

After validating the comparison against independently labeled legitimate
controls in your traffic, pass `scoringPolicy: 'noisy-or-floors-v1'` to enforce
it for verification and token issuance. Adapter monitor mode does not make this
token decision monitor-only. The option is available on `DetectionEngine`,
`Captcha`, and every CAPTCHA server adapter; unknown policy names throw instead
of silently falling back. See the
[scoring-policy migration guide](https://github.com/WebDecoy/node/blob/main/docs/captcha-scoring-policy-migration.md)
for the evidence boundary, staged rollout, compatibility pin, and rollback.

```ts
import express from 'express';
import { webdecoyCaptcha } from '@webdecoy/express';
import { Captcha } from '@webdecoy/node';

const app = express();
app.use(express.json());
app.use(webdecoyCaptcha({
  secret: process.env.WEBDECOY_SECRET, // required in production
  scoringPolicy: 'weighted-mean-v1',
}));

const captcha = new Captcha({ secret: process.env.WEBDECOY_SECRET });

app.post('/login', async (req, res) => {
  const result = await captcha.verifyToken(req.body.webdecoy_token, req.ip);
  if (!result.valid) return res.status(403).json({ error: 'captcha failed' });
  // ...proceed
});
```

To enforce the noisy-OR policy, replace the adapter registration above with:

```ts
app.use(webdecoyCaptcha({
  secret: process.env.WEBDECOY_SECRET,
  scoringPolicy: 'noisy-or-floors-v1',
}));
```

`WEBDECOY_SECRET` is just the variable name used here; pass the value as `secret`. Generate one with `openssl rand -hex 32`. Challenge and token stores are in memory by default; for serverless or multi-instance deployments, pass shared `challengeStore` and `tokenStore` implementations.

To score signals yourself, use `new DetectionEngine(options).score(signals, context)`.

## Testing your rules

```ts
import { createTestHarness, get, expectDenied, expectAllowed } from '@webdecoy/node/testing';
import { tripwire } from '@webdecoy/node';

const wd = createTestHarness({ rules: [tripwire()] });

test('a scanner is denied and a visitor is not', async () => {
  expectDenied(await wd.protect(get('/.env')), { rule: 'tripwire' });
  expectAllowed(await wd.protect(get('/')));
});
```

The harness is offline by default: it drops any `apiKey` unless you pass `allowNetwork: true`.

## Verify the install

With an `apiKey` configured, send one request with the reserved test User-Agent:

```bash
curl -A "WebDecoy-Test/1.0" http://localhost:3000/
```

A detection labeled **Test** appears on the **Detections** page within a few seconds. Without an `apiKey` nothing is reported; the decision's `error` says so. See [Verify your install](https://docs.webdecoy.com/getting-started/verify-installation/).

## License

MIT
