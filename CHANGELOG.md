# Changelog

All notable changes to the Web Decoy Node.js SDK will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.56.1] - 2026-12-30

### Added

- WebDecoy now recognizes 24 more bots and crawlers, including OctenSearchBot, HyperfeedBot, ConareBot and SubspaceBot. The registry now covers 544 agents.

## [0.56.0] - 2026-12-29

### Added

- When the Vercel clearance validator refuses a visitor, the page shows a Reference ID. Look the ID up in your WebDecoy dashboard to see why the visitor was refused. If you add a contact address in **Enforcement > Setup**, the page also links to it, so a person refused by mistake can reach you.

### Changed

- The refused page now says "We could not verify your browser" instead of "Checking your browser", and shows the current WebDecoy logo.

## [0.55.1] - 2026-12-27

### Added

- The bot registry names 18 more agents (520 in total), including ContextDevBot, SitemappedBot, CartographerBot, MapTheNetBot and Archive Team's ArchiveBot.

## [0.55.0] - 2026-12-23

### Security

- The Vercel clearance validator accepts a clearance cookie only from the browser that earned it when the cookie carries a browser binding. A mismatch means the visitor is checked again. The binding compares the User-Agent, never the IP address, so a visitor who changes networks or uses a VPN keeps their clearance. Cookies without a binding work as before.

## [0.54.0] - 2026-12-23

### Added

- Call `sdk.challengeReference(decision)` when rendering a scored browser check to connect the page to the challenge reported for that decision.

## [0.53.0] - 2026-12-23

### Added

- `stripeMetadata(decision)` turns a decision into Stripe metadata. Attach it when you create a payment and your Radar rules can act on it, for example `Block if ::webdecoy_decision:: = 'deny'`. It holds no IP address or User-Agent and makes no network call.

## [0.52.0] - 2026-12-23

### Added

- The Vercel clearance validator's challenge page can offer hosted FCaptcha. When a scored browser check needs more proof and the site is connected to hosted FCaptcha, the visitor gets a button to confirm they are human instead of a refusal. If your site sets a Content Security Policy on that page, allow `https://fcaptcha.webdecoy.com` in `script-src` and `connect-src`, and `blob:` in `worker-src`.

## [0.51.2] - 2026-12-22

### Security

- Web Bot Auth verification refuses a signature that covers the same component twice or more than 32 components, and a request with more than 4 such signatures. Repeated components could make one request use far more memory than its size. This applies to the SDK's own check and to the Vercel clearance validator. Real agents send one signature over a few components and are not affected.

## [0.51.1] - 2026-12-22

### Fixed

- `@webdecoy/node/vercel` and `@webdecoy/nextjs/vercel` now pass the platform's `waitUntil` to detection, so a tripwire hit is delivered before the function is frozen. `withWebDecoy`, `createFetchGuard` and the other adapters already did this.

## [0.51.0] - 2026-12-22

### Added

- Reports carry the client's TLS fingerprint on Cloudflare Workers (`request.cf`) and on Vercel (`x-vercel-ja4-digest`), so a client that changes network stays one actor in the dashboard. It only groups requests and never decides a block. The Vercel header is read only when `trustProxy` is `'vercel'`, and not when another CDN sits in front.
- `trustProxy: 'vercel'` for an app on Vercel with nothing else in front. It finds the client address as `1` does. The `@webdecoy/node/vercel` and `@webdecoy/nextjs/vercel` middleware use it by default.

## [0.50.0] - 2026-12-21

### Added

- A tripwire hit now joins the same actor in the dashboard as the client's other requests. The report carries the request's header names plus its `Accept-Language` and `Accept-Encoding`. No other header value is sent.

## [0.49.0] - 2026-12-21

### Added

- `detection.verdict`: is the request automated, who is it, and what did it do. Branch on those instead of a score. It is absent when a local rule or an outage settled the request. Every existing field stays as it was.

## [0.48.0] - 2026-12-21

### Added

- `decisionPolicy: 'strict'`, for a whole middleware or one `protect()` call. It challenges automation that has not proven who it is, such as curl or a crawler that failed no check but passed none. Use it on login, signup and checkout. The default, `'standard'`, allows programs that did nothing wrong. Verified agents pass in both.
- `detection.decision_rule` names the one rule behind the decision, and `decision.reason` uses it.

## [0.47.1] - 2026-12-20

### Changed

- The bot registry names 7 more agents (502 in total): QueritBot and Querit-SearchBot (Querit), KyprosaBot, ForestEngine, ChattinglyBot, BizDirectoryBot and SoftwareCompanyGraphBot.

## [0.47.0] - 2026-12-19

### Added

- Browser-check outcomes in Requests. With a site-scoped key, `guard.report(decision, 'challenged', status)` is counted even when the request was not recorded as a detection, and the first response served to a visitor who recently passed a browser check is reported with its HTTP status. Ordinary served visits still send nothing, and reporting pauses on its own when the service cannot accept it.

## [0.46.0] - 2026-12-19

### Added

- The Express, Fastify, Next.js and Hono adapters report what was answered for each recorded detection, with no code change: `blocked` when the adapter refused the request, `served` with the response status when it reached your application. Next.js middleware answers before the page does, so a request it passes on is reported as served without a status.

## [0.45.0] - 2026-12-18

### Added

- `exploitPaths()`: refuses requests for secret files, dumps and debug endpoints, such as `.env` in every variant, `.git`, cloud credential JSON, `docker-compose.yml`, `/actuator` and Vite's `/@fs/`. Path only, decoded at most twice, with `groups`, `exclude`, `action` and `dryRun`. Its patterns match the WordPress plugin's firewall and both are tested against the same vectors.
- `loginLockout()`: escalating login lockouts (10 minutes, then an hour, then a day) with /24 and /64 network aggregation that needs at least three failing addresses. Report failed and successful logins with `recordFailure(decision.key)` and `recordSuccess(decision.key)`; refused attempts get a 429 with `Retry-After`. In memory by default, or any shared `store` with `get`, `set` and `delete`.
- `networkOf(ip)`: the /24 or /64 an address belongs to.
- `attackSignatures()` catches cloud metadata addresses (169.254.169.254, metadata.google.internal, 100.100.100.200) in the path or query, the usual server-side request forgery probe.

## [0.44.0] - 2026-12-18

### Added

- `guard.report()` and `sdk.reportResponse()`: say what your application answered a checked request (`'blocked'`, `'challenged'` or `'served'`, with the HTTP status), and the dashboard shows it beside the detection. The fetch guard reports its own refusals in `enforce` mode. Nothing is sent for a request that was not recorded as a detection, and a report never throws or delays the response.

## [0.43.0] - 2026-12-18

### Added

- `applicationContext` on `guard.check()` and `sdk.protect()`: report the account, action and your own request reference with a request, and see them beside the stored detection in the dashboard. It needs a property-scoped API key and never changes the score or the decision. A context outside the contract is left out and logged as a warning, and the request is still checked.

## [0.42.1] - 2026-12-17

### Changed

- The bot registry is regenerated from the current source: 495 agents, up from 482. New entries include NewsHuntBot, HaloBot (HaloScan), MirendilBot, DVbot (DoubleVerify), GrapescaleBot, wwwdata-bot and TLDWPTechBot. The bundled clearance gate is regenerated.

## [0.42.0] - 2026-12-16

### Added

- The Vercel clearance gate now receives site-owner approved agent policies and reports the revision it applied. Upgrade `@webdecoy/node` or `@webdecoy/nextjs` and redeploy your site. Pass the runtime's `waitUntil` hook through middleware so the dashboard can confirm delivery.
- Saved simulations stay inactive until a site owner confirms activation. Monitor-only routes remain in monitor mode. Warm instances refresh policies in the background. On a cold start, the gate waits up to 50 ms for the policy before using ordinary clearance checks for that request.

## [0.41.0] - 2026-12-15

### Added

- An hourly check-in, sent with an API key only: the SDK version, the runtime (`node 22.11.0`, or `edge`) and, for the adapters, whether they run in `monitor` or `enforce` mode. Your dashboard can then show that a quiet site is still installed, and whether it blocks. Nothing about visitors or requests is sent. It rides on traffic rather than a timer, so it works on serverless and edge runtimes, and it never delays a request. Set `checkin: false` to turn it off.
- `SDK_VERSION`, `resolveEnforcementMode()` and `DEFAULT_ENFORCEMENT_MODE` are exported. Every adapter resolves its `mode` through the same function.

## [0.40.0] - 2026-12-14

### Changed

- `decisionMode` now defaults to `'unified_v1'` in the core SDK and every adapter. Cloud-scored requests get the synchronous unified verdict, the same score the dashboard shows, and ingest's confidence gates replace the client-side default of 80. Set `decisionMode: 'legacy'` to keep the previous behavior. An explicit `threshold`, `threatScoreThreshold` or `blockThreshold` still applies in both modes.
- `resolveDecisionMode()` and `DEFAULT_DECISION_MODE` are exported, and adapters resolve the mode through them, so the default has one source.

## [0.39.1] - 2026-12-12

### Changed

- The bot registry is regenerated from the current source: 482 agents, up from 469. New entries include Leikibot (DoubleVerify), Peer39, Intelligence X, FreeSerpAIBot, AIWebIndex, GEOTrus and DomainMetaDataBot. The bundled clearance gate is regenerated.

## [0.39.0] - 2026-12-08

### Added

- `detectBot()` and the `webBotAuth()` rule verify Personal Agent Protocol
  (Poppy) sessions alongside Web Bot Auth. A verified session reports
  `protocol: 'poppy'` (or `'both'`) and `delegated: true`; a forged session from
  a trusted agent is `impersonation`. Trusted agents come from the new
  `poppyAgents` option, defaulting to `DEFAULT_POPPY_AGENTS` (Meta's Muse).
- The Vercel clearance gate honours verified Poppy agents.

### Changed

- `DEFAULT_SIGNED_AGENT_DIRECTORIES` now lists the same 12 signers WebDecoy's
  edge validators trust (adds Meta Muse, Meta WebIndexer, ExaSearchBot, ExaUser,
  DuckAssistBot, Parallel ShapBot and Shap-User, YouBot and Manus), so a request
  verified at the edge also verifies in the SDK.

## [0.38.0] - 2026-12-06

### Added

- Document the embedded CAPTCHA scoring-policy evidence boundary, explicit
  compatibility pin, comparison-only rollout, token-decision caveat, and
  rollback procedure. The default policy and all production decisions are
  unchanged.
- Add `hidden-page-input-v1`, a bounded observe-only browser and embedded
  CAPTCHA observation for trusted input delivered while a page reports itself
  hidden. It retains only counts and coarse action kinds, treats absence as
  unknown, and cannot change scoring or recommendations.
- Add bounded, observe-only pointer press provenance to the browser collector
  and embedded CAPTCHA engine. It reports counts and ratios only after enough
  primary-mouse actions; touch, pen, keyboard, unsupported, truncated, and
  malformed inputs remain unknown. It never returns coordinates or page
  identity and does not change scoring or recommendations.

## [0.37.1] - 2026-12-06

### Changed

- The bot registry is regenerated from the current source: 469 agents, up from 454. New entries include Quantcastbot, EzoicBot, the QUIC.cloud Bot, Akkoma link previews, BertinaBot, WellknownBot, StrataDB-Bot and TechLeadsBot.

## [0.37.0] - 2026-12-05

### Added

- Every embedded CAPTCHA detection now includes a stable `evidenceFamily` for
  diagnostics and future calibration. Evidence-family attribution does not
  change scores, thresholds, or recommendations.
- Embedded CAPTCHA analysis now exposes an observe-only human/agent handoff
  timeline when bounded action windows are supplied. Ambiguous windows stay
  unknown, and the observation does not change scoring or recommendations.

## [0.36.1] - 2026-12-05

### Changed

- The `@webdecoy/node` README now links to the free WebDecoy account for dashboard reporting, and says that local rules need no account or key. No code changes.
- Development dependencies: `cross-spawn` and `ws` are pinned to patched versions. Neither ships in the published packages.

## [0.36.0] - 2026-12-03

### Added

- The bot registry is regenerated from the current source: 454 agents, up from 440. New entries include AprycoBot, Vercatus, SealKeeperBot, TLDWPBot, UncoveredListBot and Stripe's MerchantSecurityScanner.

## [0.35.0] - 2026-12-01

### Added

- The bot registry is regenerated from the current source: 440 agents, up from 403. New entries include Devin, Linkup-User, BLEXBot, SeekportBot, Marginalia, ZoominfoBot, CriteoBot, Taboolabot and the Algolia, Coveo and AddSearch site-search crawlers.

## [0.34.0] - 2026-11-29

### Added

- The bot registry is regenerated from the current source: 403 agents, up from 277.

### Fixed

- The NAVER app's and the Ecosia browser's in-app browsers, and Instagram or Threads on Redmi Note 12 Pro phones (device codename `ruby`), are no longer classified as bots.

## [0.33.0] - 2026-11-27

### Added

- The Vercel clearance gate reports which service credential admitted each request, so the dashboard can show when a credential was last used.

## [0.32.0] - 2026-11-27

### Added

- Every reported rule violation carries a unique `eventId`, so ingest stores it once even when a batch is delivered twice.
- `FetchGuard.check()` accepts an optional lifecycle with `waitUntil`.

### Fixed

- Buffered violations are delivered before a process exits. The reporter holds the process open for at most one flush interval while events are waiting, and never while ingest is unreachable.
- `fastify.close()` sends the violations the plugin still holds.
- The Hono middleware passes `executionCtx.waitUntil` to the reporter on Workers.

## [0.31.0] - 2026-11-25

### Added

- Guard servers built directly on `node:http` with `createNodeHttpGuard()`. Native requests run through the rules pipeline in monitor mode by default; enforce mode returns typed 403 or 429 response descriptors for the handler to write, and forwarded addresses are trusted only when configured.
- Name 26 more bots and crawlers in the bundled agent registry (277 agents, up from 251), including GeneralRetrievalBot, Andi, BitSightBot and LeakIX.

## [0.30.0] - 2026-11-23

### Added

- Compare the original embedded CAPTCHA score with the FCaptcha-aligned noisy-OR and score-floor policy through the server-side `onScoringComparison` callback.
- Opt into FCaptcha-aligned noisy-OR scoring and decisive/corroboration floors for embedded CAPTCHA verification and token issuance with `scoringPolicy: 'noisy-or-floors-v1'`.

## [0.29.0] - 2026-11-23

### Added

- Connect verified invisible CAPTCHA scores to subsequent same-origin requests through a short-lived HTTPS session cookie and the configured client signal store.
- Use completed key-hold summaries and textarea timing in the embedded keyboard modality check.

### Fixed

- Request a fresh proof challenge for each invisible CAPTCHA score.
- Preserve application cookies when the Express CAPTCHA route adds a receipt.

## [0.28.0] - 2026-11-22

### Added

- Return observe-only scroll diagnostics from the embedded CAPTCHA widget and invisible endpoints.

### Fixed

- Select CAPTCHA detectors by the server's interaction mode and require verified proof of work for session tokens.
- Improve scoring for single taps, keyboard navigation, slow pointer movement, and precise trackpad clicks.
- Check measured font families against the reported platform and record the first textarea paste.
- Accept embedded CAPTCHA challenge IDs in the browser and use the configured invisible session origin for proof requests.

## [0.27.0] - 2026-11-22

### Added

- Inspect acknowledged, failed, discarded, and queued rule violations with `getViolationDeliveryStats()`.

### Fixed

- Keep unattempted violation batches queued during ingest cooldown and finish pending sends on graceful shutdown.
- Send Next.js middleware violations through the request lifecycle. Framework monitor mode records dry-run violations and omits tripwire clearance tokens.

## [0.26.0] - 2026-11-21

### Added

- Opt-in unified ingest verdicts for the Node SDK, fetch guard, and framework adapters, with request-time scores and traces for local admission.
- Bounded model-plane toolchain observations for defensive correlation.

## [0.25.2] - 2026-11-18

### Added

- **Six more crawlers are named.** CGMSearchBot and 360Spider (search), SpiderLing, NetAPI Bot and AntiCloneBot (commercial), and Hunyuan (training, operator unconfirmed) are now in the bot registry and in the clearance validator's agent table.

## [0.25.1] - 2026-11-17

### Fixed

- **The Vercel clearance challenge is accessible and matches WebDecoy's other edge validators.** Its status updates are announced through an atomic live region, the page has a named main landmark, the spinner is hidden from assistive technology and stops under reduced-motion preferences, and the protection link has stronger contrast and a visible keyboard focus indicator.

## [0.25.0] - 2026-11-16

### Added

- **SSRF canary correlation.** `createSSRFCanary()` makes a marker URL to place where a server-side fetch could be steered, and `reportSSRFInitiation()` records the route that started an outbound request to it. Only the marker ID and route template are sent; the callback token never leaves your server. WebDecoy reports SSRF when a canary callback matches an initiation.
- **Inert honey credentials.** `createHoneyCredential()` makes a decoy bearer token that grants no access, `reportHoneyCredentialRetrieval()` records when a decoy containing it is read, and `observeHoneyCredentialPresentation()` reports when the same token is later presented. Only a token ID and a keyed fingerprint are registered. Candidate credentials are compared locally in constant time, and nothing is sent unless one is an exact match, so a real credential never reaches WebDecoy.
- **Ten more agents are recognized (245 in total):** TalarionSearchBot, UnfragileBot, Aranet-SearchBot, CrolBot, SperidLabsResearchCrawler, AbliterantBot, TokenFoundryBot, TernCrawler, and the ARTEX probe and Norma WebFetch client in bot classification.

## [0.24.1] - 2026-11-15

### Fixed

- **The Vercel clearance gate recognizes ARTEX and Norma clients** as the agents they declare, matching the other WebDecoy validators.
- **The checkbox widget works with screen readers.** The checkbox now has an accessible name ("I'm not a robot"). "Verifying", "Verified" and failure messages are announced through a polite status region, and the checkbox reports busy while it verifies. It shows a visible focus ring for keyboard users.
- **A failure message stays on screen until the next attempt.** It used to disappear after three seconds, which could be before a person had read it.
- **Clearance recovers as soon as a page comes back from sleep.** When a computer sleeps longer than the token lasts, the browser can wake briefly in the background, try to renew while it has no network, fail and back off. After the real wake the page then waited out that backoff, up to several minutes, while protected requests were refused. A renewal that failed while the page was hidden or offline is now retried as soon as the page is visible and online again. This happens once per absence; a renewal that fails while the page is in view keeps its delay.

## [0.24.0] - 2026-11-13

### Changed

- **Clearance renewal is spread across tabs.** Every tab shares one clearance cookie, so every tab used to reach the same renewal instant and could each mint a token. Each page now renews at a random point between the refresh margin and one and a half times it (120 to 180 seconds before expiry for a 30-minute token). The first tab's new cookie is usually in place before the next tab checks, and that tab defers.
- **`createClearanceFetch` reports `recovery-succeeded` when the retry passes the clearance gate**, whatever the origin then answers. Previously a cleared retry that the origin answered with a 404 or 500 was reported as `recovery-failed`. The origin's status is still reported, once, as the `enforcement-outcome` status. A retry that is challenged again is still `recovery-failed`.

## [0.23.0] - 2026-11-12

### Changed

- **Web Bot Auth verification follows draft-ietf-webbotauth-httpsig-protocol-01.** A `Signature-Agent` value is the URL of the agent's key set, and a key now verifies only for the directory that published it, so a key reused by another directory, or published at a different URL on the same host, no longer borrows the trusted agent's name. A bare origin, the form agents send today, still means that origin's well-known directory. Members carrying parameters are ignored, a signature must cover the `Signature-Agent` member it relies on, and directory fetches no longer follow redirects. Signatures that cannot be attributed report `claimed`, never `verified`.
- **Breaking for direct `DirectoryCache` users:** `resolveKey(keyId)` is now `resolveKey(keyId, agent)`, where `agent` is the resolved Signature-Agent identifier. `AgentVerifier` and `detectBot()` callers are unaffected.
- The Vercel validator's bundled clearance decision carries the same Web Bot Auth change.

## [0.22.3] - 2026-11-11

### Changed

- **14 more bots are recognized by name** (235 in total). Training crawler: RiverBot. AI search crawler: IsonSearchBot. SEO and marketing crawlers: Barkrowler, Scrunchbot, webXtrendBot. Security scanners: Palo Alto Networks Cortex Xpanse, Recorded Future, Cloudflare Security Center, VirusTotal. Fetcher: Stripebot. Feed reader: LivelapBot. Commercial scrapers: Brightbot, Cloudflare Browser Rendering Crawler, ev-crawler.
- The Vercel validator's bundled agent table carries the same update.

## [0.22.2] - 2026-11-11

### Changed

- **29 more bots are recognized by name** (221 in total). Training crawlers: ElevenlabsCrawler, KimiBot, MoonshotBot, ChatGLM-Spider. AI search crawlers: Kimi-SearchBot, KeenableBot, AzureAI-SearchBot, GrokBot. AI agents and assistants: OpenCode-User, Kimi-User, Keenable-User, ElevenlabsBot, KlaviyoAIBot. Search crawlers: Bravebot, Coc Coc, YisouSpider, YepBot. SEO and marketing crawlers: meta-externalads, DataForSeoBot, SERankingBacklinksBot, AwarioBot, SEOJuice-SearchBot, trendictionbot, HubSpot Crawler. Fetchers: AdsBot-Google, Google-Read-Aloud, Google-Safety, OAI-AdsBot, KakaoBot.
- **Qwant and Ibou are recognized by their current user agents** (`Qwantbot`, `ibou-search`). Only their older names were matched before.
- The Vercel validator's bundled agent table carries the same update.

## [0.22.1] - 2026-11-11

### Changed

- **PetalBot (Huawei's Petal Search crawler) is recognized by name** and classified as a search crawler. Its requests were previously reported as an unnamed bot. The Vercel validator's bundled agent table carries the same update.

## [0.22.0] - 2026-11-10

### Added

- **One Vercel middleware for detection and clearance.** `@webdecoy/nextjs/vercel` (new) and `@webdecoy/node/vercel` now run detection and the clearance gate in one middleware, configured from `WEBDECOY_API_KEY`, `WEBDECOY_SITE_KEY`, `WEBDECOY_SCANNER_ID` and `WEBDECOY_SENSOR_KEY`. With the API key set, bots are reported to your dashboard, including the reserved test trigger (`curl -A "WebDecoy-Test/1.0"`), so Astro, SvelteKit, Nuxt and other frameworks on Vercel get detections from middleware alone. Detection starts in monitor mode, and a request the gate refuses, or would refuse, is still reported with the match key that labels its detection. Without `WEBDECOY_API_KEY`, `@webdecoy/node/vercel` is the clearance gate exactly as before; with nothing set, every request passes. `createVercelMiddleware(options)` in both packages customizes it, and `createDetectAndGate()` in `@webdecoy/node` is the framework-free core.

  ```ts
  // Next.js: middleware.ts, or proxy.ts on Next.js 16
  import webdecoy from '@webdecoy/nextjs/vercel';
  export default webdecoy;
  export const config = { matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'] };
  ```

  Next.js 16 fails the build on `export { default } from '@webdecoy/nextjs/vercel'` (it does not follow the re-export when checking for a default export), so import then export.

### Changed

- **Agents the bot registry names are reported to WebDecoy by every adapter**, even when they send browser-like headers. Assistants that fetch a page for a person, such as ChatGPT-User, match none of the generic bot patterns, so local analysis used to treat them as browsers and report nothing.

### Fixed

- **`@webdecoy/node/vercel`, `@webdecoy/node/testing` and `@webdecoy/nextjs/vercel` resolve their types under `"moduleResolution": "node"`**, through `typesVersions`, as well as under `bundler` and `node16`.

## [0.21.3] - 2026-11-10

### Fixed

- **`new WebDecoy()` with no argument no longer throws.** The config object is now optional; with nothing passed the SDK runs its local rules (the tripwire by default) and reports nothing.

### Documentation

- **`@webdecoy/fastify`, `@webdecoy/nextjs` and `@webdecoy/hono` now ship a README**, so their npm pages show install steps, a working snippet, options, monitor mode and the environment variables each one reads.
- **The `@webdecoy/node` README describes the current API.** `apiKey` is optional (local rules only without it), `protect()` returns a decision with `conclusion`, `results` and `deniedBy()`, adapters start in monitor mode, and `WEBDECOY_API_KEY` is not read automatically. API keys are created on the **API Keys** page.
- **Install snippets add `@webdecoy/node` next to each adapter**, since rules such as `tripwire()` are imported from it.
- **The documented `apiUrl` default is `https://in.webdecoy.com`**, matching the code.

## [0.21.2] - 2026-11-10

### Changed

- **Five more AI agents are recognized by name.** Meta-WebIndexer and ShapBot (Parallel) are classified as search crawlers, ExaUser and Shap-User as AI assistants, and Manus-User as an AI agent. Exa's crawler now matches on its product token, so ExaUser, which fetches a page when a user asks for it, is no longer counted as Exa's search crawler. The Vercel validator's bundled agent table carries the same update.

## [0.21.1] - 2026-11-10

### Fixed

- **The Vercel validator no longer grants an outage pass because of a rate limit.** Its check of whether WebDecoy can issue clearance tokens now treats a rate-limited answer as working, so a client cannot trigger an outage pass by filling a shared rate-limit bucket. A real outage still lets visitors through as before.

## [0.21.0] - 2026-10-22

### Added

- **See which bots the Vercel validator blocked, or would have.** When the validator refuses a request on Vercel, or would in monitor mode, it now reports a match key for it: a salted SHA-256 of the client IP and path, never the values themselves. WebDecoy labels the detection of that same request on the Detections page ("Would block" or "Blocked", with the reason), and the Enforcement page links each count to them. A refused request that was never recorded as a bot detection stays a count only.

## [0.20.0] - 2026-10-20

### Added

- **Clearance enforcement on Vercel, for any framework.** WebDecoy's clearance validator, the same decision the Cloudflare, AWS and Netlify validators make, now runs as Vercel middleware with no proxy in front of the site. On the paths you protect in WebDecoy, a visitor needs a clearance token: a real browser earns one on a short check page and is sent back, a client that runs no JavaScript never gets the page. Follows the site's WebDecoy mode, so it blocks nothing until you switch to Enforce, and it fails open whenever WebDecoy cannot be reached.
  - `@webdecoy/node/vercel`: Routing Middleware for Astro, SvelteKit, Nuxt, Remix or static sites (`export { default } from '@webdecoy/node/vercel'`).
  - `withClearance()` in `@webdecoy/nextjs` for Next.js middleware.
  - `createClearanceGate()` in `@webdecoy/node` for other edge adapters.
  - Configured by `WEBDECOY_SITE_KEY`, `WEBDECOY_SCANNER_ID` and `WEBDECOY_SENSOR_KEY`, shown on Enforcement, Setup. Verified search crawlers are recognised by forward-confirmed reverse DNS over HTTPS; signed agents (Web Bot Auth) pass.

## [0.19.1] - 2026-10-15

### Security

- Improved detection-report privacy: recognized credential headers are reported by name with their values withheld. WebDecoy clearance-cookie support is preserved, and local rules and characteristics continue to use the original request.

## [0.19.0] - 2026-10-12

### Added
- Explicit `createClearanceFetch()` adapter and `readClearanceChallenge()` parser for the version-1 edge API challenge contract. Available as library exports and `window.WebDecoyClearance` in the standalone bundle.
- GET/HEAD recovery with one retry, shared recovery per adapter/protected origin, a bounded deadline, cancellation, and local observation hooks. Applications provide their own clearance flow; refusal remains server-owned.
- Policy refusals, ordinary origin 403s, unsupported contracts, omitted credentials, redirects, offline state, and all mutations do not trigger automatic recovery. No global fetch interception or XHR handling.

## [0.18.5] - 2026-10-12

### Fixed

- **Browser clearance keeps renewing during long sessions.** The refresh callback previously returned while the cookie was present and scheduled no successor; starting with an existing cookie also scheduled no renewal. `startClearance()` now keeps one lifecycle per page, renews before expiry, notices cookie changes from another tab, and checks again when the page becomes visible. Repeated startup and behavioral upgrades share requests and cached fingerprint collection.
- **Clearance mint failures are bounded.** Requests time out after 10 seconds and transient failures back off from one minute to five minutes. An explicit server refusal stops automatic attempts on that page. Cookie expiry is only a bounded scheduling hint; server and edge verification remain authoritative.
- **Accepted behavioral aggregates remain on renewal requests.** The server re-evaluates the evidence on each mint. Browser clearance still does not intercept or automatically replay application fetch/XHR requests.


## [0.18.4] - 2026-10-02

### Fixed

- **Requests no longer wait on an unavailable WebDecoy.** After a 429, a 5xx or no answer, the client pauses calls to WebDecoy (honouring `Retry-After`, otherwise 1s doubling to 60s) and `protect()` fails open at once with an `ERROR` decision instead of waiting out the timeout on every request. The failure that starts a pause is logged as an error; requests during the pause log at debug, so an outage no longer floods your logs.
- **Bounded memory during an outage.** Violation events are held (up to 1,000, oldest dropped) while WebDecoy is unavailable and sent when it returns; the IP enrichment cache is capped at 10,000 IPs; AI referral counting keeps existing pairs counting but stops adding new ones while an unsent batch waits.
- **AI referral counts refused with 429 are kept and retried** under the same batch id instead of being treated as delivered.

## [0.18.3] - 2026-09-30

### Fixed

- **Hidden-path tripwires catch obfuscated scans.** `TripwireRule` matched the raw request path, so a scan dressed up as `//.env`, `/%2Eenv`, `/%252Eenv` or `/static/..%2f.git/config` slipped past while a webserver still resolved it to the decoy path. The path is now canonicalized before matching (drop query/fragment, ASCII percent-decode, collapse duplicate slashes, resolve `.`/`..`), and configured decoy paths are canonicalized the same way.

## [0.18.2] - 2026-09-29

### Fixed

- **`withBotProtection` (`@webdecoy/nextjs`) honours `mode` and monitors by default.** It ignored `mode` and returned 403 for any request `protect()` did not allow, unlike `withWebDecoy` and every other adapter. It now runs your handler in monitor mode and records the verdict on `req.webdecoyDecision`; set `mode: 'enforce'` to refuse requests. **If you relied on it blocking, add `mode: 'enforce'`.**

## [0.18.1] - 2026-09-29

### Fixed

- **ALPN in `tls_info` now reaches the server.** The SDK documented the client's ALPN list as `tls_info.alpn_protocols`, but the detection service reads `tls_info.alpn` and ignored the other name. The field is now `alpn`. `alpn_protocols` still works, is marked deprecated, and is sent as `alpn` when `alpn` is not set.
- **Web Bot Auth default directories match the platform's.** `DEFAULT_SIGNED_AGENT_DIRECTORIES` no longer lists `https://operator.openai.com`, which no longer resolves and so never supplied keys. It now lists ChatGPT (`https://chatgpt.com`), Google Agent (`https://agent.bot.goog`, Google's AI browsing agent, not Googlebot) and WebDecoyBot (`https://bot.webdecoy.com`, category `monitoring`), the same set the edge validator trusts. If you pass your own `directories`, nothing changes.
- **`captcha.verifyToken()` example awaits the result.** The `@webdecoy/node` README called it without `await`, so `result.valid` was always `undefined` and the check always failed.

### Changed

- **`trustedJA4Headers` is documented as it behaves.** The self-hosted captcha reads a JA4 fingerprint from the trusted headers you list, but the built-in JA4 table is empty, so the value does not change the score and is not reported anywhere. The README's TLS fingerprinting description now says that server-side fingerprinting is JA3, from `tls_info` you supply.

## [0.18.0] - 2026-09-27

### Added

- **`trustProxy: 'railway'`.** Railway's edge replaces any `X-Forwarded-For` the client sent with exactly `<client>, <edge>`, so the visitor is two entries from the right. A depth of `1`, and the Next.js and Hono default, names Railway's edge for every visitor instead. `'railway'` is the same answer as a depth of `2`, under a name you do not have to work out. Works in every adapter.

### Changed

- **Fastify: pass the hop count to the plugin, not to Fastify.** Since Fastify 5.12.1 a numeric server `trustProxy` trusts no hop at all, so `request.ip` stays the socket address. The plugin's own `trustProxy` is unaffected; its documentation now says so.

## [0.17.0] - 2026-09-24

### Added

- **AI referral counting.** With an API key, the SDK now counts page visits that ChatGPT, Claude, Perplexity, Gemini, Copilot and other AI products send to your application, and reports the totals about once a minute for the AI Traffic page. Only a browser loading a page counts (a GET whose fetch metadata says it is a document navigation). What is sent is aggregate: the AI platform, the landing path and a count, never anything about the visitor. It needs an API key scoped to one site; turn it off with `countAIReferrals: false`.

## [0.16.0] - 2026-09-24

### Changed

- **AI search crawlers and user-triggered fetchers are no longer classified as training crawlers.** Matching is by substring with training crawlers checked first, and two over-broad patterns caught other agents: every Anthropic user agent carries an `@anthropic.com` contact, so Claude-User and Claude-SearchBot matched the legacy `anthropic` crawler as `training_crawler`, and MistralAI-User matched `mistral` the same way. PerplexityBot is now `ai_search_crawler`, as Perplexity documents it (not used for training). A rule written as `bot.category == "training_crawler"` stops matching these agents, which is the point: a page a person asked an assistant about is not training.
- **ChatGPT-User is `ai_assistant` and OAI-SearchBot is `ai_search_crawler`**, as OpenAI documents them, rather than `training_crawler`.

### Added

- **Newly recognised:** Claude-SearchBot (`ai_search_crawler`); Perplexity-User, MistralAI-User and Meta-ExternalFetcher (`ai_assistant`); and the crawlers previously known only to the WordPress plugin. The registry now has 186 agents.

## [0.15.1] - 2026-09-16

### Changed

- **`ClearanceOptions.scope` is documented as reserved.** It was described as a route-group scope that limits where a token is valid. No validator enforces that: a clearance token is bound to the organization, and each protected path's verification level is the way to require stronger proof. Passing `scope` (or `data-scope` on the script tag) still works and still has no effect.

## [0.15.0] - 2026-08-28

### Fixed

- **A datacenter or VPN IP alone no longer forwards a request for server verification.** Local analysis scored a datacenter/VPN address high enough on its own to forward the request, so a real visitor on a VPN, with a normal browser and full headers, was sent for server-side scoring exactly like a bot. The SDK now forwards on a genuine local bot signal (a bot or automation user agent, or missing headers every real browser sends) or when TLS details are available to fingerprint. A datacenter IP and an absent `Sec-CH-UA` no longer force a forward, alone or together; both still travel with a request that is forwarded for another reason. Trade-off: a bot that perfectly imitates a browser from a datacenter IP, with no TLS details, is no longer forwarded on the IP alone.

## [0.14.0] - 2026-08-28

### Changed

- **Breaking: server-to-server traffic defaults to `https://in.webdecoy.com`.** The default `apiUrl` moved from `https://ingest.webdecoy.com`. Server-to-server calls carry no browser fingerprint, so the fronted hostname costs nothing and adds DDoS absorption and rate limiting in front of ingest. If you set `apiUrl` explicitly, nothing changes. `@webdecoy/client` keeps the direct hostname, because a browser's own TLS handshake is part of what it reports.

- **One adapter core.** Express, Fastify, Next.js (middleware and Pages wrapper) and the fetch guard each carried their own copy of skip-path matching, the 429 and 403 payloads, and honeytoken arming — five copies of one set of decisions, and five places the next correction can fail to land. They now share `adapter-core.ts`; the framework-specific response mechanics are untouched, and every honeytoken-injection test passes unchanged. Fastify keeps its awaited arming, which has no window where early requests are served without the link.

### Added

- **OpenTelemetry spans** around `protect()` and rule evaluation. Pass a tracer: `new WebDecoy({ tracer: trace.getTracer('webdecoy') })`. Injected rather than imported, so the package stays dependency-free and edge-safe — the `Tracer` type is a structural subset of OpenTelemetry's, so `trace.getTracer()` works with no adapter, and omitting it means no spans, no dependency and no behaviour change. Attributes cover the decision id (which joins a span to its dashboard row), the conclusion, the deciding rule, and whether the request cost a round trip to ingest. A tracer that throws cannot fail a request.

- **Six more crawlers are recognised:** DuckAssistBot, SofyaBot, Reflectionbot, xAI-SearchBot, LinkupBot, and IbouBot (classified as a search crawler).

## [0.13.0] - 2026-08-22

### Added

- **The client-signal path is wired end to end.** `@webdecoy/client` collected behavioural, environmental and form signals, `DetectionEngine` scored them, and `/score` returned a verdict — to the browser, which then forgot it. The origin never learned anything from the submission, and joining the two was left to the developer, so in practice nobody did. Now `createCaptchaEndpoints({ signalStore })` records the verdict against the browser's session, and `clientSignals({ store })` lets the requests that follow act on it. This is the SDK's answer to a Playwright-driven Chrome that browses only the links a human would: it has a genuine fingerprint and follows no hidden links, so no tripwire sees it, but it cannot fake having a person behind it. A request with no session is `NOT_RUN`, never a denial — curl and Googlebot both send nothing, and scoring silence would deny exactly the crawlers most worth keeping. Guide: `docs/client-signals.md`.

- **`@webdecoy/node/testing`** — helpers for the *application's* test suite. The SDK had hundreds of tests and a customer had none: there was no supported way to write "assert this request would be denied" against your own rules, so the first time anyone learned what the middleware does to their traffic was in production. `createTestHarness()` is offline by default (an API key in the environment is ignored, so a unit test never becomes a live call or files test traffic as a real detection) and gives each harness its own rule state. `request()`/`get()`/`post()`/`botRequest()` build metadata; `expectDenied`/`expectAllowed`/`expectRuleState` assert on the decision and print every rule and its state on failure; `protectMany()` runs a rate limit to its edge without sleeping.

- **A pluggable logger.** `logger` accepts anything with `debug`/`info`/`warn`/`error`, defaulting to the previous console behaviour. Warnings and errors are no longer gated on `debug` — a violation that failed to report is not diagnostic output. `fromPino()` wraps a pino-style logger, whose argument order is reversed; passing one directly type-checks and then silently drops every structured field.

- **`req.webdecoyDecision`** (Express, Fastify, Next.js) and `c.get('webdecoyDecision')` (Hono) carry the full typed decision, under the same name in every adapter. `req.webdecoy` remains the narrower detection response. Populated in monitor mode too, which is where it matters — that is the only place a verdict surfaces when nothing is blocked.

- **`llms.txt` and `AGENTS.md`.** Coding agents install dependencies now, and the repo gave them nothing to read. Both are written for that reader: the install, the reserved `WebDecoy-Test/1.0` verification one-liner, and the mistakes that are expensive — do not enable enforce mode on a first install, do not invent an API key, do not leave a proxied app on the default `trustProxy`, do not call `attackSignatures()` a WAF.

- **`@webdecoy/hono`** — middleware for Hono, which is the default on Cloudflare Workers, Bun and Deno. Those are the runtimes the rest of the stack already sits in front of: the Cloudflare edge sensor tags every request it forwards and `readEdgeVerdict()` exists so the origin can act on that tag, but there was no origin middleware there to do it. Honeytoken injection, skip paths, monitor/enforce and the 429 with `Retry-After` all work as they do elsewhere; the decision is on `c.get('webdecoy')`.

- **`createFetchGuard()`** — one adapter over WHATWG `Request`/`Response`, which `@webdecoy/hono` is a thin wrapper around and which covers Bun, Deno, Astro, Nitro, SvelteKit and Remix with no package at all. Express, Fastify and Next.js had each grown their own copy of the same decision tree — skip paths, monitor/enforce, honeytoken arming, the 429, fail-open error handling — and three copies is three places for the branch that matters to differ, which is how the leftmost-`X-Forwarded-For` bug survived in two adapters after the WordPress plugin had fixed it. Included in the edge-compatibility gate.

- **`botPolicy()` — one policy, published and enforced.** `BOT_REGISTRY` already carried the customer-facing categories and `bots()` already enforced against it, but nothing published from it, so every site hand-wrote a `robots.txt` that drifted from what the code did. `botPolicy({ deny, allow })` returns both `robotsTxt()` and `rule()`, resolved from the same set — a test asserts across all 169 registry agents that the two cannot diverge. The generated file names the agents in your deny set whose operator does not document honouring robots.txt, so it says which of its own lines are only a request; `policy.unenforceable` is the same list in code. No API key.

- **`attackSignatures()` — a curated attack-payload rule.** Tripwires catch scanners by the path they ask for; nothing looked at what they send. Deliberately not a WAF: a small set of signatures (SQL injection, XSS, traversal, command injection, `${jndi:`) each chosen because it has no innocent reading in a path or query. Inspects path and query by default; bodies and headers are opt-in, and the `Cookie` header is never inspected at all. Every pattern is anchored or literal with no nested quantifiers, and input is truncated at `maxBytes`, so a crafted payload cannot turn the rule into the denial of service it exists to catch. Covered by a 17-case false-positive corpus of ordinary traffic.

- **`RequestMetadata.query` and `.body`.** The adapters now populate `query`, which `attackSignatures()` needs — Express's `req.path` excludes the query string, and that is exactly where injection payloads live. `body` is never populated automatically: buffering a body the application has not already parsed would change its streaming behaviour.

- **Rate-limit counters can be shared.** `RateLimitRule` hard-constructed an in-memory `Map` with no seam to replace it, so on any deployment with more than one process the limit was effectively `max × instances` — and on Vercel or Lambda it reset on every cold start. `rateLimit({ store })` now takes a `RateLimitStore`.
  - `upstashRateLimitStore({ url, token })` ships in the core package. Upstash speaks Redis over HTTP, which is the only shape that works on Vercel Edge, Workers and Deno, where an ordinary client cannot open a socket. It calls the REST API with `fetch` rather than depending on `@upstash/redis`.
  - Fails open by default when Redis is unreachable; `onError: 'closed'` denies instead. Either way the outcome is visible in `decision.results`.
  - `Rule` gained an optional `prepare(context)` that `protect()` awaits before evaluation — the same pre-fetch already used for IP enrichment and Web Bot Auth. `evaluate()` stays synchronous, so the default in-memory path is unchanged and allocation-free.
  - The synchronous `evaluateRules()` cannot consume a networked store and now reports `NOT_RUN` for such a rule, rather than allowing silently. A rate limiter that has quietly stopped limiting looks identical to one that is working.

- **`protect()` returns a typed decision.** It used to return `{ allowed, detection }`, and the adapters typed the value handed to `onBlocked` as `any`.
  - `conclusion: 'ALLOW' | 'DENY' | 'CHALLENGE' | 'ERROR'`, with `isAllowed()` / `isDenied()` / `isChallenged()` / `isErrored()` and `deniedBy(rule)`. `ERROR` is a distinct conclusion, so a caller can tell "allowed" from "never decided" — both still serve the request.
  - `results` — every configured rule in evaluation order with a `state` of `RUN`, `DRY_RUN`, `NOT_RUN` or `CACHED`. `NOT_RUN` is new information: a `filter()` rule with no IP enrichment, or a `webBotAuth()` rule on a request with no host, used to report ALLOW, which reads as "checked and fine" rather than "never checked". A dry-run rule that matched now reports `conclusion: 'DENY'` with `state: 'DRY_RUN'`, rather than the ALLOW its action said.
  - `id` — a random `dec_…` id, also stamped on `detection.detection_id`. The old `'rule_' + Date.now()` was not unique under concurrency and correlated with nothing.
  - `onBlocked` receives the full decision as a trailing argument in all three adapters, and `detection` is typed. Existing handlers are unaffected.
  - `allowed` is unchanged, including failing open on error, so existing middleware keeps working.

- **`characteristics`** — what the SDK treats as the same caller, for keyed rules and the decision cache. Defaults to `['ip']`; accepts `'path'`, `'method'`, `'userAgent'`, or a function over the rule context. A rule's own `keyBy` still wins. When a characteristic is absent the key falls back to the IP, rather than bucketing every request missing that field into one bucket — which is how a limit meant for one tenant takes out anonymous traffic site-wide.

- **Decision caching.** A server-derived `DENY` or `CHALLENGE` is reused for its TTL instead of re-asking the service about a caller it just answered for. Deliberately narrow: `ALLOW` is never cached (that is how a client that has since started misbehaving keeps sailing through, and it saves the cheap request), and rule outcomes are never cached (a rate limiter has to see every request, and a cached tripwire hit would stop the violation being reported). Configure with `decisionCache: { ttl, max }` or disable with `false`.

## [0.12.0] - 2026-08-22

### Fixed

- **The client IP is no longer taken from a header the client writes.** The Express and Next.js adapters read the leftmost `X-Forwarded-For` value and treated it as the caller's address. That value is supplied by the client on the first hop, so a single `-H 'X-Forwarded-For: 1.2.3.4'` bought a fresh rate-limit bucket per forged address, put an address of the caller's choosing on every violation reported to the dashboard, and reduced `filter({ expression: 'ip.tor or ip.vpn' })` to an opt-in check. The captcha endpoints in both adapters had the same flaw.

  Forwarding headers are now believed only as far as you say they should be, counted from the right of the chain — the end written by infrastructure you control.

  - New `trustProxy` option on every adapter and on the captcha endpoints: `false` (believe nothing), a number of trusted hops, `'cloudflare'` (use `CF-Connecting-IP`), or an array of CIDRs to walk past.
  - New exports from `@webdecoy/node`: `resolveClientIp()`, `normalizeIp()`, `ipInCidr()`, and the `TrustedProxies` type — so an application building its own `RequestMetadata` derives the same address the middleware does. Edge-safe: no `node:net`.
  - Addresses are normalised before use. Ports, brackets and IPv6 zone ids are stripped, IPv4-mapped IPv6 collapses to its IPv4 form so a dual-stack listener keys one client once, and anything that does not parse falls back to the peer address rather than becoming a key of its own.

### Changed

- **Behaviour change — read this if you run behind a proxy.**
  - **Express** now defers to `req.ip`, which honours the app's own `trust proxy` setting and otherwise resolves to the socket address. An app already configured with `app.set('trust proxy', …)` needs no change. An app behind a proxy that never configured Express will now attribute traffic to the proxy: set `trust proxy`, or pass `trustProxy` to the middleware.
  - **Next.js** reads the chain from the right and defaults to `1` trusted hop, which is correct on Vercel and on any single-proxy deployment. Edge middleware has no socket to fall back on, so there is no believe-nothing default available here. Behind a CDN in front of your platform, set `trustProxy: 2`; behind Cloudflare with the origin locked to it, `trustProxy: 'cloudflare'`.
  - **Fastify** is unchanged. It already deferred to `request.ip`, which was the safe answer; it gains the `trustProxy` option for parity.
  - `getIP` still overrides everything, and existing `getIP` implementations are untouched.

### Internal

- **Lint runs for the first time.** Every package declared `eslint` and `@typescript-eslint` as devDependencies and ran `eslint src/**/*.ts`, but no config file had ever existed in the tree, so `npm run lint` exited 2 in all five and had done since the repo was created. There is now one flat config at the root (ESLint 9, `typescript-eslint` 8), the duplicated per-package toolchain is gone, and CI runs lint so it cannot rot again. `no-explicit-any` is a warning under a per-package budget that CI does not let grow.

  Two client-side changes fell out of it and are worth knowing about:
  - `_measureJSExecution()` now accumulates its arithmetic loop into a recorded `mathSink` value, matching what the array loop already did with `arrayLen`. The loop previously discarded its result and could legally be optimised away entirely — which would drive `mathOps` toward zero and trip the "JS execution unusually fast" automation signal on an ordinary browser. It also reports `stringLen` for the same reason. Both are additive keys on an open record.
  - The `HTMLFormElement.prototype.submit` interception uses rest parameters and a closure instead of `arguments` and a `this` alias. Behaviour is unchanged — `submit()` takes no arguments.

## [0.11.1] - 2026-08-20

### Added
- **WebDecoyBot recognized in the bot registry.** The SDK now classifies WebDecoy's own first-party crawler — the User-Agent behind install verification and agent-readiness scans (`WebDecoyBot/1.0`, `+https://bot.webdecoy.com`) — as a known, low-threat monitoring crawler instead of an unknown bot. Generated from the shared Go registry; the cross-language parity test keeps it in lockstep with the server matcher.

## [0.11.0] - 2026-08-18

### Added
- **Local Web Bot Auth verification** (RFC 9421 HTTP Message Signatures, tag `web-bot-auth`).
  - `detectBot(request)` — verify an inbound request's agent signature and get a `verified` / `impersonation` / `claimed` / `none` verdict (with agent name/category for verified agents). Accepts a WHATWG `Request` or `{ method, url, headers }`.
  - `webBotAuth()` rule — denies impersonation of known agents in the rules engine by default; `onImpersonation` / `onClaimed` / `allowCategories` options.
  - Cached, curated directory client (Ed25519 + RSA-PSS-SHA512, JWK-thumbprint keyids); zero network on the warm path, no SSRF surface. Runs on Node and Vercel Edge / WinterCG runtimes.
  - New exports: `AgentVerifier`, `createAgentVerifier`, `DirectoryCache`, `DEFAULT_SIGNED_AGENT_DIRECTORIES`, and types `AgentVerdict`, `AgentStatus`, `AgentCategory`, `WebBotAuthConfig`, `AgentVerifierOptions`, `SignedAgentDirectory`.
- Doc: "Verify AI agents with Web Bot Auth in Next.js" (`docs/verify-ai-agents-web-bot-auth.md`).

## [0.10.0] - 2026-07-31

### Added
- **Honeytoken injection for Fastify.** Express and Next.js gained this in 0.8.x;
  Fastify still generated a token and left you to place the link. The plugin now
  injects a hidden trap link into HTML replies and arms the tripwire it points at.
  - On by default when `apiKey` is set; `honeytoken: false` opts out.
  - Injected in an `onSend` hook, so only full `text/html` replies are rewritten
    and Fastify recomputes `Content-Length`.
  - The token is derived from the API key, so every replica advertises and arms
    the same path.
  - **Streamed replies are not rewritten** — buffering a stream to insert an
    anchor would discard the streaming behaviour the app asked for. The plugin
    logs a warning once per process with the markup to embed manually, so the
    gap is visible rather than silent.

## [0.9.0] - 2026-07-31

### Added
- **Bot classification in the request path** — rules can now act on who the
  User-Agent says it is, synchronously and with no network call.
  - `bots()` rule: `bots({ categories: ['training_crawler'] })`,
    `bots({ ai: true, allow: ['perplexitybot'] })`,
    `bots({ agents: ['gptbot', 'ClaudeBot'], action: 'THROTTLE' })`.
  - New filter namespace: `bot.known`, `bot.ai`, `bot.category`, `bot.name`,
    `bot.id`, `bot.organization`, `bot.score`, `bot.respects_robots`.
  - New exports: `bots`, `BotRule`, `matchUserAgent`, `classifyUserAgent`,
    `BOT_REGISTRY`, `BOT_CATEGORIES`, and types `BotVerdict`, `BotAgent`,
    `BotCategory`, `BotRuleConfig`.
  - 168 known agents, matched locally. Category names match the
    `ai_scraper_category` values shown in your dashboard.
  - `ai: true` covers training crawlers, AI search crawlers, AI agents and AI
    assistants. It excludes `search_crawler` — blocking Googlebot would deindex
    your site.

  This matches a **self-declared** User-Agent, so it acts only on agents that
  identify honestly. That is the right tool for cooperative crawlers and the
  wrong one for anything spoofing a browser; use `tripwire()` for those.

## [0.4.0] - 2026-06-30

### Added
- Stealth-browser detection for botasaurus-class scrapers
- `F4` tripwire rule with honeytoken support — deterministic, zero-false-positive deception

### Fixed
- Dropped Playwright heuristics that false-positived on real Chrome

### Documentation
- Documented tripwire deception and the rules engine in the README

## [0.3.0] - 2026-05-31

### Added
- Self-hosted detection engine ported from FCaptcha (Phase 1)
- Captcha service with proof-of-work and token issuance (Phase 2)
- `@webdecoy/client` browser widget (Phase 3)
- Captcha HTTP endpoints and framework adapters (Phase 4)

### Changed
- Aligned client endpoint paths across the SDK
- Switched to a shields.io dynamic npm version badge
- Bumped CI `checkout`/`setup-node` actions to v5 (Node 24)

### Documentation
- Captcha docs, client README, and a runnable example

## [0.2.1] - 2026-05-29

### Fixed
- Corrected repository URLs to `WebDecoy/node`
- Updated CI to Node 20/22 and regenerated the lock file

### Changed
- Bumped all packages to 0.2.1
- Added the npm publish workflow
- Removed old planning docs

## [0.2.0] - 2026-02-08

### Added
- Rules engine with rate limiting, request filters, and violation reporting
- Contributing guide, changelog, and CI workflow
- Implementation summary and dashboard integration guide

### Fixed
- Workspace dependencies for npm compatibility

## [0.1.0] - 2025-11-26

### Added
- Initial release of `@webdecoy/node` core SDK
- Initial release of `@webdecoy/express` middleware
- Two-tier bot detection (local + server-side)
- TLS fingerprinting support (JA3/JA4)
- Express.js middleware integration
- TypeScript type definitions
- Basic Express example
- Comprehensive documentation

### Core Features (@webdecoy/node)
- Local analysis for suspicious headers
- Datacenter IP detection (AWS, GCP, Azure, etc.)
- User-Agent analysis for known bots
- Server-side verification API client
- Configurable threat score thresholds
- Fail-safe design (fail open on errors)
- Debug logging support

### Express Integration (@webdecoy/express)
- Middleware with automatic request protection
- Custom IP extraction
- Path skipping (health checks, static assets)
- Custom block handlers
- Custom error handlers
- Detection info attached to request object

### Documentation
- Main README with quick start
- Package-specific README files
- Express example with setup guide
- Contributing guidelines
- MIT License

[Unreleased]: https://github.com/WebDecoy/node/compare/v0.13.0...HEAD
[0.13.0]: https://github.com/WebDecoy/node/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/WebDecoy/node/compare/v0.11.1...v0.12.0
[0.11.1]: https://github.com/WebDecoy/node/compare/v0.11.0...v0.11.1
[0.11.0]: https://github.com/WebDecoy/node/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/WebDecoy/node/compare/v0.9.0...v0.10.0
[0.4.0]: https://github.com/WebDecoy/node/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/WebDecoy/node/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/WebDecoy/node/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/WebDecoy/node/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/WebDecoy/node/releases/tag/v0.1.0
