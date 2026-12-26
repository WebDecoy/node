/**
 * Web Decoy SDK
 * Main SDK class for bot detection and protection
 */

import { BrowserCheckReporter } from './browser-check-report';
import { toWireApplicationContext } from './application-context';
import { WebDecoyClient, WebDecoyUnavailableError } from './client';
import { analyzeRequest } from './local-analysis';
import { RuleEngine } from './rules/rule-engine';
import { tripwire } from './rules';
import { ViolationReporter } from './violation-reporter';
import type { ViolationDeliveryStats } from './violation-reporter';
import { AIReferralCounter } from './referrals/referral-counter';
import { IPEnrichmentClient } from './ip-enrichment';
import { AgentVerifier } from './agent/verifier';
import type { AgentRequestInput, AgentVerdict } from './agent/types';
import { readEdgeVerdict } from './edge';
import { resolveLogger } from './logger';
import { startSpan, setAttribute, recordError, endSpan } from './tracing';
import type { Span, Tracer } from './tracing';
import type { Logger } from './logger';
import { Decision, newDecisionId } from './decision';
import type { Conclusion } from './decision';
import { deriveKey, DEFAULT_CHARACTERISTICS } from './characteristics';
import { DecisionCache } from './decision-cache';
import { classifyUserAgent } from './bots';
import { isTestTriggerUserAgent } from './test-trigger';
import type { Rule, RuleContext, RuleEngineResult } from './rules/types';
import {
  WebDecoyConfig,
  RequestMetadata,
  ProtectOptions,
  ApplicationResponse,
  SDKDetectionResponse,
  SSRFCanary,
  SSRFCanaryOptions,
  SSRFInitiationReceipt,
  CreatedHoneyCredential,
  HoneyCredentialHandle,
  HoneyCredentialOptions,
  HoneyCredentialPresentationResult,
  HoneyCredentialReceipt,
  resolveDecisionMode,
  EnforcementMode,
} from './types';
import { SDK_VERSION } from './version';
import { hmacSha256Hex, randomHex, timingSafeEqualStr } from './webcrypto';
import { createOffensiveToolchainEvidence } from './offensive-toolchain';
import type { OffensiveToolchainEvidenceInput } from './offensive-toolchain';

type ConfiguredViolationReporter = Pick<ViolationReporter, 'report' | 'flush' | 'destroy'> &
  Partial<Pick<ViolationReporter, 'getDeliveryStats'>>;

const CHECKIN_INTERVAL_MS = 60 * 60 * 1000;

/** "node 22.11.0", or "edge" where there is no Node version to report. */
function runtimeLabel(): string {
  const node = (globalThis as { process?: { versions?: { node?: string } } }).process?.versions?.node;
  return typeof node === 'string' ? `node ${node.replace(/[^0-9A-Za-z.+-]/g, '').slice(0, 32)}` : 'edge';
}

export class WebDecoy {
  private client: WebDecoyClient | null;
  private readonly browserChecks = new BrowserCheckReporter();
  private config: Omit<
    Required<WebDecoyConfig>,
    'apiKey' | 'rules' | 'webBotAuth' | 'characteristics' | 'decisionCache' | 'logger' | 'tracer' | 'threatScoreThreshold' | 'mode'
  > & {
    mode?: EnforcementMode;
    apiKey?: string;
    threatScoreThreshold?: number;
  };
  private ruleEngine: RuleEngine | null;
  private referralCounter: AIReferralCounter | null = null;
  private lastCheckinAt = 0;
  private violationReporter: ConfiguredViolationReporter | null = null;
  private ipEnrichmentClient: IPEnrichmentClient | null = null;
  private _hasFilterRules = false;
  private _hasAgentRules = false;
  private _preparingRules: Rule[] = [];
  private agentVerifier: AgentVerifier | null = null;
  private readonly webBotAuthOptions?: WebDecoyConfig['webBotAuth'];
  private readonly characteristics: readonly import('./characteristics').Characteristic[];
  /** Where diagnostics go. Never console directly — see logger.ts. */
  readonly log: Logger;
  /** Optional OpenTelemetry tracer. Absent means no spans and no cost. */
  private readonly tracer?: Tracer;
  private readonly decisionCache: DecisionCache | null;

  constructor(config: WebDecoyConfig = {}) {
    const hasApiKey = !!config.apiKey;

    // Validate API key format if provided
    if (hasApiKey) {
      if (!config.apiKey!.startsWith('sk_live_') && !config.apiKey!.startsWith('sk_test_')) {
        throw new Error(
          'Invalid API key format. API key should start with "sk_live_" or "sk_test_".'
        );
      }
    }

    // Set defaults
    this.config = {
      apiKey: config.apiKey,
      apiUrl: config.apiUrl || 'https://in.webdecoy.com',
      enableTLSFingerprinting: config.enableTLSFingerprinting ?? true,
      decisionMode: resolveDecisionMode(config.decisionMode),
      decisionPolicy: config.decisionPolicy ?? 'standard',
      threatScoreThreshold: config.threatScoreThreshold,
      timeout: config.timeout ?? 5000,
      debug: config.debug ?? false,
      tlsRejectUnauthorized: config.tlsRejectUnauthorized ?? true,
      countAIReferrals: config.countAIReferrals ?? true,
      mode: config.mode,
      checkin: config.checkin ?? true,
    };

    this.log = resolveLogger(config.logger, this.config.debug);
    this.tracer = config.tracer;

    // Initialize API client only when apiKey is provided
    if (hasApiKey) {
      this.client = new WebDecoyClient({
        apiKey: config.apiKey!,
        apiUrl: this.config.apiUrl,
        timeout: this.config.timeout,
        debug: this.config.debug,
        tlsRejectUnauthorized: this.config.tlsRejectUnauthorized,
      });
    } else {
      this.client = null;
      this.log.info('Running in local-only mode (no API key). Rules will still evaluate.');
    }

    this.webBotAuthOptions = config.webBotAuth;
    this.characteristics = config.characteristics ?? DEFAULT_CHARACTERISTICS;
    // Unified admission scores this request's path and headers. An earlier
    // verdict for the same characteristic key cannot stand in for it.
    this.decisionCache = config.decisionCache === false || this.config.decisionMode === 'unified_v1'
      ? null
      : new DecisionCache(config.decisionCache ?? {});

    // Rules. When none are configured, tripwires are switched on rather than
    // leaving the SDK with nothing to detect.
    //
    // WHY: server-side detection has almost no signal available to it. The
    // unified score weights honeypot hits at 38% and attack signatures at 24%,
    // but user-agent at 1% and headers at 1% — deliberately, because both are
    // trivially spoofed. A middleware with no rules can only contribute those
    // last two, so it scores ~0 no matter what it sees — while the same client
    // walking into a tripwire scores an order of magnitude higher.
    //
    // Inflating the user-agent weight would be the wrong fix and actively
    // backwards: it would score the clients honest enough to say
    // "python-requests" and miss every attacker who simply does not.
    //
    // Tripwires are the signal that works here. The built-in paths are secrets
    // and config files — /.env, /.ssh/id_rsa, /wp-config.php — that no
    // application serves, so a request for one is a scanner enumerating rather
    // than a visitor browsing, and a legitimate visitor cannot trip one by
    // accident. Pass `rules: []` explicitly to opt out.
    const rules = config.rules ?? [tripwire()];
    if (rules.length > 0) {
      this.ruleEngine = new RuleEngine(rules);
      // Check if any filter rules exist (they need async enrichment)
      this._hasFilterRules = rules.some((r) => r.name.startsWith('filter:'));
      // Web Bot Auth rules need the agent verdict precomputed (async) before
      // the synchronous rule can act on it — same pattern as filter rules.
      this._hasAgentRules = rules.some((r) => r.name === 'web-bot-auth');
      // A rule with a networked store consumes it before evaluation, so the
      // synchronous evaluate() can stay synchronous.
      this._preparingRules = rules.filter((r) => typeof r.prepare === 'function');
      if (this._hasAgentRules) {
        // Warm the directory cache so the first protected request verifies warm.
        this.getAgentVerifier().warmup();
      }
    } else {
      this.ruleEngine = null;
    }

    // Auto-create IP enrichment client when apiKey + filter rules exist
    if (this.client && this._hasFilterRules) {
      this.ipEnrichmentClient = new IPEnrichmentClient(this.client);
    }

    // AI referral counting, on by default wherever there is an API key to
    // report with. Aggregate counts only; see AIReferralCounter.
    if (this.client && this.config.countAIReferrals !== false) {
      this.referralCounter = new AIReferralCounter(this.client);
    }

    // Auto-create violation reporter when apiKey + rules are both present
    if (this.client && this.ruleEngine) {
      const reporter = new ViolationReporter(this.client, {
        debug: this.config.debug,
      });
      this.setViolationReporter(reporter);
    }

    this.log.debug('Initialized', {
      apiUrl: this.config.apiUrl,
      enableTLSFingerprinting: this.config.enableTLSFingerprinting,
      threatScoreThreshold: this.config.threatScoreThreshold,
      hasApiKey,
      rulesCount: rules.length,
    });
  }

  /**
   * Evaluate rules against request metadata (synchronous).
   * Returns null if no rules are configured.
   */
  evaluateRules(metadata: RequestMetadata): RuleEngineResult | null {
    if (!this.ruleEngine) return null;
    return this.runRules(this.buildContext(metadata));
  }

  /**
   * Evaluate rules with async pre-fetch (IP enrichment, Web Bot Auth
   * verification). Use this instead of evaluateRules() when filter rules or
   * webBotAuth() rules are present.
   */
  async evaluateRulesAsync(metadata: RequestMetadata): Promise<RuleEngineResult | null> {
    if (!this.ruleEngine) return null;
    const context = await this.buildAsyncContext(metadata);
    return this.runRules(context);
  }

  /**
   * Register a rule after construction.
   *
   * For signals whose definition is not available synchronously — the site
   * honeytoken's path is derived by async HMAC, so the adapter arms it once the
   * derivation settles. Creates the engine if there was none, so an SDK built
   * with `rules: []` can still gain one.
   */
  addRule(rule: import('./rules/types').Rule): void {
    if (!this.ruleEngine) {
      this.ruleEngine = new RuleEngine([rule]);
    } else {
      this.ruleEngine.add(rule);
    }
    if (rule.name.startsWith('filter:')) this._hasFilterRules = true;
    if (rule.name === 'web-bot-auth') this._hasAgentRules = true;
    if (typeof rule.prepare === 'function') this._preparingRules.push(rule);
  }

  /** Build the base (synchronous) rule context from request metadata. */
  private buildContext(metadata: RequestMetadata): RuleContext {
    const context: RuleContext = {
      ip: metadata.ip,
      path: metadata.path,
      method: metadata.method,
      userAgent: metadata.user_agent,
      headers: metadata.headers,
      query: metadata.query,
      body: metadata.body,
      clientTLS: metadata.client_tls,
      timestamp: metadata.timestamp || Date.now(),
      // Parsed synchronously and unconditionally: it is two header reads,
      // it needs no network, and a rule that has to check whether the edge
      // verdict was populated is a rule people will get wrong.
      edge: readEdgeVerdict(metadata.headers),
      // Same reasoning as `edge`, and the same cost profile: a memoised
      // substring scan over a static table, no network, no async. Populating it
      // unconditionally means a rule never has to ask whether classification
      // ran.
      bot: classifyUserAgent(metadata.user_agent),
    };
    // Derived after the rest of the context exists, because a custom
    // characteristic is handed the context and may read any of it.
    context.key = deriveKey(context, this.characteristics);
    return context;
  }

  /**
   * Build a rule context with async signals resolved: IP enrichment (for
   * filter rules) and the Web Bot Auth verdict (for webBotAuth() rules).
   */
  private async buildAsyncContext(metadata: RequestMetadata): Promise<RuleContext> {
    const context = this.buildContext(metadata);

    // Pre-fetch IP enrichment if we have filter rules and an enrichment client
    if (this._hasFilterRules && this.ipEnrichmentClient) {
      const enrichment = await this.ipEnrichmentClient.enrich(metadata.ip);
      if (enrichment) {
        context.enrichment = enrichment;
      }
    }

    // Verify Web Bot Auth signature locally so the sync rule can act on it.
    if (this._hasAgentRules) {
      context.agent = await this.computeAgentVerdict(metadata);
    }

    // Let rules resolve their own networked signals. Run together rather than
    // in sequence: two rate limits against the same store are two round trips
    // whether or not we wait for the first, and the request is waiting on both.
    if (this._preparingRules.length > 0) {
      await Promise.all(this._preparingRules.map((rule) => rule.prepare!(context)));
    }

    return context;
  }

  /** Evaluate rules against a prepared context and report any violations. */
  private runRules(
    context: RuleContext,
    reporting?: ProtectOptions['violationReporting'],
  ): RuleEngineResult | null {
    if (!this.ruleEngine) return null;

    const span = startSpan(this.tracer, 'webdecoy.rules');
    const result = this.ruleEngine.evaluate(context);
    setAttribute(span, 'webdecoy.rules.action', result.action);
    setAttribute(span, 'webdecoy.rules.evaluated', result.results.length);
    setAttribute(span, 'webdecoy.rules.violations', result.violations.length);
    if (result.rule) setAttribute(span, 'webdecoy.rules.deciding', result.rule);
    endSpan(span);

    const reporter = this.violationReporter;
    if (reporter && result.violations.length > 0) {
      const violations = reporting?.mode === 'monitor'
        ? result.violations.map((event) => ({ ...event, dryRun: true, clearance: undefined }))
        : result.violations;
      reporter.report(violations);

      if (reporting?.waitUntil) {
        const delivery = Promise.resolve().then(() => reporter.flush()).catch(() => undefined);
        try {
          reporting.waitUntil(delivery);
        } catch {
          // A lifecycle hook failure must not alter the request decision.
        }
      }
    }
    return result;
  }

  /** Lazily construct the shared Web Bot Auth verifier (one directory cache). */
  private getAgentVerifier(): AgentVerifier {
    if (!this.agentVerifier) {
      this.agentVerifier = new AgentVerifier({
        debug: this.config.debug,
        ...this.webBotAuthOptions,
      });
    }
    return this.agentVerifier;
  }

  /**
   * Verify a request's Web Bot Auth signature locally, deriving the request
   * URL/authority from its metadata. Returns undefined when the request lacks
   * the host information needed to verify (verdict is then simply absent).
   */
  private async computeAgentVerdict(metadata: RequestMetadata): Promise<AgentVerdict | undefined> {
    const input = agentInputFromMetadata(metadata);
    if (!input) return undefined;
    return this.getAgentVerifier().verify(input);
  }

  /**
   * Verify an inbound request's Web Bot Auth signature locally (RFC 9421, tag
   * "web-bot-auth"). Returns whether it is a cryptographically `verified`
   * agent, an `impersonation` of a known one, an unverifiable `claimed`
   * signature, or `none`. No network on the warm path.
   *
   * Accepts a WHATWG `Request` (edge/Next.js) or a `{ method, url, headers }`
   * object (Node).
   *
   * @example
   * ```ts
   * const verdict = await webdecoy.detectBot(request);
   * if (verdict.status === 'impersonation') return new Response('Forbidden', { status: 403 });
   * if (verdict.status === 'verified') console.log('verified agent:', verdict.agentName);
   * ```
   */
  async detectBot(request: AgentRequestInput): Promise<AgentVerdict> {
    return this.getAgentVerifier().verify(request);
  }

  /** Mint a signed, single-use callback marker for an SSRF test or observation. */
  async createSSRFCanary(options: SSRFCanaryOptions): Promise<SSRFCanary> {
    if (!this.client) {
      throw new Error('An apiKey is required to create an SSRF canary');
    }
    return this.client.createSSRFCanary(options);
  }

  /**
   * Report the initiating server request immediately before the application's
   * ordinary fetch. Only the marker ID and route template are sent.
   */
  async reportSSRFInitiation(
    canary: Pick<SSRFCanary, 'markerId' | 'routeTemplate'>,
  ): Promise<SSRFInitiationReceipt> {
    if (!this.client) {
      throw new Error('An apiKey is required to report an SSRF initiation');
    }
    return this.client.reportSSRFInitiation(canary);
  }

  /**
   * Create an inert decoy bearer. WebDecoy receives only a tenant-scoped ID
   * and keyed fingerprint; the bearer is returned locally exactly once.
   */
  async createHoneyCredential(options: HoneyCredentialOptions = {}): Promise<CreatedHoneyCredential> {
    if (!this.client || !this.config.apiKey) {
      throw new Error('An apiKey is required to create a honey credential');
    }
    const tokenId = crypto.randomUUID();
    const bearer = `wd_hc_v1_${randomHex(32)}`;
    const keyedFingerprint = await this.honeyCredentialFingerprint(tokenId, bearer);
    const handle = await this.client.registerHoneyCredential(tokenId, keyedFingerprint, options);
    return { bearer, handle };
  }

  /** Report that the inert credential was exposed by a decoy route. */
  async reportHoneyCredentialRetrieval(
    handle: HoneyCredentialHandle,
    routeTemplate: string,
  ): Promise<HoneyCredentialReceipt> {
    if (!this.client) {
      throw new Error('An apiKey is required to report a honey credential retrieval');
    }
    return this.client.reportHoneyCredentialEvent('retrieval', handle, routeTemplate);
  }

  /**
   * Compare a presented value locally. A mismatch—including a real
   * credential—never leaves the process and creates no WebDecoy request.
   */
  async observeHoneyCredentialPresentation(
    candidate: string,
    handle: HoneyCredentialHandle,
    routeTemplate: string,
  ): Promise<HoneyCredentialPresentationResult> {
    if (!this.client || !this.config.apiKey) {
      throw new Error('An apiKey is required to observe a honey credential presentation');
    }
    const candidateFingerprint = await this.honeyCredentialFingerprint(handle.tokenId, candidate);
    if (!timingSafeEqualStr(candidateFingerprint, handle.keyedFingerprint)) {
      return { matched: false };
    }
    const receipt = await this.client.reportHoneyCredentialEvent('presentation', handle, routeTemplate);
    return { matched: true, receipt };
  }

  private honeyCredentialFingerprint(tokenId: string, bearer: string): Promise<string> {
    return hmacSha256Hex(this.config.apiKey!, `webdecoy/honey-credential/v1\u0000${tokenId}\u0000${bearer}`);
  }

  /**
   * Reserve the event ID used when this decision is reported as challenged.
   * Supply it to the scored page as challengeRef. This neither sends a
   * report nor changes the verdict. Use the same decision in reportResponse.
   */
  challengeReference(decision: Decision): string {
    return this.browserChecks.reference(decision);
  }

  /**
   * Say what your application answered a request `protect()` checked: it
   * refused it, challenged it, or served it. The verdict is given before the
   * response exists and your code may overrule it, so only you know. The
   * dashboard shows it beside the detection.
   *
   * Site-scoped integrations also count explicit challenges and the first
   * served response carrying a recently issued browser-check clearance.
   * Ordinary served visits produce no extra report. Pass waitUntil on
   * runtimes that stop after responding.
   */
  reportResponse(
    decision: Decision,
    response: ApplicationResponse,
    options: { status?: number; waitUntil?: (delivery: Promise<void>) => void } = {},
  ): void {
    if (!this.client) return;
    if (response !== 'blocked' && response !== 'challenged' && response !== 'served') return;
    const supplied = options.status;
    const status = typeof supplied === 'number' && Number.isInteger(supplied) && supplied >= 100 && supplied <= 599 ? supplied : undefined;
    const reports: Promise<void>[] = [];
    if (response === 'challenged') {
      reports.push(this.browserChecks.challenge(this.client, decision, status));
    } else if (response === 'served' && status !== undefined) {
      const served = this.browserChecks.served(this.client, decision, status);
      if (served) reports.push(served);
    }
    if (decision.detection.stored) {
      reports.push(this.client.reportResponse({ detection_id: decision.detection.detection_id, response, status }));
    }
    if (!reports.length) return;
    const delivery = Promise.allSettled(reports).then(() => {});
    if (options.waitUntil) {
      try {
        options.waitUntil(delivery);
      } catch {
        // A lifecycle hook failure must not alter the response.
      }
    }
  }

  /**
   * Report a privacy-bounded model-plane tool run. The helper sends only
   * reviewed generic families, counts, and digests; it never sends prompts,
   * arguments, results, credentials, targets, or the raw run ID.
   */
  async reportOffensiveToolchain(
    input: OffensiveToolchainEvidenceInput
  ): Promise<SDKDetectionResponse> {
    if (!this.client) {
      throw new Error('An apiKey is required to report an offensive toolchain');
    }
    const evidence = await createOffensiveToolchainEvidence(input);
    return this.client.detect({
      request_metadata: {
        method: 'MODEL',
        path: '/model-toolchain',
        // The existing SDK route requires an address. Model-plane evidence has
        // no target client IP, so use the unspecified address rather than
        // inventing an identity that could enter actor correlation.
        ip: '0.0.0.0',
        headers: {},
        timestamp: Date.now(),
      },
      local_analysis: {
        suspicious_headers: false,
        missing_sec_ch_ua: false,
        datacenter_ip: false,
        local_score: 0,
        needs_verification: true,
        flags: ['model_plane_toolchain'],
      },
      ...evidence,
    });
  }

  /**
   * Whether this SDK instance has filter rules that need async enrichment
   */
  get hasFilterRules(): boolean {
    return this._hasFilterRules;
  }

  /**
   * Whether this SDK instance has Web Bot Auth rules that need async
   * verification before evaluation.
   */
  get hasAgentRules(): boolean {
    return this._hasAgentRules;
  }

  /**
   * Protect a request by checking it against Web Decoy's bot detection
   *
   * @param metadata - Request metadata to analyze
   * @param options - Optional configuration for this specific request
   * @returns The decision — `conclusion`, every rule's outcome, and the
   *   narrowing helpers. Satisfies `ProtectResult`.
   */
  /**
   * At most once an hour, tell WebDecoy this install is alive, which version it
   * runs and whether it blocks. Driven by traffic rather than a timer, so it
   * works on serverless and edge runtimes. Fire-and-forget: never delays a
   * request.
   */
  private maybeCheckin(): void {
    if (!this.client || !this.config.checkin) return;
    const now = Date.now();
    if (now - this.lastCheckinAt < CHECKIN_INTERVAL_MS) return;
    this.lastCheckinAt = now;
    const mode = this.config.mode;
    void this.client.checkin({
      source: 'node_sdk',
      version: SDK_VERSION,
      runtime: runtimeLabel(),
      ...(mode && { mode: mode === 'enforce' ? 'block' : 'monitor' }),
    });
  }

  async protect(
    metadata: RequestMetadata,
    options: ProtectOptions = {}
  ): Promise<Decision> {
    // The edge verdict is attached here rather than at each return inside
    // decide(), which has six of them including two fail-open paths. It is
    // information ABOUT the request, not a product of the decision, so it must be
    // present on every outcome — and a per-return copy is a line someone would
    // eventually forget on the branch that mattered.
    const edge = readEdgeVerdict(metadata.headers);
    this.referralCounter?.observe(metadata);
    this.maybeCheckin();

    const span = startSpan(this.tracer, 'webdecoy.protect');
    try {
      setAttribute(span, 'webdecoy.cloud.decision_mode', this.config.decisionMode);
      const decision = (await this.decide(metadata, options, span)).withEdge(edge);

      if (this.client) this.browserChecks.observe(decision, metadata.headers);

      // Attributes chosen so a trace answers the questions an operator actually
      // asks: what did we decide, which rule decided it, and did this request
      // cost a round trip to ingest. The decision id joins the span to the
      // dashboard row.
      setAttribute(span, 'webdecoy.decision.id', decision.id);
      setAttribute(span, 'webdecoy.decision.conclusion', decision.conclusion);
      setAttribute(span, 'webdecoy.decision.allowed', decision.allowed);
      setAttribute(span, 'webdecoy.rules.evaluated', decision.results.length);
      if (decision.ruleResult?.rule) {
        setAttribute(span, 'webdecoy.decision.rule', decision.ruleResult.rule);
      }
      // A detection id that is not the decision id means the verdict came back
      // from ingest rather than being settled locally.
      setAttribute(
        span,
        'webdecoy.remote',
        decision.detection.detection_id !== decision.id,
      );
      if (decision.error) {
        setAttribute(span, 'webdecoy.error', decision.error);
      }
      return decision;
    } catch (error) {
      // decide() fails open rather than throwing, so this is a bug rather than
      // a bad day — worth marking on the span rather than swallowing.
      recordError(span, error);
      throw error;
    } finally {
      endSpan(span);
    }
  }

  private async decide(
    metadata: RequestMetadata,
    options: ProtectOptions,
    span: Span,
  ): Promise<Decision> {
    // Declared out here so the catch below can stamp the same id and key onto
    // an ERROR decision. An error is still a decision about a caller.
    const id = newDecisionId();
    let key = metadata.ip || 'unknown';

    try {
      // Validate required fields
      if (!metadata.ip) {
        throw new Error('IP address is required in request metadata');
      }

      // Ensure timestamp is set
      if (!metadata.timestamp) {
        metadata.timestamp = Date.now();
      }

      // The reserved test trigger: `curl -A "WebDecoy-Test/1.0"` from the
      // quickstart. Handled BEFORE rules and before any local-analysis
      // threshold: the documented one-liner must always produce a detection,
      // and it must never fire the customer's rules — ingest marks the row
      // is_test and keeps it out of stats, billing, and enforcement.
      if (isTestTriggerUserAgent(metadata.user_agent)) {
        setAttribute(span, 'webdecoy.cloud.admission', 'test_trigger');
        return this.reportTestTrigger(metadata, id);
      }

      // One context for the whole decision. Async only when a rule needs a
      // pre-fetched signal — IP enrichment (filter rules) or Web Bot Auth
      // verification (webBotAuth rules).
      const needsAsync =
        this._hasFilterRules || this._hasAgentRules || this._preparingRules.length > 0;
      const context = needsAsync
        ? await this.buildAsyncContext(metadata)
        : this.buildContext(metadata);
      key = context.key ?? key;
      const agentVerdict: AgentVerdict | undefined = context.agent;
      const ruleResult: RuleEngineResult | null = this.ruleEngine
        ? this.runRules(context, options.violationReporting)
        : null;

      // Rules denied or throttled: decided locally, no API call. Not cached —
      // a rate limiter has to see every request to advance its window, and a
      // cached tripwire hit would stop the violation being reported.
      if (ruleResult && ruleResult.action !== 'ALLOW') {
        setAttribute(span, 'webdecoy.cloud.admission', 'local_rule');
        const throttled = ruleResult.action === 'THROTTLE';
        return new Decision({
          conclusion: 'DENY',
          reason: ruleResult.reason,
          detection: {
            decision: 'block',
            confidence: 100,
            threat_level: throttled ? 'MEDIUM' : 'HIGH',
            bot_detected: false,
            detection_id: id,
            rule_enforced: true,
          },
          id,
          results: ruleResult.results,
          ruleResult,
          agent: agentVerdict,
          key,
        });
      }

      // No API client — local rules are all there is, and they allowed.
      if (!this.client) {
        setAttribute(span, 'webdecoy.cloud.admission', 'no_api_key');
        return new Decision({
          conclusion: 'ALLOW',
          detection: {
            decision: 'allow',
            confidence: 0,
            threat_level: 'MINIMAL',
            bot_detected: false,
            detection_id: id,
            rule_enforced: false,
          },
          id,
          results: ruleResult?.results ?? [],
          ruleResult: ruleResult ?? undefined,
          agent: agentVerdict,
          key,
        });
      }

      // A decision we already paid a round trip for. Checked here rather than
      // at the top of the method so the rules still run: the limiter has to see
      // every request, and a tripwire hit still has to be reported.
      const cached = this.decisionCache?.get(key);
      if (cached) {
        setAttribute(span, 'webdecoy.cloud.admission', 'cached');
        return cached.asCached();
      }

      // Perform local analysis (unless explicitly skipped)
      const localAnalysis = options.skipLocalAnalysis
        ? {
            suspicious_headers: false,
            missing_sec_ch_ua: false,
            datacenter_ip: false,
            local_score: 0,
            needs_verification: true,
            flags: ['local_analysis_skipped'],
          }
        : analyzeRequest(metadata);

      this.log.debug('Local analysis', { ...localAnalysis });

      // Send to server if verification is needed or TLS fingerprinting is enabled
      const shouldCallServer =
        localAnalysis.needs_verification ||
        (this.config.enableTLSFingerprinting && metadata.tls_info);

      if (!shouldCallServer) {
        setAttribute(span, 'webdecoy.cloud.admission', 'local_gate');
        setAttribute(span, 'webdecoy.cloud.gate_datacenter_ip', localAnalysis.datacenter_ip);
        setAttribute(span, 'webdecoy.cloud.gate_missing_sec_ch_ua', localAnalysis.missing_sec_ch_ua);
        // No local bot signal and nothing to fingerprint: a legitimate
        // request. Allow it locally and never touch the server — only bot
        // traffic reaches ingest. (A datacenter/VPN IP or a missing Sec-CH-UA
        // can lift local_score without indicating a bot, so the score alone no
        // longer forces a round trip.)
        return new Decision({
          conclusion: 'ALLOW',
          detection: {
            decision: 'allow',
            confidence: 100 - localAnalysis.local_score,
            threat_level: 'MINIMAL',
            bot_detected: false,
            detection_id: id,
            rule_enforced: false,
          },
          id,
          results: ruleResult?.results ?? [],
          ruleResult: ruleResult ?? undefined,
          agent: agentVerdict,
          key,
        });
      }

      const unified = this.config.decisionMode === 'unified_v1';
      setAttribute(span, 'webdecoy.cloud.admission', 'cloud');
      // Context is the application's report about the request. It rides on
      // the scoring call and is never an input to it. One the service would
      // refuse is left out, so a bad reference cannot cost the verdict.
      const applicationContext = options.applicationContext && toWireApplicationContext(options.applicationContext);
      if (options.applicationContext && !applicationContext) {
        this.log.warn('Application context left out of the report: it does not meet the contract.');
      }
      const detection = await this.client.detect({
        request_metadata: metadata,
        local_analysis: localAnalysis,
        ...(unified && { decision_mode: 'unified_v1' }),
        ...(unified && (options.decisionPolicy ?? this.config.decisionPolicy) === 'strict' && { decision_policy: 'strict' as const }),
        ...(applicationContext && { application_context: applicationContext }),
      });

      // Unified admission already includes confidence gates. An explicitly
      // configured client minimum can still make the local policy stricter
      // about when to act on a cloud verdict.
      const threshold = options.threshold ?? this.config.threatScoreThreshold ?? (unified ? 0 : 80);
      const allowed = detection.decision === 'allow' || detection.confidence < threshold;

      this.log.debug('Server detection', {
        decision: detection.decision,
        confidence: detection.confidence,
        allowed,
      });

      // Only a server challenge can route to CAPTCHA. The configured
      // confidence minimum can suppress both challenges and denials.
      const conclusion: Conclusion = allowed
        ? 'ALLOW'
        : detection.decision === 'challenge'
          ? 'CHALLENGE'
          : 'DENY';

      const decision = new Decision({
        conclusion,
        reason: allowed ? undefined : unified
          ? detection.decision_rule
            ? `Unified verdict ${detection.decision} by rule ${detection.decision_rule}`
            : `Unified verdict ${detection.decision} (score ${detection.unified_score}, confidence ${detection.confidence})`
          : `Threat score ${detection.confidence} (threshold ${threshold})`,
        detection,
        id,
        results: ruleResult?.results ?? [],
        ruleResult: ruleResult ?? undefined,
        agent: agentVerdict,
        key,
        ttl: this.decisionCache && !allowed ? this.decisionCache.lifetime : 0,
      });

      // Only the network-derived verdicts are worth remembering; see
      // decision-cache.ts for why ALLOW and rule outcomes are excluded.
      if (this.decisionCache) this.decisionCache.set(key, decision);

      return decision;
    } catch (error) {
      // An error here means no verdict was reached, which the operator wants to
      // know about whether or not they turned debug on.
      // While the client is paused after an outage, every request lands here.
      // The failure that started the pause was already logged as an error;
      // logging each paused request too would flood the operator's logs.
      if (error instanceof WebDecoyUnavailableError) {
        setAttribute(span, 'webdecoy.cloud.admission', 'backoff');
      }
      const log = error instanceof WebDecoyUnavailableError ? this.log.debug.bind(this.log) : this.log.error.bind(this.log);
      log('Protection error', {
        error: error instanceof Error ? error.message : String(error),
      });

      // Fail open: a security control that takes the site down when it has a
      // bad day is worse than the traffic it was filtering. ERROR is a distinct
      // conclusion so a caller can tell "allowed" from "never decided".
      return new Decision({
        conclusion: 'ERROR',
        detection: {
          decision: 'allow',
          confidence: 0,
          threat_level: 'MINIMAL',
          bot_detected: false,
          detection_id: id,
          rule_enforced: false,
        },
        id,
        key,
        error: error instanceof Error ? error.message : 'Unknown error',
      });
    }
  }

  /**
   * Report a test-trigger request and return a blocking verdict.
   *
   * The verdict is `allowed: false` so an enforce-mode adapter answers the
   * curl with a 403 — a visibly different response that tells the developer
   * their middleware acted, Arcjet-quickstart style. (The default monitor
   * mode still serves the request; the dashboard row is the real receipt.)
   *
   * Without an API key nothing can reach the dashboard, so the verdict says
   * so via `error` instead of pretending the test ran.
   */
  private async reportTestTrigger(metadata: RequestMetadata, id: string): Promise<Decision> {
    const blocked: SDKDetectionResponse = {
      decision: 'block',
      confidence: 100,
      threat_level: 'HIGH',
      bot_detected: true,
      bot_type: 'test_trigger',
      detection_id: id,
      rule_enforced: false,
    };

    if (!this.client) {
      return new Decision({
        id,
        conclusion: 'DENY',
        reason: 'Reserved test trigger',
        detection: blocked,
        error:
          'Test trigger recognized, but no apiKey is configured — nothing was reported to the dashboard.',
      });
    }

    try {
      const detection = await this.client.detect({
        request_metadata: metadata,
        ...(this.config.decisionMode === 'unified_v1' && { decision_mode: 'unified_v1' }),
        local_analysis: {
          suspicious_headers: false,
          missing_sec_ch_ua: false,
          datacenter_ip: false,
          local_score: 100,
          needs_verification: true,
          flags: ['test_trigger'],
        },
      });
      return new Decision({
        id,
        conclusion: 'DENY',
        reason: 'Reserved test trigger',
        detection,
      });
    } catch (error) {
      // Still block — the developer asked for a visible reaction — but say
      // why the dashboard may show nothing.
      return new Decision({
        id,
        conclusion: 'DENY',
        reason: 'Reserved test trigger',
        detection: blocked,
        error: error instanceof Error ? error.message : 'Failed to report test detection',
      });
    }
  }

  /**
   * Validate the API key configuration
   * Useful for testing integration during setup
   */
  async validateConfig(): Promise<{ valid: boolean; error?: string }> {
    if (!this.client) {
      return { valid: false, error: 'No API key configured' };
    }
    try {
      const isValid = await this.client.validateAPIKey();
      return { valid: isValid };
    } catch (error) {
      return {
        valid: false,
        error: error instanceof Error ? error.message : 'Unknown error',
      };
    }
  }

  /**
   * Attach a violation reporter for sending violations to the backend.
   * Called internally when apiKey is present and rules are configured.
   */
  setViolationReporter(reporter: ConfiguredViolationReporter): void {
    this.violationReporter = reporter;
  }

  /** Snapshot of this instance's violation delivery, when reporting is enabled. */
  getViolationDeliveryStats(): ViolationDeliveryStats | undefined {
    return this.violationReporter?.getDeliveryStats?.();
  }

  /**
   * Get the API client (for use by violation reporter, enrichment, etc.)
   */
  getClient(): WebDecoyClient | null {
    return this.client;
  }

  /**
   * Get the current configuration
   */
  getConfig(): Readonly<typeof this.config> {
    return { ...this.config };
  }

  /**
   * Clean up resources (timers, flush pending violations)
   */
  async destroy(): Promise<void> {
    this.ruleEngine?.destroy();
    if (this.violationReporter) {
      await this.violationReporter.destroy();
    }
    await this.referralCounter?.destroy();
  }
}

/**
 * Reconstruct a Web Bot Auth verification input from request metadata.
 *
 * Signature verification needs the request's scheme, authority, and path.
 * Metadata carries the path and headers but not a full URL, so the authority
 * comes from the `Host` / `:authority` header and the scheme from
 * `X-Forwarded-Proto` (defaulting to https). Returns null when no host is
 * available — without it `@authority` can't be verified, so we simply skip
 * agent verification rather than guess.
 */
function agentInputFromMetadata(metadata: RequestMetadata): AgentRequestInput | null {
  const headers = metadata.headers || {};
  const host =
    headers['host'] ||
    headers[':authority'] ||
    headers['x-forwarded-host'] ||
    headers['Host'];
  if (!host) return null;

  const proto = headers['x-forwarded-proto'] || headers['X-Forwarded-Proto'];
  const scheme = (proto ? proto.split(',')[0].trim() : 'https') || 'https';

  const rawPath = metadata.path || '/';
  const path = rawPath.startsWith('/') ? rawPath : `/${rawPath}`;

  try {
    return {
      method: metadata.method,
      url: `${scheme}://${host}${path}`,
      headers,
    };
  } catch {
    return null;
  }
}
