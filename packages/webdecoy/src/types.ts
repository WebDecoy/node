/**
 * Web Decoy SDK Types
 * Based on the ingest service API contract
 */

import type { Rule } from './rules/types';
import type { ClientTLS } from './client-tls';
import type { AgentVerifierOptions } from './agent/types';
import type { Characteristic } from './characteristics';
import type { DecisionCacheOptions } from './decision-cache';
import type { Logger } from './logger';
import type { Tracer } from './tracing';

export type { ProtectResult, Conclusion, RuleState, RuleOutcome } from './decision';

export type DecisionMode = 'legacy' | 'unified_v1';

/**
 * The decision mode used when a config names none. The one answer: the SDK
 * and every adapter resolve through resolveDecisionMode, never their own
 * default (invariants.test.ts).
 */
export const DEFAULT_DECISION_MODE: DecisionMode = 'unified_v1';

export type DecisionPolicy = 'standard' | 'strict';

export function resolveDecisionMode(mode?: DecisionMode): DecisionMode {
  return mode ?? DEFAULT_DECISION_MODE;
}

/**
 * Whether an adapter refuses requests ('enforce') or only records them
 * ('monitor'). Every adapter resolves it here, never with its own default
 * (invariants.test.ts).
 */
export type EnforcementMode = 'monitor' | 'enforce';

export const DEFAULT_ENFORCEMENT_MODE: EnforcementMode = 'monitor';

export function resolveEnforcementMode(mode?: EnforcementMode): EnforcementMode {
  return mode ?? DEFAULT_ENFORCEMENT_MODE;
}

/** The hourly check-in body. Nothing about visitors or requests. */
export interface SDKCheckin {
  source: 'node_sdk';
  version: string;
  runtime: string;
  mode?: 'monitor' | 'block';
}

/**
 * Configuration options for the Web Decoy SDK
 */
export interface WebDecoyConfig {
  /**
   * API key for authentication (sk_live_xxxxx format)
   * Get this from your Web Decoy dashboard
   * Optional — when omitted, SDK runs in local-only mode (rules still evaluate)
   */
  apiKey?: string;

  /**
   * API URL for the Web Decoy ingest service. Server-to-server traffic
   * fronts through Cloudflare at in.webdecoy.com; only the browser tag
   * stays on the direct hostname.
   * @default 'https://in.webdecoy.com'
   */
  apiUrl?: string;

  /**
   * Enable TLS fingerprinting for advanced bot detection
   * @default true
   */
  enableTLSFingerprinting?: boolean;

  /**
   * Cloud decision policy. unified_v1 is the default: the SDK acts on the
   * ingest verdict from the same synchronous score as its row. Set 'legacy'
   * for the older ingest decision and its default 80 confidence threshold.
   */
  decisionMode?: DecisionMode;

  /**
   * How to treat automation that has not proven who it is. 'standard' allows a
   * program that did nothing wrong, such as curl. 'strict' challenges it, and
   * suits routes no script has business on: login, signup, checkout. Webhooks
   * and uptime checks would be challenged too, so do not set it on a whole
   * site or an API. Verified agents pass in both. Ignored in legacy mode.
   * @default 'standard'
   */
  decisionPolicy?: DecisionPolicy;

  /**
   * The adapter's enforcement mode. Adapters set it from their own `mode`
   * option; WebDecoy reports it in its hourly check-in so your dashboard can
   * show whether the site blocks. Unset on a bare WebDecoy, the check-in says
   * nothing about mode, because the caller decides what to do with a verdict.
   */
  mode?: EnforcementMode;

  /**
   * Send an hourly check-in with the SDK version, runtime and enforcement mode
   * (with an API key only). Nothing about visitors is sent.
   * @default true
   */
  checkin?: boolean;

  /**
   * Minimum cloud confidence (0–100) required to act on a block or challenge.
   * Defaults to 80 in legacy mode only. Unified mode (the default) uses ingest's confidence
   * gates unless a minimum is explicitly set.
   */
  threatScoreThreshold?: number;

  /**
   * Timeout for API requests in milliseconds
   * @default 5000
   */
  timeout?: number;

  /**
   * Enable debug logging
   * @default false
   */
  debug?: boolean;

  /**
   * Count visits AI products send to this application (ChatGPT, Claude,
   * Perplexity and others), for the AI Traffic page. Aggregate counts only:
   * the AI platform, the landing path and a number, sent about once a
   * minute. Nothing about a visitor is kept or sent. Needs an API key scoped
   * to one site.
   * @default true when an apiKey is set
   */
  countAIReferrals?: boolean;

  /**
   * Whether to reject unauthorized TLS certificates
   * Set to false for development/testing with self-signed certificates
   * @default true
   */
  tlsRejectUnauthorized?: boolean;

  /**
   * Rules to evaluate before calling the detection API
   * Rules are evaluated in order; first DENY/THROTTLE wins
   */
  rules?: Rule[];

  /**
   * Options for local Web Bot Auth agent verification (used by `detectBot()`
   * and the `webBotAuth()` rule) — trusted directories, cache TTL, etc.
   * Defaults are sensible; override only to curate your own agent allowlist.
   */
  webBotAuth?: AgentVerifierOptions;

  /**
   * What counts as "the same caller" — the components of the key that keyed
   * rules and the decision cache use.
   *
   * Defaults to `['ip']`. On an authenticated API the meaningful subject is
   * usually not an address:
   *
   * ```ts
   * characteristics: [(ctx) => ctx.headers['x-api-key']]
   * ```
   *
   * A rule's own `keyBy` still wins over this. If a characteristic is absent on
   * a request the key falls back to the IP rather than bucketing every such
   * request together.
   */
  characteristics?: Characteristic[];

  /**
   * Reuse of decisions that cost a network round trip. `false` disables it.
   *
   * Used in legacy mode. Only server-derived DENY and CHALLENGE verdicts are cached — never ALLOW,
   * and never a rule outcome, because a rate limiter has to see every request.
   * @default { ttl: 60_000, max: 10_000 }
   */
  decisionCache?: DecisionCacheOptions | false;

  /**
   * Where the SDK's diagnostics go. Defaults to `console`, gated on `debug` for
   * everything below `warn`.
   *
   * Any object with `debug`/`info`/`warn`/`error` taking `(message, fields?)`
   * works. For a pino-style logger, whose argument order is the other way
   * round, wrap it with `fromPino()` — passing one directly type-checks and then
   * silently drops every structured field.
   */
  logger?: Logger;

  /**
   * An OpenTelemetry tracer, if you run one.
   *
   * Injected rather than imported so this package stays dependency-free and
   * edge-safe. The interface is a structural subset of OpenTelemetry's, so
   * `trace.getTracer('webdecoy')` works directly:
   *
   * ```ts
   * new WebDecoy({ tracer: trace.getTracer('webdecoy') });
   * ```
   *
   * Omit it and there are no spans, no dependency and no behaviour change.
   */
  tracer?: Tracer;
}

/** Options for one short-lived, property-scoped SSRF canary. */
export interface SSRFCanaryOptions {
  /** The application route that will perform the server-side fetch. */
  routeTemplate: string;
  /** Required only when an organization-wide API key is used. */
  propertyId?: string;
  /** Keep a controlled validation out of production threat metrics. */
  test?: boolean;
}

/** A callback marker. Put callbackUrl in the controlled outbound request. */
export interface SSRFCanary {
  markerId: string;
  callbackUrl: string;
  routeTemplate: string;
  expiresAt: string;
  test: boolean;
}

export interface SSRFInitiationReceipt {
  detectionId: string;
  markerId: string;
  test: boolean;
}

/** Options for an inert, property-scoped decoy credential. */
export interface HoneyCredentialOptions {
  /** Required only when an organization-wide API key is used. */
  propertyId?: string;
  /** Keep a controlled validation out of production threat metrics. */
  test?: boolean;
}

/** Safe material retained after the bearer has been placed in a decoy. */
export interface HoneyCredentialHandle {
  tokenId: string;
  keyedFingerprint: string;
  propertyId?: string;
  expiresAt: string;
  test: boolean;
}

/** The bearer is returned only at creation and is never sent to WebDecoy. */
export interface CreatedHoneyCredential {
  bearer: string;
  handle: HoneyCredentialHandle;
}

export interface HoneyCredentialReceipt {
  detectionId: string;
  tokenId: string;
  test: boolean;
}

export interface HoneyCredentialPresentationResult {
  matched: boolean;
  receipt?: HoneyCredentialReceipt;
}

/**
 * TLS connection information from the request
 */
export interface TLSInfo {
  /** TLS version (e.g., 771 for TLS 1.2, 772 for TLS 1.3) */
  version?: number;

  /** List of cipher suites supported by the client */
  cipher_suites?: number[];

  /** List of TLS extensions */
  extensions?: number[];

  /** Elliptic curves supported */
  supported_groups?: number[];

  /** EC point formats */
  ec_point_formats?: number[];

  /** Signature algorithms */
  signature_algorithms?: number[];

  /** Server name indication */
  server_name?: string;

  /** ALPN protocols offered by the client, in wire order (e.g. `['h2', 'http/1.1']`). */
  alpn?: string[];

  /**
   * @deprecated Use {@link TLSInfo.alpn}. The detection service reads `alpn`
   * and ignores this name. It is still accepted here and is sent as `alpn`
   * when `alpn` itself is not set.
   */
  alpn_protocols?: string[];
}

/**
 * Request metadata sent to the detection service
 */
export interface RequestMetadata {
  /** HTTP method (GET, POST, etc.) */
  method: string;

  /** Request path */
  path: string;

  /** Client IP address (REQUIRED) */
  ip: string;

  /** User-Agent header */
  user_agent?: string;

  /**
   * All request headers. Rules see every value; a detection report sends
   * credential headers (cookies, tokens, API keys) by name only.
   */
  headers: Record<string, string>;

  /**
   * Raw query string, without the leading `?`. Populated by the adapters.
   * Read by `attackSignatures()`, which cannot see it via `path` — Express's
   * `req.path` excludes the query, and that is where injection payloads live.
   */
  query?: string;

  /**
   * Request body as text, when the application chooses to supply it. Never
   * populated automatically: buffering a body the application has not already
   * parsed would change its streaming behaviour.
   */
  body?: string;

  /** TLS connection information */
  tls_info?: TLSInfo;

  /** The client's TLS fingerprint, set by the adapters. See `readClientTLS`. */
  client_tls?: ClientTLS;

  /** Request timestamp (Unix milliseconds) */
  timestamp: number;
}

/**
 * Local analysis performed by the SDK
 */
export interface LocalAnalysis {
  /** True if suspicious headers detected */
  suspicious_headers: boolean;

  /** True if Sec-CH-UA header is missing */
  missing_sec_ch_ua: boolean;

  /** True if IP is from a known datacenter */
  datacenter_ip: boolean;

  /** Local threat score (0-100) */
  local_score: number;

  /** True if server-side verification is needed */
  needs_verification: boolean;

  /** Detection flags */
  flags: string[];
}

export type ApplicationOutcome = 'attempted' | 'started' | 'completed' | 'failed' | 'refused' | 'unknown';

/**
 * Opt-in context your server reports with a request, so a stored detection
 * can be matched to your own audit log. Requires a property-scoped API key.
 *
 * Take every value from your server's verified session, never from a request
 * header or form field. Use opaque references you can resolve yourself: no
 * emails, names, tokens or request bodies.
 *
 * References are 1 to 128 ASCII letters, digits, dots, underscores, colons or
 * hyphens, starting with a letter or digit. A context outside the contract is
 * left out of the report and logged as a warning; the request is still checked.
 */
export interface ApplicationContext {
  /** Your reference for this request, as it appears in your own logs. */
  requestId: string;
  /** What the request does, for example `order.create`. At most 64 characters. */
  action: string;
  /**
   * What happened to the action. Use `attempted` for a check made before the
   * handler runs. Report `completed` only once it has completed.
   */
  outcome: ApplicationOutcome;
  /** Opaque account reference. Leave out when unknown. */
  accountRef?: string;
  /** Opaque tenant or workspace reference. Leave out when unknown. */
  tenantRef?: string;
  /** Whether the request carried a verified session. Leaving it out does not mean false. */
  authenticated?: boolean;
}

/** {@link ApplicationContext} as the detection service reads it. */
export interface WireApplicationContext {
  request_id: string;
  action: string;
  outcome: ApplicationOutcome;
  account_ref?: string;
  tenant_ref?: string;
  authenticated?: boolean;
}

/**
 * Detection request sent to the ingest service
 */
export interface SDKDetectionRequest {
  request_metadata: RequestMetadata;
  /** Moved here from the metadata when the report is sent. */
  client_tls?: ClientTLS;
  local_analysis: LocalAnalysis;
  /** Application-reported account and action references. Never scored. */
  application_context?: WireApplicationContext;
  /** Sent only when a caller explicitly requests unified admission. */
  decision_mode?: 'unified_v1';
  /** Sent only for 'strict'; the service reads an absent policy as 'standard'. */
  decision_policy?: 'strict';
  /** Privacy-bounded model-plane tool orchestration; never raw arguments or results. */
  offensive_toolchain?: OffensiveToolchainObservation;
  /** Reviewed framework identity evidence produced by an SDK helper. */
  framework_evidence?: FrameworkEvidenceObservation;
}

export type OffensiveToolFamily =
  | 'network_reconnaissance'
  | 'vulnerability_scanning'
  | 'injection_testing'
  | 'exploitation';

export interface OffensiveToolchainObservation {
  schema_version: 1;
  registry_revision: 1;
  plane: 'model_api';
  sensor: string;
  /** HMAC-SHA-256 digest; never the raw run or conversation ID. */
  run_correlation_id: string;
  tool_families: OffensiveToolFamily[];
  invocation_count: number;
  family_set_sha256: string;
  sequence_sha256: string;
  redacted_argument_count: number;
  dropped_tool_count: number;
}

export interface FrameworkEvidenceObservation {
  schema_version: 1;
  registry_revision: number;
  framework: string;
  plane: 'model_api';
  evidence: Array<{ family_id: string; count: number; sha256: string }>;
  observation_sha256: string;
}

/**
 * What WebDecoy concluded about a request: is it automated, who is it, and what
 * did it do. The three are independent. A verified crawler can still ask for a
 * secret file, and an unknown visitor can still behave badly.
 *
 * New values may be added, so give every branch a default.
 */
export interface RequestVerdict {
  automation: {
    /** `unknown` means nothing proves automation, not that this is a person. */
    value: 'automated' | 'likely_automated' | 'unknown';
    /** Why, when it is automated or likely to be, such as `declared_agent`. */
    reason?: string;
    /** Why it is `unknown`, such as `no_browser_evidence`. */
    because?: string;
  };
  identity: {
    /** `claimed` is a name nothing has proven. `forged` failed the check. */
    value: 'verified' | 'claimed' | 'forged' | 'none';
    /** The agent it says it is, such as `Googlebot`. */
    agent?: string;
    /** How it was checked, such as `signature` or `ip_rdns`. */
    method?: string;
    /** True when an agent acts for a user under its operator's signature. */
    delegated?: boolean;
  };
  behaviour: {
    severity: 'none' | 'suspicious' | 'hostile';
    /** What was found, such as `secret_probe` or `trap_hit`. */
    findings: string[];
  };
}

/**
 * Detection response from the ingest service
 */
export interface SDKDetectionResponse {
  /** Present for a verdict produced by the unified policy. */
  decision_mode?: 'unified_v1';

  /** The one rule that decided, such as 'forged_identity' or 'no_finding'. */
  decision_rule?: string;

  /** The policy the rule was read in. */
  decision_policy?: DecisionPolicy;

  /**
   * The three answers behind the decision. Absent when the request was settled
   * without the service: by a local rule, by the local gate, or in an outage.
   */
  verdict?: RequestVerdict;

  /** Synchronous ingest score (0–100), before asynchronous enrichment. */
  unified_score?: number;

  /** Decision: "allow", "block", or "challenge" */
  decision: 'allow' | 'block' | 'challenge';

  /** Confidence score (0-100) */
  confidence: number;

  /** Threat level classification */
  threat_level: 'MINIMAL' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

  /** True if a bot was detected */
  bot_detected: boolean;

  /** Type of bot detected (if any) */
  bot_type?: string;

  /** Unique detection ID */
  detection_id: string;

  /** True if a response rule was enforced */
  rule_enforced: boolean;

  /** True when this request was recorded as a detection in the dashboard. */
  stored?: boolean;
}

/**
 * What your application answered a checked request: refused it, sent a
 * challenge, or served it.
 */
export type ApplicationResponse = 'blocked' | 'challenged' | 'served';

/** The report sent by `reportResponse()`. */
export interface SDKResponseReport {
  detection_id: string;
  response: ApplicationResponse;
  status?: number;
}

/**
 * Options for the protect() method
 */
export interface ProtectOptions {
  /** Minimum cloud confidence required to act on this request */
  threshold?: number;

  /** Overrides the configured decisionPolicy for this request. */
  decisionPolicy?: DecisionPolicy;

  /** Skip local analysis and only use server-side detection */
  skipLocalAnalysis?: boolean;

  /** Additional metadata to include in the detection */
  metadata?: Record<string, any>;

  /**
   * What your application knows about this request: which account, which
   * action. Shown beside the stored detection in the dashboard. It never
   * changes the score or the decision. See {@link ApplicationContext}.
   */
  applicationContext?: ApplicationContext;

  /** How the caller handles local violations and keeps a background report alive. */
  violationReporting?: {
    mode: 'monitor' | 'enforce';
    waitUntil?: (delivery: Promise<void>) => void;
  };
}
