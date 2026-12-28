import { stripTrailingSlashes } from './path-utils';
import type { BrowserCheckReport } from './browser-check-report';
/**
 * Web Decoy API Client
 * Handles communication with the ingest service.
 *
 * Uses the Web-standard `fetch` API (no axios, no `node:` imports) so the SDK
 * runs in Node >= 18 and edge runtimes (Vercel Edge Middleware, Cloudflare
 * Workers) alike.
 */

import type { AIReferralBatch } from './referrals/referral-counter';
import {
  SDKDetectionRequest,
  SDKDetectionResponse,
  SSRFCanary,
  SSRFCanaryOptions,
  SSRFInitiationReceipt,
  HoneyCredentialHandle,
  HoneyCredentialOptions,
  HoneyCredentialReceipt,
  SDKCheckin,
  SDKResponseReport,
} from './types';
import { reportableHeaders } from './report-headers';
import type { ViolationEvent, IPEnrichmentData } from './rules/types';

export interface ClientConfig {
  apiKey: string;
  apiUrl: string;
  timeout: number;
  debug: boolean;
  /**
   * Kept for API compatibility; the fetch transport does not support disabling
   * TLS verification. For local self-signed certs in Node, trust the CA
   * instead: `NODE_EXTRA_CA_CERTS=/path/to/ca.pem`.
   */
  tlsRejectUnauthorized: boolean;
}

interface ApiErrorBody {
  error?: string;
  message?: string;
}

interface ApiResponse<T> {
  status: number;
  data: T | undefined;
}

/**
 * Thrown without touching the network while the client is paused after
 * WebDecoy refused work or did not answer. Callers fail open exactly as they
 * do for any other error; the type lets them stay quiet about it, because the
 * failure that started the pause was already reported.
 */
export class WebDecoyUnavailableError extends Error {
  constructor(readonly retryAt: number) {
    super('WebDecoy is temporarily unavailable; requests are paused');
    this.name = 'WebDecoyUnavailableError';
    // Keeps `instanceof` working when compiled to ES5, where extending Error
    // loses the subclass prototype.
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/** First pause after a failure; doubles per consecutive failure. */
const PAUSE_BASE_MS = 1_000;
/** Longest pause without a Retry-After. */
const PAUSE_MAX_MS = 60_000;
/** Longest pause a Retry-After can ask for. */
const RETRY_AFTER_MAX_MS = 300_000;

export class WebDecoyClient {
  private config: ClientConfig;
  private baseUrl: string;
  private headers: Record<string, string>;
  /** No request is made before this time (epoch ms). */
  private pausedUntil = 0;
  private consecutiveFailures = 0;

  constructor(config: ClientConfig) {
    this.config = config;
    this.baseUrl = stripTrailingSlashes(config.apiUrl);
    this.headers = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${config.apiKey}`,
      'User-Agent': 'webdecoy-node-sdk/0.1.0',
    };

    if (config.tlsRejectUnauthorized === false && config.debug) {
      console.warn(
        '[WebDecoy] tlsRejectUnauthorized=false is not supported by the fetch transport and is ignored; ' +
          'for local self-signed certs, trust your CA via NODE_EXTRA_CA_CERTS=/path/to/ca.pem.',
      );
    }
  }

  /**
   * Whether a request would be attempted right now. False while paused after
   * WebDecoy refused work (429, 5xx) or did not answer, so a caller with
   * something to keep (a buffer) can hold it rather than lose it.
   */
  isAvailable(now = Date.now()): boolean {
    return now >= this.pausedUntil;
  }

  /**
   * Pause every call to WebDecoy after a refusal or no answer: the Retry-After
   * when one was given, otherwise 1s doubling per consecutive failure up to
   * 60s. Without this, each request during an outage waited out the full
   * timeout in the caller's request path.
   */
  private pause(retryAfter: string | null): void {
    const seconds = retryAfter ? Number(retryAfter) : NaN;
    const ms =
      Number.isFinite(seconds) && seconds > 0
        ? Math.min(Math.max(seconds * 1000, PAUSE_BASE_MS), RETRY_AFTER_MAX_MS)
        : Math.min(PAUSE_BASE_MS * 2 ** this.consecutiveFailures, PAUSE_MAX_MS);
    this.consecutiveFailures++;
    this.pausedUntil = Date.now() + ms;
  }

  private async request<T>(method: 'GET' | 'POST', path: string, body?: unknown): Promise<ApiResponse<T>> {
    if (!this.isAvailable()) {
      throw new WebDecoyUnavailableError(this.pausedUntil);
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.config.timeout);
    // Node returns a Timeout object that would otherwise hold the process open;
    // edge runtimes return a number with no unref.
    if (typeof (timer as { unref?: () => void }).unref === 'function') {
      (timer as unknown as { unref: () => void }).unref();
    }

    if (this.config.debug) {
      console.log('[WebDecoy] Request:', { method, url: this.baseUrl + path, data: body });
    }

    try {
      const response = await fetch(this.baseUrl + path, {
        method,
        headers: this.headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: controller.signal,
      });

      let data: T | undefined;
      const text = await response.text();
      if (text) {
        try {
          data = JSON.parse(text) as T;
        } catch {
          data = undefined;
        }
      }

      if (this.config.debug) {
        console.log('[WebDecoy] Response:', { status: response.status, data });
      }

      if (response.status === 429 || response.status >= 500) {
        this.pause(response.headers.get('retry-after'));
      } else {
        this.consecutiveFailures = 0;
      }

      return { status: response.status, data };
    } catch (error) {
      // No answer at all: a timeout or a connection failure.
      this.pause(null);
      if (this.config.debug) {
        console.error('[WebDecoy] Error:', {
          message: error instanceof Error ? error.message : String(error),
        });
      }
      throw error;
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Send a detection request to the ingest service
   */
  async detect(request: SDKDetectionRequest): Promise<SDKDetectionResponse> {
    let response: ApiResponse<SDKDetectionResponse & ApiErrorBody>;
    try {
      response = await this.request<SDKDetectionResponse & ApiErrorBody>(
        'POST',
        '/api/v1/sdk/detect',
        toWireDetectionRequest(request),
      );
    } catch (error) {
      if (error instanceof Error && (error.name === 'AbortError' || error.name === 'TimeoutError')) {
        throw new Error('Request timeout. The Web Decoy service did not respond in time.', {
          cause: error,
        });
      }
      if (error instanceof TypeError) {
        // fetch signals DNS/connection failures as TypeError
        throw new Error('Unable to connect to Web Decoy service. Please check your network.', {
          cause: error,
        });
      }
      throw error;
    }

    if (response.status === 401) {
      throw new Error('Invalid API key. Please check your Web Decoy configuration.');
    }

    if (response.status === 429) {
      throw new Error('Rate limit exceeded. Please try again later.');
    }

    if (response.status >= 400) {
      if (response.data?.error || response.data?.message) {
        throw new Error(response.data.error || response.data.message || 'API error');
      }
      throw new Error(`API request failed: HTTP ${response.status}`);
    }

    const detection = response.data;
    if (request.decision_mode === 'unified_v1' && (
      detection?.decision_mode !== 'unified_v1' ||
      !(typeof detection.unified_score === 'number' && Number.isInteger(detection.unified_score) &&
        detection.unified_score >= 0 && detection.unified_score <= 100) ||
      !(Number.isInteger(detection.confidence) && detection.confidence >= 0 && detection.confidence <= 100) ||
      !['allow', 'challenge', 'block'].includes(detection.decision) ||
      typeof detection.detection_id !== 'string' || !detection.detection_id
    )) {
      throw new Error('WebDecoy did not return a valid unified decision');
    }
    return detection as SDKDetectionResponse;
  }

  async createSSRFCanary(options: SSRFCanaryOptions): Promise<SSRFCanary> {
    const response = await this.request<{
      marker_id: string;
      callback_url: string;
      route_template: string;
      expires_at: string;
      test: boolean;
    } & ApiErrorBody>('POST', '/api/v1/sdk/ssrf/markers', {
      property_id: options.propertyId,
      route_template: options.routeTemplate,
      test: options.test === true,
    });
    this.requireSuccess(response);
    const data = response.data!;
    if (!data.marker_id || !data.callback_url || !data.route_template || !data.expires_at) {
      throw new Error('WebDecoy returned an invalid SSRF canary');
    }
    return {
      markerId: data.marker_id,
      callbackUrl: data.callback_url,
      routeTemplate: data.route_template,
      expiresAt: data.expires_at,
      test: data.test === true,
    };
  }

  async reportSSRFInitiation(
    canary: Pick<SSRFCanary, 'markerId' | 'routeTemplate'>,
  ): Promise<SSRFInitiationReceipt> {
    const response = await this.request<{
      detection_id: string;
      marker_id: string;
      test: boolean;
    } & ApiErrorBody>('POST', '/api/v1/sdk/ssrf/initiate', {
      marker_id: canary.markerId,
      route_template: canary.routeTemplate,
    });
    this.requireSuccess(response);
    const data = response.data!;
    if (!data.detection_id || !data.marker_id) {
      throw new Error('WebDecoy returned an invalid SSRF initiation receipt');
    }
    return { detectionId: data.detection_id, markerId: data.marker_id, test: data.test === true };
  }

  async registerHoneyCredential(
    tokenId: string,
    keyedFingerprint: string,
    options: HoneyCredentialOptions,
  ): Promise<HoneyCredentialHandle> {
    const response = await this.request<{
      token_id: string;
      expires_at: string;
      test: boolean;
    } & ApiErrorBody>('POST', '/api/v1/sdk/honey-credentials', {
      property_id: options.propertyId,
      token_id: tokenId,
      keyed_fingerprint: keyedFingerprint,
      test: options.test === true,
    });
    this.requireSuccess(response);
    const data = response.data!;
    if (!data.token_id || !data.expires_at) {
      throw new Error('WebDecoy returned an invalid honey credential handle');
    }
    return {
      tokenId: data.token_id,
      keyedFingerprint,
      propertyId: options.propertyId,
      expiresAt: data.expires_at,
      test: data.test === true,
    };
  }

  async reportHoneyCredentialEvent(
    event: 'retrieval' | 'presentation',
    handle: HoneyCredentialHandle,
    routeTemplate: string,
  ): Promise<HoneyCredentialReceipt> {
    const response = await this.request<{
      detection_id: string;
      token_id: string;
      test: boolean;
    } & ApiErrorBody>('POST', `/api/v1/sdk/honey-credentials/${event}`, {
      property_id: handle.propertyId,
      token_id: handle.tokenId,
      keyed_fingerprint: handle.keyedFingerprint,
      route_template: routeTemplate,
    });
    this.requireSuccess(response);
    const data = response.data!;
    if (!data.detection_id || !data.token_id) {
      throw new Error('WebDecoy returned an invalid honey credential receipt');
    }
    return { detectionId: data.detection_id, tokenId: data.token_id, test: data.test === true };
  }

  private requireSuccess(response: ApiResponse<ApiErrorBody>): void {
    if (response.status === 401) {
      throw new Error('Invalid API key. Please check your Web Decoy configuration.');
    }
    if (response.status === 429) {
      throw new Error('Rate limit exceeded. Please try again later.');
    }
    if (response.status >= 400) {
      throw new Error(
        response.data?.error ||
          response.data?.message ||
          `API request failed: HTTP ${response.status}`,
      );
    }
    if (!response.data) {
      throw new Error('WebDecoy returned an empty response');
    }
  }

  /**
   * Send violation events to the ingest service
   */
  async sendViolations(events: ViolationEvent[]): Promise<void> {
    await this.sendViolationBatch(events);
  }

  /** Acknowledgment from ingest for one batch. Transport failures resolve false. */
  async sendViolationBatch(events: ViolationEvent[]): Promise<boolean> {
    try {
      const { status } = await this.request('POST', '/api/v1/sdk/violations/batch', { events });
      if (status >= 200 && status < 300) return true;
      if (this.config.debug) {
        console.warn(`[WebDecoy] Violation batch returned HTTP ${status}`);
      }
    } catch (error) {
      if (this.config.debug) {
        console.error('[WebDecoy] Failed to send violations:', error);
      }
    }
    return false;
  }

  /**
   * Send AI referral counts. Resolves true when the batch needs no retry:
   * accepted, or refused for a reason a retry cannot fix (a 4xx). Only a
   * server error or a network failure resolves false, so the caller retries
   * the same batch id.
   */
  /** Send the hourly check-in. Best effort: a failure waits for the next hour. */
  async checkin(body: SDKCheckin): Promise<void> {
    try {
      await this.request('POST', '/api/v1/sdk/checkin', body);
    } catch (error) {
      if (this.config.debug) {
        console.error('[WebDecoy] Check-in failed:', error);
      }
    }
  }

  /** Say what the application answered. Best effort: a failure is dropped. */
  async reportResponse(report: SDKResponseReport): Promise<void> {
    try {
      await this.request('POST', '/api/v1/sdk/response', report);
    } catch (error) {
      if (this.config.debug) {
        console.error('[WebDecoy] Response report failed:', error);
      }
    }
  }

  // Observability uses its own delivery path. An unavailable reporting
  // endpoint must never put the detector's circuit breaker into backoff.
  // Resolves to the HTTP status the service answered, or 0 when it gave none.
  async reportBrowserCheck(report: BrowserCheckReport): Promise<number> {
    let status = 0;
    for (let attempt = 0; attempt < 2; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.config.timeout);
      try {
        // 'manual', not 'error': some edge runtimes reject 'error' outright,
        // and a redirect read as a non-2xx answer is refused just the same.
        const res = await fetch(this.baseUrl + '/api/v1/sdk/browser-check-outcome', {
          method: 'POST', headers: this.headers, body: JSON.stringify(report),
          signal: controller.signal, redirect: 'manual',
        });
        status = res.status;
        if (status < 500) return status;
      } catch (error) {
        // Delivery is best effort. Retries reuse the same event identity.
        status = 0;
        if (this.config.debug) console.warn('[WebDecoy] browser-check report failed:', error);
      } finally {
        clearTimeout(timer);
      }
    }
    return status;
  }

  async sendAIReferrals(batch: AIReferralBatch): Promise<boolean> {
    try {
      const response = await this.request('POST', '/api/v1/sdk/ai-referrals', batch);
      // 429 is "not now", not "never": keep the batch for the next flush.
      return response.status < 500 && response.status !== 429;
    } catch (error) {
      if (this.config.debug) {
        console.error('[WebDecoy] Failed to send AI referrals:', error);
      }
      return false;
    }
  }

  /**
   * Get IP enrichment data from the ingest service
   */
  async getIPEnrichment(ip: string): Promise<IPEnrichmentData | null> {
    try {
      const response = await this.request<IPEnrichmentData>(
        'GET',
        `/api/v1/sdk/ip/${encodeURIComponent(ip)}/enrichment`,
      );
      if (response.status >= 400) return null;
      return response.data ?? null;
    } catch (error) {
      if (this.config.debug) {
        console.error('[WebDecoy] Failed to get IP enrichment:', error);
      }
      return null;
    }
  }

  /**
   * Validate the API key by making a test request
   */
  async validateAPIKey(): Promise<boolean> {
    try {
      // Send a minimal detection request to validate the key
      const testRequest: SDKDetectionRequest = {
        request_metadata: {
          method: 'GET',
          path: '/__webdecoy_test__',
          ip: '127.0.0.1',
          headers: {},
          timestamp: Date.now(),
        },
        local_analysis: {
          suspicious_headers: false,
          missing_sec_ch_ua: false,
          datacenter_ip: false,
          local_score: 0,
          needs_verification: false,
          flags: ['api_key_validation'],
        },
      };

      await this.detect(testRequest);
      return true;
    } catch (error) {
      if (error instanceof Error && error.message.includes('Invalid API key')) {
        return false;
      }
      // Other errors might be network-related, consider the key valid
      return true;
    }
  }
}

/**
 * Shape a detection request for the wire. The one place a report takes its
 * final form, so everything it must never carry is removed here.
 *
 * Credential header values (cookies, bearer tokens, API keys) are dropped; see
 * {@link reportableHeaders}.
 *
 * The detection service reads the client's ALPN list from `tls_info.alpn`; the
 * SDK once documented it as `alpn_protocols`, which the service ignores.
 * Callers still passing the old name get it sent under the name the service
 * reads, and the old key is never sent.
 */
export function toWireDetectionRequest(request: SDKDetectionRequest): SDKDetectionRequest {
  const { client_tls, ...reported } = request.request_metadata;
  const metadata: SDKDetectionRequest['request_metadata'] = {
    ...reported,
    headers: reportableHeaders(reported.headers ?? {}),
  };
  const tls = metadata.tls_info;
  if (tls && tls.alpn_protocols !== undefined) {
    const { alpn_protocols, ...rest } = tls;
    metadata.tls_info = { ...rest, alpn: rest.alpn ?? alpn_protocols };
  }
  return { ...request, request_metadata: metadata, ...(client_tls && { client_tls }) };
}
