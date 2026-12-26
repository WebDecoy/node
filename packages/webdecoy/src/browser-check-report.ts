import type { WebDecoyClient } from './client';
import type { Decision } from './decision';
import { base64urlDecode, sha256Hex } from './webcrypto';

export type BrowserCheckReport =
  | { outcome: 'challenged'; event_id: string; conclusion: Decision['conclusion']; status?: number }
  | { outcome: 'served'; token_digest: string; conclusion: Decision['conclusion']; status: number };

const REFUSED_PAUSE_MS = 15 * 60_000;
const UNAVAILABLE_PAUSE_MS = 30_000;

// Parse only to avoid reporting ordinary requests. Ingest matches the digest of
// the entire token against the exact token it minted before counting a response.
export class BrowserCheckReporter {
  private readonly challenges = new WeakMap<Decision, string>();
  private readonly clearances = new WeakMap<Decision, string>();
  private readonly delivered = new Map<string, number>();
  // No report is sent before this time. Set when the service cannot take
  // them, so a key it refuses or an outage costs one request, not one a visit.
  private pausedUntil = 0;

  observe(decision: Decision, headers?: Record<string, string>): void {
    const cookie = headers?.cookie ?? (headers && Object.entries(headers).find(([name]) => name.toLowerCase() === 'cookie')?.[1]);
    const token = cookie?.match(/(?:^|;\s*)wd_clearance=([^;\s]+)/)?.[1];
    if (!token || token.length > 4096) return;
    try {
      const [body, signature, extra] = token.split('.');
      if (!body || !signature || extra !== undefined) return;
      const claims = JSON.parse(base64urlDecode(body));
      const now = Date.now() / 1000;
      if (claims?.browser_check?.grant_id && claims.browser_check.report_id &&
          !claims.typ && !claims.scope && Number.isFinite(claims.iat) && Number.isFinite(claims.exp) &&
          claims.iat <= now + 30 && now < Math.min(claims.exp, claims.iat + 900)) {
        this.clearances.set(decision, token);
      }
    } catch {
      // Malformed cookies supply no telemetry and never affect the verdict.
    }
  }

  // Reserve one opaque reference per checked request. Rendering a page is
  // independent of reporting what the application actually returned.
  reference(decision: Decision): string {
    let id = this.challenges.get(decision);
    if (!id) {
      id = crypto.randomUUID();
      this.challenges.set(decision, id);
    }
    return id;
  }

  async challenge(client: WebDecoyClient, decision: Decision, status: number | undefined): Promise<void> {
    if (Date.now() < this.pausedUntil) return;
    const id = this.reference(decision);
    this.answered(await client.reportBrowserCheck({ outcome: 'challenged', event_id: id, conclusion: decision.conclusion, status }));
  }

  served(client: WebDecoyClient, decision: Decision, status: number): Promise<void> | undefined {
    const token = this.clearances.get(decision);
    if (!token || Date.now() < this.pausedUntil) return;
    return this.reportServed(client, token, decision.conclusion, status);
  }

  private async reportServed(client: WebDecoyClient, token: string, conclusion: Decision['conclusion'], status: number) {
    const digest = await sha256Hex(token);
    const now = Date.now();
    if ((this.delivered.get(digest) ?? 0) > now) return;
    // Any answer below 500 is final for this token: sending it again would get
    // the same one. Only a traffic optimization, since ingest's atomic update
    // deduplicates across replicas.
    if (this.answered(await client.reportBrowserCheck({ outcome: 'served', token_digest: digest, conclusion, status }))) {
      if (this.delivered.size >= 512) this.delivered.delete(this.delivered.keys().next().value!);
      this.delivered.set(digest, now + 900_000);
    }
  }

  // Returns whether the service gave a final answer for this one report.
  private answered(status: number): boolean {
    if (status === 401 || status === 403 || status === 404) {
      // The key is not site-scoped, or the service has no such endpoint yet.
      this.pausedUntil = Date.now() + REFUSED_PAUSE_MS;
    } else if (status === 0 || status === 429 || status >= 500) {
      this.pausedUntil = Date.now() + UNAVAILABLE_PAUSE_MS;
      return false;
    }
    return true;
  }
}
