import type { WebDecoyClient } from './client';
import type { Decision } from './decision';
import { base64urlDecode, sha256Hex } from './webcrypto';

export type BrowserCheckReport =
  | { outcome: 'challenged'; event_id: string; conclusion: Decision['conclusion']; status?: number }
  | { outcome: 'served'; token_digest: string; conclusion: Decision['conclusion']; status: number };

// Parse only to avoid reporting ordinary requests. Ingest matches the digest of
// the entire token against the exact token it minted before counting a response.
export class BrowserCheckReporter {
  private readonly challenges = new WeakMap<Decision, string>();
  private readonly clearances = new WeakMap<Decision, string>();
  private readonly delivered = new Map<string, number>();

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

  async challenge(client: WebDecoyClient, decision: Decision, status: number | undefined): Promise<void> {
    let id = this.challenges.get(decision);
    if (!id) {
      id = crypto.randomUUID();
      this.challenges.set(decision, id);
    }
    await client.reportBrowserCheck({ outcome: 'challenged', event_id: id, conclusion: decision.conclusion, status });
  }

  served(client: WebDecoyClient, decision: Decision, status: number): Promise<void> | undefined {
    const token = this.clearances.get(decision);
    if (!token) return;
    return this.reportServed(client, token, decision.conclusion, status);
  }

  private async reportServed(client: WebDecoyClient, token: string, conclusion: Decision['conclusion'], status: number) {
    const digest = await sha256Hex(token);
    const now = Date.now();
    if ((this.delivered.get(digest) ?? 0) > now) return;
    if (await client.reportBrowserCheck({ outcome: 'served', token_digest: digest, conclusion, status })) {
      // Only a traffic optimization. Ingest's atomic update deduplicates across replicas.
      if (this.delivered.size >= 512) this.delivered.delete(this.delivered.keys().next().value!);
      this.delivered.set(digest, now + 900_000);
    }
  }
}
