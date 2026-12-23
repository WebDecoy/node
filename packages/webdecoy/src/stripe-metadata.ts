import type { ProtectResult } from './decision';

/** Stripe's limit on the length of one metadata value. */
const MAX_VALUE_LENGTH = 500;

/**
 * A decision as Stripe metadata, so Radar rules can read it.
 *
 * Pass it as `metadata` when you create a PaymentIntent, or as
 * `payment_intent_data.metadata` when you create a Checkout Session. It
 * describes the request that created the payment. It holds no IP address and
 * no User-Agent, and it calls neither Stripe nor WebDecoy.
 *
 * Every key starts with `webdecoy_`. A key is left out when there is no answer
 * for it, and a Radar comparison against a missing key never matches.
 *
 * @example
 * ```typescript
 * const intent = await stripe.paymentIntents.create({
 *   amount: 2000,
 *   currency: 'usd',
 *   metadata: { order_id: order.id, ...stripeMetadata(req.webdecoyDecision) },
 * });
 * // Radar rule: Block if ::webdecoy_decision:: = 'deny'
 * ```
 *
 * @param decision - What `protect()` returned. `undefined`, as on a skipped
 *   path, gives an empty object: "not checked" must not read as "allowed".
 */
export function stripeMetadata(decision: ProtectResult | undefined): Record<string, string> {
  if (!decision) return {};

  const { detection, conclusion } = decision;
  const verdict = detection.verdict;

  const fields: Record<string, string | undefined> = {
    // 'error' stays 'error'. The request was served, but nothing cleared it.
    webdecoy_decision: conclusion.toLowerCase(),
    webdecoy_rule: detection.decision_rule ?? decidingLocalRule(decision),
    webdecoy_automation: verdict?.automation.value,
    webdecoy_identity: verdict?.identity.value,
    webdecoy_agent: verdict?.identity.agent,
    webdecoy_behaviour: verdict?.behaviour.severity,
    // Only a stored detection can be looked up in the dashboard.
    webdecoy_detection_id: detection.stored ? detection.detection_id : undefined,
  };

  const metadata: Record<string, string> = {};
  for (const [key, value] of Object.entries(fields)) {
    if (value) metadata[key] = value.slice(0, MAX_VALUE_LENGTH);
  }
  return metadata;
}

/** The local rule that refused the request, when one did. */
function decidingLocalRule({ conclusion, results }: ProtectResult): string | undefined {
  if (conclusion !== 'DENY' && conclusion !== 'CHALLENGE') return undefined;
  return results.find(
    (r) => (r.state === 'RUN' || r.state === 'CACHED') && r.conclusion === conclusion,
  )?.rule;
}
