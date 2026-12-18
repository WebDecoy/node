import type { ApplicationContext, WireApplicationContext } from './types';

// The same alphabets the detection service enforces. A context the service
// would reject is dropped here instead, because the service answers an
// invalid context with HTTP 400 and that would cost the request its verdict.
const REFERENCE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;
const ACTION = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/;
const OUTCOMES = ['attempted', 'started', 'completed', 'failed', 'refused', 'unknown'];

/**
 * Shape application context for the wire, or return undefined when it does
 * not meet the contract: `requestId`, `action` and `outcome` are required,
 * references are 1 to 128 ASCII letters, digits, dots, underscores, colons or
 * hyphens starting with a letter or digit, and an action is at most 64.
 */
export function toWireApplicationContext(context: ApplicationContext): WireApplicationContext | undefined {
  if (!context || typeof context !== 'object') return undefined;
  const { requestId, action, outcome, accountRef, tenantRef, authenticated } = context;
  if (typeof requestId !== 'string' || !REFERENCE.test(requestId)) return undefined;
  if (typeof action !== 'string' || !ACTION.test(action)) return undefined;
  if (!OUTCOMES.includes(outcome)) return undefined;
  for (const reference of [accountRef, tenantRef]) {
    if (reference !== undefined && (typeof reference !== 'string' || !REFERENCE.test(reference))) return undefined;
  }
  if (authenticated !== undefined && typeof authenticated !== 'boolean') return undefined;
  return {
    request_id: requestId,
    action,
    outcome,
    ...(accountRef !== undefined && { account_ref: accountRef }),
    ...(tenantRef !== undefined && { tenant_ref: tenantRef }),
    ...(authenticated !== undefined && { authenticated }),
  };
}
