import { Decision } from './decision';
import type { DecisionInit } from './decision';
import { stripeMetadata } from './stripe-metadata';
import type { SDKDetectionResponse } from './types';

const detection: SDKDetectionResponse = {
  decision: 'allow',
  confidence: 0,
  threat_level: 'MINIMAL',
  bot_detected: false,
  detection_id: 'det_1',
  rule_enforced: false,
};

const decide = (init: Partial<DecisionInit>, extra: Partial<SDKDetectionResponse> = {}) =>
  new Decision({ conclusion: 'ALLOW', ...init, detection: { ...detection, ...extra } });

describe('stripeMetadata', () => {
  it('carries the decision, its rule, the three answers and the stored detection', () => {
    const metadata = stripeMetadata(
      decide(
        { conclusion: 'DENY' },
        {
          stored: true,
          decision_rule: 'forged_identity',
          verdict: {
            automation: { value: 'automated', reason: 'declared_agent' },
            identity: { value: 'forged', agent: 'Googlebot', method: 'ip_rdns' },
            behaviour: { severity: 'hostile', findings: ['secret_probe'] },
          },
        },
      ),
    );

    expect(metadata).toEqual({
      webdecoy_decision: 'deny',
      webdecoy_rule: 'forged_identity',
      webdecoy_automation: 'automated',
      webdecoy_identity: 'forged',
      webdecoy_agent: 'Googlebot',
      webdecoy_behaviour: 'hostile',
      webdecoy_detection_id: 'det_1',
    });
  });

  it('leaves out every answer nobody gave', () => {
    expect(stripeMetadata(decide({}))).toEqual({ webdecoy_decision: 'allow' });
  });

  it('gives nothing for a request that was never checked', () => {
    expect(stripeMetadata(undefined)).toEqual({});
  });

  it('does not report an error as an allow', () => {
    const decision = decide({ conclusion: 'ERROR', error: 'timeout' });
    expect(decision.allowed).toBe(true);
    expect(stripeMetadata(decision)).toEqual({ webdecoy_decision: 'error' });
  });

  it.each(['RUN', 'CACHED'] as const)('names the local rule that refused (%s)', (state) => {
    const decision = decide({
      conclusion: 'DENY',
      results: [
        { rule: 'dry', state: 'DRY_RUN', conclusion: 'DENY' },
        { rule: 'tripwire', state, conclusion: 'DENY' },
      ],
    });
    expect(stripeMetadata(decision)).toEqual({
      webdecoy_decision: 'deny',
      webdecoy_rule: 'tripwire',
    });
  });

  it('stays inside the limits Stripe sets on keys and values', () => {
    const metadata = stripeMetadata(
      decide(
        {},
        {
          verdict: {
            automation: { value: 'automated' },
            identity: { value: 'claimed', agent: 'x'.repeat(2000) },
            behaviour: { severity: 'none', findings: [] },
          },
        },
      ),
    );
    for (const [key, value] of Object.entries(metadata)) {
      expect(key).toMatch(/^webdecoy_[a-z_]{1,31}$/);
      expect(value.length).toBeLessThanOrEqual(500);
    }
    expect(metadata.webdecoy_agent).toHaveLength(500);
  });
});
