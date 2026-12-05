import { inputTimingObservation, observeInputTiming } from './input-timing-observation';
import { DetectionEngine } from './engine';
import type { Signals } from './types';
import fixtures from './fixtures/input-timing.json';

describe('ordinary-input timing observation', () => {
  for (const fixture of fixtures.cases) {
    it(fixture.name, () => {
      const before = JSON.stringify(fixture.signals);
      const result = inputTimingObservation(fixture.signals);
      expect(result.status).toBe(fixture.status);
      expect(result.mode).toBe('observe');
      expect(result.detections).toHaveLength(fixture.status === 'detected' ? 1 : 0);
      expect(JSON.stringify(fixture.signals)).toBe(before);
    });
  }

  it('leaves older clients without a new observation', () => {
    expect(observeInputTiming({})).toBeUndefined();
    expect(observeInputTiming({ behavioral: { inputForensics: {} } })).toBeUndefined();
  });

  it('never changes either scoring policy, even for explicit automation', () => {
    const signals = fixtures.cases[0].signals as Signals;
    const context = { ip: '203.0.113.9', siteKey: 'timing-test', userAgent: 'Mozilla/5.0', widgetInteraction: false };
    for (const scoringPolicy of ['weighted-mean-v1', 'noisy-or-floors-v1'] as const) {
      for (const webdriver of [false, true]) {
        const withTiming = { ...signals, environmental: { webdriver } };
        const withoutTiming = { ...withTiming, behavioral: { ...signals.behavioral, inputForensics: undefined } };
        const actual = new DetectionEngine({ requirePoW: false, scoringPolicy }).score(withTiming, context);
        const baseline = new DetectionEngine({ requirePoW: false, scoringPolicy }).score(withoutTiming, context);
        const { observations, timestamp, ...decision } = actual;
        expect(observations).toEqual([{ id: 'regular-input-timing-v1', ...inputTimingObservation(signals) }]);
        expect({ ...decision, timestamp: baseline.timestamp }).toEqual(baseline);
        expect(timestamp).toBeGreaterThan(0);
      }
    }
  });

  it.each([NaN, Infinity, -Infinity])('treats non-finite variance %s as unknown', (variance) => {
    const signals = JSON.parse(JSON.stringify(fixtures.cases[0].signals));
    signals.behavioral.inputForensics.keyTiming.intervals.variance = variance;
    expect(inputTimingObservation(signals).status).toBe('unknown');
  });
});
