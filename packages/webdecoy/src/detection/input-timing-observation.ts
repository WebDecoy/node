import type { Signals, RegularInputTimingObservation } from './types';
type Summary = { samples: number; mean: number; variance: number };
type Result = Omit<RegularInputTimingObservation, 'id'>;

export const INPUT_TIMING_POLICY = 'regular-input-timing-v1';
const object = (value: unknown): Record<string, unknown> => value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
const number = (value: unknown): value is number => typeof value === 'number' && Number.isFinite(value);
const count = (value: unknown, min: number, max: number): value is number => number(value) && Number.isInteger(value) && value >= min && value <= max;

function summary(value: unknown, maxSamples: number): Summary | null {
  const s = object(value);
  if (!count(s.samples, 20, maxSamples) ||
      !number(s.mean) || !number(s.variance) || !number(s.min) || !number(s.max) ||
      s.min < 20 || s.max > 2000 || s.min >= s.max ||
      s.mean <= s.min || s.mean >= s.max || s.variance <= 0 ||
      s.variance > (s.max - s.min) ** 2 / 4) return null;
  return { samples: s.samples, mean: s.mean, variance: s.variance };
}

// A descriptive observation, not an automation verdict. Timing quantization,
// assistive input and scripted input can overlap; never feed this into scoring.
export function inputTimingObservation(signals: unknown): Result {
  const result: Result = { mode: 'observe', status: 'unknown', detections: [] };
  const b = object(object(signals).behavioral);
  const typing = object(object(object(signals).formAnalysis).typing);
  const timing = object(object(b.inputForensics).keyTiming);
  if (timing.version !== 1 || !count(timing.keydowns, 21, 200) ||
      !count(b.totalPoints, 1, 1000000) || b.touchEvents !== 0 ||
      b.pointerHasNonMouseType !== false ||
      typing.pasteEvents !== 0 || typing.pasteInputs !== 0 ||
      typing.inputsWithoutKeys !== 0 || typing.inputsWithoutInputType !== 0 ||
      typing.inputEvents !== timing.keydowns) return result;
  const intervals = summary(timing.intervals, 199);
  const holds = summary(timing.holds, 200);
  if (!intervals || !holds || intervals.samples !== timing.keydowns - 1 ||
      holds.samples !== timing.keydowns) return result;
  const regular = (s: Summary) => s.variance < (s.mean * 0.08) ** 2;
  result.status = regular(intervals) && regular(holds) ? 'detected' : 'clear';
  if (result.status === 'detected') result.detections.push({
    id: 'regular-input-timing',
    reason: 'Regular input timing; descriptive observation, not proof of automation',
  });
  return result;
}

export function observeInputTiming(signals: Signals): RegularInputTimingObservation | undefined {
  const forensics = object(object(signals.behavioral).inputForensics);
  if (!Object.prototype.hasOwnProperty.call(forensics, 'keyTiming')) return undefined;
  return { id: INPUT_TIMING_POLICY, ...inputTimingObservation(signals) };
}
