export const POINTER_PRESS_PROVENANCE_POLICY = 'pointer-press-provenance-v1' as const;

const MAX_PRESSES = 64;
const MIN_PRESSES = 3;

export interface PointerPressProvenanceObservation {
  id: typeof POINTER_PRESS_PROVENANCE_POLICY;
  mode: 'observe';
  status: 'observed' | 'unknown';
  evidenceFamily: 'pointer_provenance';
  mousePresses: number;
  zeroPressurePresses: number;
  samePointMovePresses: number;
  distinctPressPlaces: number;
  zeroPressureRatio: number;
  samePointMoveRatio: number;
  repeatedPlacementRatio: number;
}

function count(value: unknown): value is number {
  return (
    typeof value === 'number' &&
    Number.isFinite(value) &&
    Number.isInteger(value) &&
    value >= 0 &&
    value <= MAX_PRESSES
  );
}

function unknown(): PointerPressProvenanceObservation {
  return {
    id: POINTER_PRESS_PROVENANCE_POLICY,
    mode: 'observe',
    status: 'unknown',
    evidenceFamily: 'pointer_provenance',
    mousePresses: 0,
    zeroPressurePresses: 0,
    samePointMovePresses: 0,
    distinctPressPlaces: 0,
    zeroPressureRatio: 0,
    samePointMoveRatio: 0,
    repeatedPlacementRatio: 0,
  };
}

/** Return bounded descriptive counts. No suspicious/clear threshold exists. */
export function observePointerPressProvenance(value: unknown): PointerPressProvenanceObservation {
  if (!value || typeof value !== 'object') return unknown();
  const summary = value as Record<string, unknown>;
  const presses = summary.mousePresses;
  const zero = summary.zeroPressurePresses;
  const same = summary.samePointMovePresses;
  const distinct = summary.distinctPressPlaces;
  if (
    summary.version !== 1 ||
    summary.supported !== true ||
    summary.maxPresses !== MAX_PRESSES ||
    summary.truncated !== false ||
    !count(presses) ||
    !count(zero) ||
    !count(same) ||
    !count(distinct) ||
    presses < MIN_PRESSES ||
    zero > presses ||
    same > presses ||
    distinct < 1 ||
    distinct > presses
  )
    return unknown();
  return {
    id: POINTER_PRESS_PROVENANCE_POLICY,
    mode: 'observe',
    status: 'observed',
    evidenceFamily: 'pointer_provenance',
    mousePresses: presses,
    zeroPressurePresses: zero,
    samePointMovePresses: same,
    distinctPressPlaces: distinct,
    zeroPressureRatio: zero / presses,
    samePointMoveRatio: same / presses,
    repeatedPlacementRatio: 1 - distinct / presses,
  };
}
