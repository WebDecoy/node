export const HIDDEN_PAGE_INPUT_POLICY = 'hidden-page-input-v1' as const;

const MAX_EVENTS = 64;
type ActionKind = 'keyboard' | 'pointer';

export interface HiddenPageInputObservation {
  id: typeof HIDDEN_PAGE_INPUT_POLICY;
  mode: 'observe';
  status: 'observed' | 'unknown';
  evidenceFamily: 'page_visibility_input';
  hiddenTrustedEvents: number;
  hiddenTrustedPointerDowns: number;
  hiddenTrustedFocusedEvents: number;
  actionKinds: ActionKind[];
  truncated: boolean;
}

function unknown(): HiddenPageInputObservation {
  return {
    id: HIDDEN_PAGE_INPUT_POLICY,
    mode: 'observe',
    status: 'unknown',
    evidenceFamily: 'page_visibility_input',
    hiddenTrustedEvents: 0,
    hiddenTrustedPointerDowns: 0,
    hiddenTrustedFocusedEvents: 0,
    actionKinds: [],
    truncated: false,
  };
}

function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= MAX_EVENTS;
}

/** Describe trusted input delivered while the page was hidden. Never scores. */
export function observeHiddenPageInput(value: unknown): HiddenPageInputObservation {
  if (!value || typeof value !== 'object') return unknown();
  const summary = value as Record<string, unknown>;
  const events = summary.hiddenTrustedEvents;
  const pointerDowns = summary.hiddenTrustedPointerDowns;
  const focused = summary.hiddenTrustedFocusedEvents;
  if (
    summary.version !== 1 ||
    summary.supported !== true ||
    summary.maxEvents !== MAX_EVENTS ||
    typeof summary.truncated !== 'boolean' ||
    !count(events) ||
    !count(pointerDowns) ||
    !count(focused) ||
    pointerDowns > events ||
    focused > events ||
    events === 0 ||
    (summary.truncated === true && events !== MAX_EVENTS) ||
    !Array.isArray(summary.actionKinds)
  )
    return unknown();

  const kinds = summary.actionKinds;
  if (
    kinds.length < 1 ||
    kinds.length > 2 ||
    kinds.some((kind) => kind !== 'keyboard' && kind !== 'pointer') ||
    new Set(kinds).size !== kinds.length ||
    kinds.join(',') !== [...kinds].sort().join(',') ||
    kinds.includes('pointer') !== pointerDowns > 0 ||
    kinds.includes('keyboard') !== events > pointerDowns
  )
    return unknown();

  return {
    id: HIDDEN_PAGE_INPUT_POLICY,
    mode: 'observe',
    status: 'observed',
    evidenceFamily: 'page_visibility_input',
    hiddenTrustedEvents: events,
    hiddenTrustedPointerDowns: pointerDowns,
    hiddenTrustedFocusedEvents: focused,
    actionKinds: kinds as ActionKind[],
    truncated: summary.truncated,
  };
}
