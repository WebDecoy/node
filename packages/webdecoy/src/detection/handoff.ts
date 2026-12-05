import type { EvidenceFamily } from './types';

export const HANDOFF_POLICY = 'human-agent-handoff-v1' as const;
export const ACTION_WINDOW_QUANTUM_MS = 250;
export const ACTION_WINDOW_LIMIT = 48;
export const ACTION_WINDOW_BYTE_LIMIT = 8192;

export type ActionKind = 'click' | 'key' | 'scroll' | 'touch';
export type ActorKind = 'human' | 'agent' | 'unknown';
export type ActionEvidenceFamily = Extract<EvidenceFamily,
  'pointer_path' | 'pointer_provenance' | 'typing_cadence' |
  'scroll_behavior' | 'touch_provenance' | 'field_injection'>;

export interface ActionWindow {
  t: number;
  kind: ActionKind;
  events: number;
  humanEvidenceFamilies: ActionEvidenceFamily[];
  agentEvidenceFamilies: ActionEvidenceFamily[];
}

export interface ActionWindows {
  version: 1;
  quantumMs: 250;
  maxWindows: 48;
  truncated: boolean;
  windows: ActionWindow[];
}

export interface ActorRun {
  actor: ActorKind;
  startQ: number;
  endQ: number;
  windows: number;
  actions: number;
  confidence: number;
  evidenceFamilies: ActionEvidenceFamily[];
}

export interface ControlHandoff {
  direction: 'human_to_agent' | 'agent_to_human';
  atQ: number;
  confidence: number;
  beforeEvidenceFamilies: ActionEvidenceFamily[];
  afterEvidenceFamilies: ActionEvidenceFamily[];
}

export interface HandoffObservation {
  id: typeof HANDOFF_POLICY;
  mode: 'observe';
  status: 'detected' | 'clear' | 'unknown';
  truncated: boolean;
  quantumMs: 250;
  runs: ActorRun[];
  handoffs: ControlHandoff[];
}

const ACTION_KINDS = new Set<ActionKind>(['click', 'key', 'scroll', 'touch']);
const ACTION_EVIDENCE_FAMILIES = new Set<ActionEvidenceFamily>([
  'pointer_path', 'pointer_provenance', 'typing_cadence',
  'scroll_behavior', 'touch_provenance', 'field_injection',
]);

function validFamilyList(value: unknown): value is ActionEvidenceFamily[] {
  return Array.isArray(value) && value.length <= 4 &&
    value.every((family) => typeof family === 'string' && ACTION_EVIDENCE_FAMILIES.has(family as ActionEvidenceFamily)) &&
    new Set(value).size === value.length;
}

function parseActionWindows(value: unknown): ActionWindows | null {
  if (!value || typeof value !== 'object') return null;
  const candidate = value as Partial<ActionWindows>;
  if (candidate.version !== 1 || candidate.quantumMs !== ACTION_WINDOW_QUANTUM_MS ||
      candidate.maxWindows !== ACTION_WINDOW_LIMIT || typeof candidate.truncated !== 'boolean' ||
      !Array.isArray(candidate.windows) || candidate.windows.length > ACTION_WINDOW_LIMIT) return null;
  try {
    if (JSON.stringify(value).length > ACTION_WINDOW_BYTE_LIMIT) return null;
  } catch { return null; }
  let previousT = -1;
  for (const item of candidate.windows) {
    const window = item as Partial<ActionWindow>;
    if (!window || !Number.isInteger(window.t) || window.t! < previousT || window.t! < 0 || window.t! > 65535 ||
        !ACTION_KINDS.has(window.kind as ActionKind) || !Number.isInteger(window.events) || window.events! < 1 || window.events! > 255 ||
        !validFamilyList(window.humanEvidenceFamilies) || !validFamilyList(window.agentEvidenceFamilies)) return null;
    previousT = window.t!;
  }
  return candidate as ActionWindows;
}

function actorForWindow(window: ActionWindow): ActorKind {
  const human = window.humanEvidenceFamilies.length > 0;
  const agent = window.agentEvidenceFamilies.length > 0;
  if (human === agent) return 'unknown';
  return human ? 'human' : 'agent';
}

function confidence(families: ActionEvidenceFamily[]): number {
  return families.length > 1 ? 0.9 : 0.75;
}

function buildRuns(windows: ActionWindow[]): ActorRun[] {
  const runs: ActorRun[] = [];
  for (const window of windows) {
    const actor = actorForWindow(window);
    const evidence = actor === 'human' ? window.humanEvidenceFamilies : actor === 'agent' ? window.agentEvidenceFamilies : [];
    const last = runs.at(-1);
    if (last?.actor === actor) {
      last.endQ = window.t;
      last.windows++;
      last.actions += window.events;
      last.evidenceFamilies = [...new Set([...last.evidenceFamilies, ...evidence])].sort() as ActionEvidenceFamily[];
      last.confidence = actor === 'unknown' ? 0 : confidence(last.evidenceFamilies);
    } else {
      runs.push({ actor, startQ: window.t, endQ: window.t, windows: 1, actions: window.events,
        confidence: actor === 'unknown' ? 0 : confidence(evidence), evidenceFamilies: [...evidence].sort() });
    }
  }
  return runs;
}

export function observeHumanAgentHandoff(actionWindowsValue: unknown): HandoffObservation {
  const actionWindows = parseActionWindows(actionWindowsValue);
  if (!actionWindows) {
    return { id: HANDOFF_POLICY, mode: 'observe', status: 'unknown', truncated: false,
      quantumMs: 250, runs: [], handoffs: [] };
  }
  const runs = buildRuns(actionWindows.windows);
  const handoffs: ControlHandoff[] = [];
  for (let index = 1; index < runs.length; index++) {
    const before = runs[index - 1];
    const after = runs[index];
    if (before.actor === 'unknown' || after.actor === 'unknown' || before.actor === after.actor) continue;
    handoffs.push({
      direction: `${before.actor}_to_${after.actor}` as ControlHandoff['direction'],
      atQ: after.startQ,
      confidence: Math.min(before.confidence, after.confidence),
      beforeEvidenceFamilies: before.evidenceFamilies,
      afterEvidenceFamilies: after.evidenceFamilies,
    });
  }
  const status = handoffs.length ? 'detected' : actionWindows.truncated ? 'unknown' :
    runs.some((run) => run.actor !== 'unknown') ? 'clear' : 'unknown';
  return { id: HANDOFF_POLICY, mode: 'observe', status, truncated: actionWindows.truncated,
    quantumMs: 250, runs, handoffs };
}
