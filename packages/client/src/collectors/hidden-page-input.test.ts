import { BehavioralCollector } from './behavioral';

function setPageState(visibilityState: DocumentVisibilityState, focused: boolean): void {
  Object.defineProperty(document, 'visibilityState', {
    configurable: true,
    value: visibilityState,
  });
  Object.defineProperty(document, 'hasFocus', { configurable: true, value: () => focused });
}

function key(isTrusted = true): KeyboardEvent {
  return {
    type: 'keydown',
    isTrusted,
    key: 'a',
    code: 'KeyA',
    repeat: false,
    isComposing: false,
    target: document.body,
  } as unknown as KeyboardEvent;
}

function pointer(isTrusted = true): PointerEvent {
  return {
    type: 'pointerdown',
    isTrusted,
    pointerType: 'mouse',
    isPrimary: true,
    button: 0,
    clientX: 10,
    clientY: 10,
    pressure: 0,
  } as unknown as PointerEvent;
}

function summary(collector: BehavioralCollector): Record<string, unknown> {
  const analysis = collector.analyze();
  const forensics = analysis.inputForensics as Record<string, Record<string, unknown>>;
  return forensics.hiddenPageInput;
}

describe('hidden page input collection', () => {
  afterEach(() => setPageState('visible', true));

  it('retains only bounded aggregate kinds and hidden trusted counts', () => {
    setPageState('hidden', true);
    const collector = new BehavioralCollector();
    collector.recordKeyEvent(key());
    collector.recordPointer(pointer());

    expect(summary(collector)).toEqual({
      version: 1,
      supported: true,
      maxEvents: 64,
      truncated: false,
      hiddenTrustedEvents: 2,
      hiddenTrustedPointerDowns: 1,
      hiddenTrustedFocusedEvents: 2,
      actionKinds: ['keyboard', 'pointer'],
    });
  });

  it('excludes foreground and script-dispatched input', () => {
    setPageState('visible', true);
    const collector = new BehavioralCollector();
    collector.recordKeyEvent(key());
    collector.recordPointer(pointer());
    setPageState('hidden', false);
    collector.recordKeyEvent(key(false));
    collector.recordPointer(pointer(false));

    expect(summary(collector)).toMatchObject({
      hiddenTrustedEvents: 0,
      hiddenTrustedPointerDowns: 0,
      hiddenTrustedFocusedEvents: 0,
      actionKinds: [],
    });
  });

  it('caps events and reports truncation without retaining event data', () => {
    setPageState('hidden', false);
    const collector = new BehavioralCollector();
    for (let i = 0; i < 65; i++) collector.recordPointer(pointer());

    expect(summary(collector)).toMatchObject({
      maxEvents: 64,
      truncated: true,
      hiddenTrustedEvents: 64,
      hiddenTrustedPointerDowns: 64,
      hiddenTrustedFocusedEvents: 0,
      actionKinds: ['pointer'],
    });
  });
});
