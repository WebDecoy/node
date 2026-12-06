import { BehavioralCollector } from './behavioral';

function pointer(type: string, overrides: Partial<PointerEvent> = {}): PointerEvent {
  return {
    type,
    pointerType: 'mouse',
    isPrimary: true,
    button: 0,
    clientX: 40,
    clientY: 60,
    pressure: 0,
    tiltX: 0,
    tiltY: 0,
    tangentialPressure: 0,
    ...overrides,
  } as PointerEvent;
}

it('keeps bounded press provenance without coordinates and does not reuse an approach', () => {
  const collector = new BehavioralCollector();
  collector.recordPointer(pointer('pointermove'));
  collector.recordPointer(pointer('pointerdown'));
  collector.recordPointer(pointer('pointerdown', { pressure: 0.5 }));
  collector.recordPointer(
    pointer('pointerdown', { pointerType: 'touch', clientX: 900, clientY: 700 })
  );

  const inputForensics = collector.analyze().inputForensics as Record<string, unknown>;
  const press = inputForensics.pressProvenance;
  expect(press).toEqual({
    version: 1,
    supported: true,
    maxPresses: 64,
    truncated: false,
    mousePresses: 2,
    zeroPressurePresses: 1,
    samePointMovePresses: 1,
    distinctPressPlaces: 1,
  });
  expect(JSON.stringify(press)).not.toMatch(
    /clientX|clientY|coordinate|selector|target|40|60|900|700/
  );
});

it('caps eligible presses and reports truncation', () => {
  const collector = new BehavioralCollector();
  for (let i = 0; i < 65; i++) {
    collector.recordPointer(pointer('pointerdown', { clientX: i, clientY: i }));
  }
  const inputForensics = collector.analyze().inputForensics as Record<string, unknown>;
  expect(inputForensics.pressProvenance).toMatchObject({
    maxPresses: 64,
    truncated: true,
    mousePresses: 64,
    zeroPressurePresses: 64,
  });
});
