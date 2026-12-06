import fixture from './fixtures/pointer-press-provenance.json';
import { observePointerPressProvenance } from './pointer-press-provenance';

describe('pointer press provenance observation', () => {
  it.each(fixture.cases)('$name', ({ summary, status }) => {
    const result = observePointerPressProvenance(summary);
    expect(result.status).toBe(status);
    expect(result.mode).toBe('observe');
    expect(result.evidenceFamily).toBe('pointer_provenance');
  });

  it('returns bounded ratios without raw placement', () => {
    const result = observePointerPressProvenance(fixture.cases[0].summary);
    expect(result).toMatchObject({
      status: 'observed',
      mousePresses: 4,
      zeroPressureRatio: 1,
      samePointMoveRatio: 0,
      repeatedPlacementRatio: 0.75,
    });
    expect(JSON.stringify(result)).not.toMatch(/clientX|clientY|coordinate|selector|target/);
  });

  it.each([NaN, Infinity, -Infinity])('rejects non-finite count %s', (invalid) => {
    expect(
      observePointerPressProvenance({ ...fixture.cases[0].summary, mousePresses: invalid }).status
    ).toBe('unknown');
  });
});
