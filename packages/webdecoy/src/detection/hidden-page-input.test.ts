import fixture from './fixtures/hidden-page-input.json';
import { observeHiddenPageInput } from './hidden-page-input';

describe('hidden-page input observation', () => {
  for (const testCase of fixture.cases) {
    it(testCase.name, () => {
      expect(observeHiddenPageInput(testCase.summary)).toMatchObject({
        id: 'hidden-page-input-v1',
        mode: 'observe',
        status: testCase.status,
      });
    });
  }

  it('does not expose arbitrary caller fields', () => {
    const observed = observeHiddenPageInput({
      ...fixture.cases[0].summary,
      text: 'PRIVATE',
      coordinates: [{ x: 10, y: 20 }],
      selector: '#checkout',
    });
    expect(JSON.stringify(observed)).not.toMatch(/PRIVATE|coordinates|checkout/);
  });
});
