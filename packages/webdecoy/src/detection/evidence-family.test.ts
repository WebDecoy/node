import fixtures from './fixtures/evidence-families.json';
import { annotateEvidenceFamilies, evidenceFamilyForDetection } from './evidence-family';
import { calculateCategoryScores, calculateFinalScore } from './scoring';
import { DEFAULT_WEIGHTS } from './weights';
import type { Detection } from './types';

describe('evidence family attribution', () => {
  it.each(fixtures.cases)('$reason', ({ reason, family }) => {
    expect(evidenceFamilyForDetection({ category: 'behavioral', score: 0.5, confidence: 0.5, reason }))
      .toBe(family);
  });

  it('does not change category or final scores', () => {
    const detections: Detection[] = [
      { category: 'vision_ai', score: 0.7, confidence: 0.6, reason: fixtures.cases[0].reason },
      { category: 'behavioral', score: 0.5, confidence: 0.5, reason: fixtures.cases[2].reason },
    ];
    const before = calculateFinalScore(calculateCategoryScores(detections, DEFAULT_WEIGHTS), DEFAULT_WEIGHTS);
    annotateEvidenceFamilies(detections);
    const after = calculateFinalScore(calculateCategoryScores(detections, DEFAULT_WEIGHTS), DEFAULT_WEIGHTS);
    expect(after).toBe(before);
    expect(detections.map(({ evidenceFamily }) => evidenceFamily))
      .toEqual(['pointer_absence', 'pointer_path']);
  });

  it('collapses unknown and unregistered families', () => {
    const detection = { category: 'behavioral', score: 0.5, confidence: 0.5, reason: 'custom' };
    expect(evidenceFamilyForDetection(detection)).toBe('unclassified');
    expect(evidenceFamilyForDetection({ ...detection, evidenceFamily: 'unclassified' })).toBe('unclassified');
  });
});
