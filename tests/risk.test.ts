import { describe, expect, it } from 'vitest';
import { calculateRisk } from '../src/shared/risk.js';

describe('deterministic risk engine', () => {
  it('produces the same score for the same inputs', () => {
    const inputs = { cvss: 9.8, epss: .9, kev: true, activeExploitation: true, internetFacing: true, businessCriticality: 90, applicability: 100, attackPathSignificance: 80, compensatingControlStrength: 20, evidenceConfidence: 90 };
    expect(calculateRisk(inputs, [], new Date(0)).score).toBe(calculateRisk(inputs, [], new Date(1)).score);
  });
  it('keeps technical severity separate', () => expect(calculateRisk({ cvss: 5, epss: 0, kev: false, activeExploitation: false, internetFacing: false, businessCriticality: 0, applicability: 0, attackPathSignificance: 0, compensatingControlStrength: 100, evidenceConfidence: 100 }).technicalSeverity).toBe(50));
});
