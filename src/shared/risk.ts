import type { Priority, RiskAssessment, RiskInputs } from './domain.js';

export const RISK_POLICY_VERSION = '2026.1';

const clamp = (value: number, min = 0, max = 100) => Math.min(max, Math.max(min, value));

export function calculateRisk(inputs: RiskInputs, evidenceIds: string[] = [], now = new Date()): RiskAssessment {
  const technicalSeverity = clamp(inputs.cvss * 10);
  const threat = (inputs.epss * 100 * 0.18) + (inputs.kev ? 15 : 0) + (inputs.activeExploitation ? 18 : 0);
  const exposure = (inputs.internetFacing ? 13 : 0) + inputs.attackPathSignificance * 0.08;
  const context = inputs.businessCriticality * 0.06 + inputs.applicability * 0.1;
  const controlReduction = inputs.compensatingControlStrength * 0.12;
  const confidenceFactor = 0.6 + clamp(inputs.evidenceConfidence) / 250;
  const score = Math.round(clamp((technicalSeverity * 0.38 + threat + exposure + context - controlReduction) * confidenceFactor));
  const priority: Priority = score >= 85 ? 'critical' : score >= 65 ? 'high' : score >= 40 ? 'medium' : 'low';
  return { score, priority, technicalSeverity, policyVersion: RISK_POLICY_VERSION, inputs, calculatedAt: now.toISOString(), evidenceIds };
}
