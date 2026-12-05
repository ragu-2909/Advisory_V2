import type { Vulnerability } from './domain.js';

export interface FilterContext { inventoryTechnologies: string[]; minimumCvss: number; minimumEpss: number }
export interface FilterResult { eligible: boolean; priority: 'urgent' | 'standard' | 'monitor'; reasons: string[] }

export function evaluateEligibility(vulnerability: Vulnerability, context: FilterContext): FilterResult {
  const technologyMatch = vulnerability.affectedTechnologies.some(t => context.inventoryTechnologies.some(i => i.toLowerCase().includes(t.toLowerCase()) || t.toLowerCase().includes(i.toLowerCase())));
  const exploitationOverride = vulnerability.kev || vulnerability.activeExploitation;
  const thresholdMatch = vulnerability.cvss >= context.minimumCvss || vulnerability.epss >= context.minimumEpss;
  const reasons: string[] = [];
  if (technologyMatch) reasons.push('Affected technology is present in enterprise inventory');
  if (vulnerability.kev) reasons.push('Listed in CISA KEV');
  if (vulnerability.activeExploitation) reasons.push('Active exploitation intelligence is present');
  if (vulnerability.cvss >= context.minimumCvss) reasons.push('CVSS meets configured threshold');
  if (vulnerability.epss >= context.minimumEpss) reasons.push('EPSS meets configured threshold');
  const eligible = technologyMatch && (thresholdMatch || exploitationOverride);
  return { eligible, priority: exploitationOverride && technologyMatch ? 'urgent' : eligible ? 'standard' : 'monitor', reasons: reasons.length ? reasons : ['No deterministic eligibility rule matched'] };
}
