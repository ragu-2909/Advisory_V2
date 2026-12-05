import type { Evidence } from './domain.js';

export interface EvidenceValidation { valid: boolean; conflicts: Array<{ left: string; right: string }>; missing: string[]; confidence: number }

export function validateEvidence(records: Evidence[], now = new Date()): EvidenceValidation {
  const missing: string[] = [];
  if (!records.length) missing.push('No evidence records');
  if (!records.some(r => r.assetId)) missing.push('No asset-scoped evidence');
  if (!records.some(r => r.kind === 'software_version')) missing.push('No detected software version');
  if (!records.some(r => r.kind === 'network_exposure')) missing.push('Network exposure is unknown');
  const conflicts: Array<{ left: string; right: string }> = [];
  for (const record of records) for (const otherId of record.conflictsWith) if (record.id < otherId) conflicts.push({ left: record.id, right: otherId });
  const weights = { confirmed: 1, suspected: 0.6, unknown: 0.2, simulated: 0.5 } as const;
  const fresh = records.filter(r => !r.freshUntil || new Date(r.freshUntil) >= now);
  const confidence = records.length ? Math.round((fresh.reduce((sum, r) => sum + weights[r.confidence], 0) / records.length) * 100) : 0;
  return { valid: missing.length === 0 && conflicts.length === 0, conflicts, missing, confidence };
}
