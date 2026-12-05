export interface ApplicabilityEvidence {
  verdict: 'not_affected' | 'affected' | 'unknown';
  confidence: number;
  verified: boolean;
  observedAt: string;
  references: string[];
}

export function decideTriage(
  input: { cvss: number | null; kev: boolean },
  cutoff: number,
  evidence: ApplicabilityEvidence[] = [],
  now = Date.now()
): 'start_analysis' | 'below_cutoff' | 'unscored' | 'dismissed' {
  if (!input.kev && input.cvss === null) return 'unscored';
  if (!input.kev && input.cvss! <= cutoff) return 'below_cutoff';
  const finding = evidence[0];
  // A conflicting or incomplete applicability record cannot authorize dismissal.
  if (finding && evidence.every(record => {
    const age = now - Date.parse(record.observedAt);
    return record.verdict === 'not_affected' && record.verified && record.confidence >= 0.95 &&
      age >= 0 && age <= 86_400_000 && record.references.some(reference => reference.trim() !== '');
  })) return 'dismissed';
  return 'start_analysis';
}

export interface NvdRecord {
  id: string;
  description: string;
  modifiedAt: string;
  cvss: number | null;
  cvssVersion: string | null;
}

export interface TriageSnapshot {
  cutoff: number;
  nvdStatus: 'checking' | 'current' | 'unavailable';
  nvdLastChecked?: string;
  nvdNextCheck?: string;
  nvdTotal: number;
  records: (NvdRecord & { decision: ReturnType<typeof decideTriage>; kev: boolean })[];
}
