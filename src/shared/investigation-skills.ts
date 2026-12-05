export const investigationSkills = [
  { id: 'advisory', role: 'Threat Intelligence Analyst', action: 'Interpret the advisory', source: 'Simulated advisory', output: 'CVE, affected product, and severity' },
  { id: 'plan', role: 'Investigation Planner', action: 'Choose evidence checks', source: 'Local investigation policy', output: 'Read-only inventory, findings, exposure, evidence and reporting steps' },
  { id: 'assets', role: 'Asset Investigator', action: 'Match and count affected assets', source: 'Simulated CrowdStrike and Tenable records', output: 'Deduplicated affected hosts and source identifiers' },
  { id: 'exposure', role: 'Exposure Analyst', action: 'Review service exposure', source: 'Simulated network evidence', output: 'Observed reachability and explicit unknowns' },
  { id: 'evidence', role: 'Evidence Validator', action: 'Check evidence coverage', source: 'Case evidence records', output: 'Evidence coverage and unresolved questions' },
  { id: 'risk', role: 'Risk Analyst', action: 'Calculate organizational risk', source: 'Deterministic scoring policy', output: 'Score, priority, and evidence references' },
  { id: 'report', role: 'Remediation Reporter', action: 'Build one report for the CVE', source: 'Deduplicated case evidence', output: 'Affected asset count, CSV, and one approval item' }
] as const;
