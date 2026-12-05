export type Confidence = 'confirmed' | 'suspected' | 'unknown' | 'simulated';
export type VulnerabilityState = 'new' | 'filtered' | 'relevant' | 'not_applicable' | 'deferred' | 'investigation_requested' | 'under_investigation' | 'completed' | 'reassessment_required';
export type Priority = 'critical' | 'high' | 'medium' | 'low';

export interface Vulnerability {
  id: string;
  cveId: string;
  title: string;
  description: string;
  cvss: number;
  epss: number;
  kev: boolean;
  activeExploitation: boolean;
  publicExploit: boolean;
  affectedTechnologies: string[];
  state: VulnerabilityState;
  publishedAt: string;
  modifiedAt: string;
  simulated: boolean;
}

export interface Asset {
  id: string;
  hostname: string;
  ipAddress: string;
  operatingSystem: string;
  businessCriticality: number;
  internetFacing: boolean;
  owner: string;
  sourceIds: Record<string, string>;
  simulated: boolean;
}

export interface Evidence {
  id: string;
  investigationId: string;
  source: string;
  sourceRecordId: string;
  assetId?: string;
  cveId: string;
  kind: string;
  value: unknown;
  observedAt: string;
  freshUntil?: string;
  confidence: Confidence;
  conflictsWith: string[];
}

export interface RiskInputs {
  cvss: number;
  epss: number;
  kev: boolean;
  activeExploitation: boolean;
  internetFacing: boolean;
  businessCriticality: number;
  applicability: number;
  attackPathSignificance: number;
  compensatingControlStrength: number;
  evidenceConfidence: number;
}

export interface RiskAssessment {
  score: number;
  priority: Priority;
  technicalSeverity: number;
  policyVersion: string;
  inputs: RiskInputs;
  calculatedAt: string;
  evidenceIds: string[];
}

export interface InvestigationStep {
  id: string;
  role: string;
  action: string;
  status: 'pending' | 'running' | 'completed' | 'failed' | 'waiting_human';
  startedAt?: string;
  completedAt?: string;
  summary?: string;
}

export interface Investigation {
  id: string;
  vulnerabilityId: string;
  status: 'queued' | 'running' | 'awaiting_dashboard_approval' | 'awaiting_crowdstrike_approval' | 'completed' | 'failed';
  title: string;
  summary: string;
  steps: InvestigationStep[];
  evidence: Evidence[];
  risk?: RiskAssessment;
  affectedAssetIds: string[];
  uncertainty: string[];
  createdAt: string;
  updatedAt: string;
  simulated: boolean;
  version: number;
}

export interface ApprovalDecision {
  id: string;
  investigationId: string;
  stage: 'dashboard' | 'crowdstrike';
  decision: 'approved' | 'rejected' | 'further_investigation';
  approverId: string;
  comments: string;
  decidedAt: string;
  investigationVersion: number;
  reportVersion: number;
  simulated: boolean;
}

export interface LiveEvent {
  id: string;
  type: string;
  investigationId?: string;
  correlationId: string;
  payload: Record<string, unknown>;
  occurredAt: string;
  simulated: boolean;
}
