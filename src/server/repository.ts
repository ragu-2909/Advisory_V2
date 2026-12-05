import type { ApprovalDecision, Asset, Investigation, LiveEvent, Vulnerability } from '../shared/domain.js';
import { calculateRisk } from '../shared/risk.js';
import { createDemoCase, runDemoCase, scenario } from './investigation-demo.js';

export interface Repository {
  dashboard(): Promise<{ vulnerabilities: Vulnerability[]; assets: Asset[]; investigations: Investigation[]; approvals: ApprovalDecision[] }>;
  investigation(id: string): Promise<Investigation | undefined>;
  decide(investigationId: string, decision: ApprovalDecision): Promise<Investigation>;
  events(after?: string): Promise<LiveEvent[]>;
}

const now = new Date('2026-12-05T08:30:00.000Z').toISOString();
const vulnerabilities: Vulnerability[] = [
  { id: 'vuln-1', cveId: 'CVE-2026-41801', title: 'Edge gateway authentication bypass', description: 'Improper authorization in a simulated enterprise edge gateway.', cvss: 9.8, epss: 0.91, kev: true, activeExploitation: true, publicExploit: true, affectedTechnologies: ['EdgeGate 7.x'], state: 'completed', publishedAt: now, modifiedAt: now, simulated: true },
  { id: 'vuln-2', cveId: 'CVE-2026-30114', title: 'Database client library memory corruption', description: 'A simulated memory-safety issue requiring local access.', cvss: 7.1, epss: 0.08, kev: false, activeExploitation: false, publicExploit: false, affectedTechnologies: ['DataClient 4.x'], state: 'filtered', publishedAt: now, modifiedAt: now, simulated: true },
  { id: 'vuln-3', cveId: 'CVE-2026-51777', title: 'Collaboration server deserialization', description: 'Simulated unsafe deserialization in an internal collaboration service.', cvss: 8.8, epss: 0.63, kev: false, activeExploitation: true, publicExploit: false, affectedTechnologies: ['CollabServer 12'], state: 'under_investigation', publishedAt: now, modifiedAt: now, simulated: true }
];
const assets: Asset[] = [
  { id: 'asset-1', hostname: 'edge-gw-01', ipAddress: '10.20.4.10', operatingSystem: 'Windows Server 2022', businessCriticality: 95, internetFacing: true, owner: 'Network Security', sourceIds: { crowdstrike: 'mock-cs-001', tenable: 'mock-tn-845' }, simulated: true },
  { id: 'asset-2', hostname: 'collab-app-02', ipAddress: '10.30.8.22', operatingSystem: 'Windows Server 2022', businessCriticality: 80, internetFacing: false, owner: 'Enterprise Apps', sourceIds: { crowdstrike: 'mock-cs-002', tenable: 'mock-tn-910' }, simulated: true }
];
const evidence = [
  { id: 'ev-1', investigationId: 'inv-1', source: 'Tenable Mock', sourceRecordId: 'mock-tn-845/plugin-991', assetId: 'asset-1', cveId: 'CVE-2026-41801', kind: 'software_version', value: { detected: '7.2.3', affected: '<7.2.9' }, observedAt: now, confidence: 'simulated' as const, conflictsWith: [] },
  { id: 'ev-2', investigationId: 'inv-1', source: 'CMDB Mock', sourceRecordId: 'mock-cmdb-91', assetId: 'asset-1', cveId: 'CVE-2026-41801', kind: 'network_exposure', value: { internetFacing: true, ports: [443] }, observedAt: now, confidence: 'simulated' as const, conflictsWith: [] },
  { id: 'ev-3', investigationId: 'inv-1', source: 'CrowdStrike Mock', sourceRecordId: 'mock-cs-001', assetId: 'asset-1', cveId: 'CVE-2026-41801', kind: 'endpoint_telemetry', value: { exploitationObserved: false, sensorHealthy: true }, observedAt: now, confidence: 'simulated' as const, conflictsWith: [] }
];
const investigations: Investigation[] = [{
  id: 'inv-1', vulnerabilityId: 'vuln-1', status: 'awaiting_dashboard_approval', title: 'Internet edge exposure review', summary: 'A simulated affected version is internet reachable. No exploitation was observed in endpoint telemetry. Immediate patching and access restriction are recommended.',
  steps: [
    { id: 's1', role: 'Threat Intelligence Analyst', action: 'Normalize and interpret advisory', status: 'completed', startedAt: now, completedAt: now, summary: 'Affected release range extracted.' },
    { id: 's2', role: 'Asset Investigator', action: 'Correlate CrowdStrike and Tenable assets', status: 'completed', startedAt: now, completedAt: now, summary: 'One reliable asset match.' },
    { id: 's3', role: 'Adversarial Exposure Analyst', action: 'Evaluate reachability and prerequisites', status: 'completed', startedAt: now, completedAt: now, summary: 'Internet exposure confirmed in simulated evidence.' },
    { id: 's4', role: 'Evidence Validation Agent', action: 'Check evidence completeness and conflicts', status: 'completed', startedAt: now, completedAt: now, summary: 'No conflicts; all evidence is simulated.' }
  ], evidence, risk: calculateRisk({ cvss: 9.8, epss: 0.91, kev: true, activeExploitation: true, internetFacing: true, businessCriticality: 95, applicability: 100, attackPathSignificance: 90, compensatingControlStrength: 20, evidenceConfidence: 75 }, evidence.map(e => e.id), new Date(now)), affectedAssetIds: ['asset-1'], uncertainty: ['External exploit reliability has not been validated.', 'All demonstration evidence is simulated.'], createdAt: now, updatedAt: now, simulated: true, version: 1
}];
const approvals: ApprovalDecision[] = [];
const eventLog: LiveEvent[] = [{ id: 'evt-1', type: 'investigation.awaiting_approval', investigationId: 'inv-1', correlationId: 'demo-corr-1', payload: { message: 'Investigation report is ready for dashboard review' }, occurredAt: now, simulated: true }];

export class DemoRepository implements Repository {
  private listeners = new Set<() => void>();
  private lifecycle = new AbortController();

  async dashboard() { return { vulnerabilities, assets, investigations, approvals }; }
  async investigation(id: string) { return investigations.find(i => i.id === id); }
  async events(after?: string) { const index = after ? eventLog.findIndex(e => e.id === after) : -1; return eventLog.slice(index + 1); }
  subscribe(listener: () => void) {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }
  stop() { this.lifecycle.abort(); }
  private append(event: Omit<LiveEvent, 'id' | 'simulated'>) {
    eventLog.push({ ...event, id: `evt-${eventLog.length + 1}`, simulated: true });
    this.listeners.forEach(listener => listener());
  }
  startDemo() {
    const existing = investigations.find(item => item.vulnerabilityId === scenario.id);
    if (existing) return existing;
    const record = createDemoCase();
    investigations.push(record);
    const vulnerability: Vulnerability = { ...scenario };
    vulnerabilities.push(vulnerability);
    const publish = (message: string) => {
      if (record.status === 'running') vulnerability.state = 'under_investigation';
      if (record.status === 'awaiting_dashboard_approval') vulnerability.state = 'completed';
      if (record.status === 'failed') vulnerability.state = 'reassessment_required';
      this.append({
        type: 'investigation.drill.stage', investigationId: record.id, correlationId: record.id,
        payload: { message, status: record.status }, occurredAt: new Date().toISOString()
      });
    };
    publish('One Node.js exposure drill queued for analysis.');
    void runDemoCase(record, assets, publish, undefined, this.lifecycle.signal).catch(() => {
      if (this.lifecycle.signal.aborted) return;
      record.status = 'failed';
      record.updatedAt = new Date().toISOString();
      const step = record.steps.find(item => item.status === 'running');
      if (step) step.status = 'failed';
      publish('Investigation drill failed before producing a report.');
    });
    return record;
  }
  async decide(investigationId: string, decision: ApprovalDecision) {
    const investigation = investigations.find(i => i.id === investigationId);
    if (!investigation) throw new Error('Investigation not found');
    if (investigation.status !== 'awaiting_dashboard_approval') throw new Error('Investigation is not awaiting dashboard approval');
    if (approvals.some(a => a.investigationId === investigationId && a.stage === 'dashboard')) throw new Error('Dashboard decision already recorded');
    approvals.push(decision);
    investigation.status = decision.decision === 'approved' ? 'awaiting_crowdstrike_approval' : decision.decision === 'further_investigation' ? 'queued' : 'completed';
    investigation.updatedAt = decision.decidedAt;
    this.append({ type: `approval.dashboard.${decision.decision}`, investigationId, correlationId: decision.id, payload: { nextStatus: investigation.status }, occurredAt: decision.decidedAt });
    return investigation;
  }
}
