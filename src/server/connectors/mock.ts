import type { SecurityConnector, WorkflowConnector, WorkflowDefinition, WorkflowExecution } from './interfaces.js';

export class MockSecurityConnector implements SecurityConnector {
  async health() { return { ok: true, message: 'SIMULATED connector healthy' }; }
  async assets() { return { items: [{ source: 'crowdstrike' as const, sourceId: 'mock-cs-001', hostname: 'edge-gw-01', ipAddresses: ['10.20.4.10'], operatingSystem: 'Windows Server 2022', software: [{ name: 'EdgeGate', version: '7.2.3' }] }] }; }
  async findings() { return { items: [{ source: 'tenable' as const, sourceId: 'mock-finding-1', assetSourceId: 'mock-cs-001', cveId: 'CVE-2026-41801', severity: 9.8, detectedVersion: '7.2.3', evidence: { simulated: true } }] }; }
}

export class MockWorkflowConnector implements WorkflowConnector {
  private executions = new Map<string, WorkflowExecution>();
  async definitions(): Promise<WorkflowDefinition[]> { return [{ id: 'mock-workflow-1', name: 'SIMULATED Dual Approval Notification', inputSchema: { type: 'object', required: ['investigationId', 'summary'] } }]; }
  async execute(_definition: WorkflowDefinition, _input: Record<string, unknown>, idempotencyKey: string) { const existing = this.executions.get(idempotencyKey); if (existing) return existing; const result: WorkflowExecution = { id: `mock-exec-${this.executions.size + 1}`, status: 'action_required', notificationCompleted: false }; this.executions.set(idempotencyKey, result); return result; }
  async status(id: string) { return [...this.executions.values()].find(e => e.id === id) ?? { id, status: 'failed', notificationCompleted: false }; }
}
