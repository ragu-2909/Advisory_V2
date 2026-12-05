export const integrationIds = ['crowdstrike', 'tenable', 'openai', 'anthropic', 'postgres'] as const;
export type IntegrationId = typeof integrationIds[number];

export const integrations = {
  crowdstrike: { name: 'CrowdStrike Falcon', category: 'Endpoint security', check: 'OAuth and Hosts Read', keys: ['CROWDSTRIKE_CLIENT_ID', 'CROWDSTRIKE_CLIENT_SECRET'] },
  tenable: { name: 'Tenable Vulnerability Management', category: 'Vulnerability management', check: 'Cloud API server status', keys: ['TENABLE_ACCESS_KEY', 'TENABLE_SECRET_KEY'] },
  openai: { name: 'OpenAI', category: 'Model provider', check: 'Model catalog access', keys: ['OPENAI_API_KEY'] },
  anthropic: { name: 'Anthropic', category: 'Model provider', check: 'Model catalog access', keys: ['ANTHROPIC_API_KEY'] },
  postgres: { name: 'PostgreSQL', category: 'Database', check: 'Connection and Aegis schema', keys: ['DATABASE_URL'] }
} satisfies Record<IntegrationId, { name: string; category: string; check: string; keys: string[] }>;

export interface IntegrationStatus {
  id: IntegrationId;
  state: 'not_configured' | 'ready_to_test' | 'passed' | 'failed';
  message: string;
  checkedAt?: string;
  latencyMs?: number;
}

export interface ConnectorStep {
  name: string;
  state: 'running' | 'passed' | 'failed';
  at: string;
  httpStatus?: number;
}

export interface FalconRun {
  startedAt: string;
  state: 'running' | 'passed' | 'failed';
  region: string;
  requestedLimit: number;
  steps: ConnectorStep[];
  result?: { count: number; platforms: Record<string, number> };
  workflowPreview?: { definitions: number; executions?: number };
}
