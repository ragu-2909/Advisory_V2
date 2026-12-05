import pg from 'pg';
import { integrationIds, integrations, type ConnectorStep, type FalconRun, type IntegrationId, type IntegrationStatus } from '../../shared/integrations.js';

import { falconRegions } from './falcon-regions.js';

class DiagnosticError extends Error {}

async function cancelBody(response: Response) {
  await response.body?.cancel();
}

export function createDiagnostics(env: NodeJS.ProcessEnv, request = fetch, publish: () => void = () => {}) {
  const results = new Map<IntegrationId, IntegrationStatus>();
  const running = new Map<IntegrationId, Promise<IntegrationStatus>>();
  const enabled = env.ENABLE_CONNECTOR_DIAGNOSTICS === 'true';
  const region = (env.CROWDSTRIKE_BASE_URL || 'https://api.crowdstrike.com').replace(/\/$/, '');
  let falcon: FalconRun | undefined;

  function step(name: string, state: ConnectorStep['state'], httpStatus?: number) {
    if (!falcon) return;
    falcon.steps.push({ name, state, at: new Date().toISOString(), httpStatus });
    publish();
  }

  function status(id: IntegrationId): IntegrationStatus {
    if (!enabled) return { id, state: 'not_configured', message: 'Connection checks are disabled.' };
    if (!integrations[id].keys.every(key => env[key]?.trim())) return { id, state: 'not_configured', message: 'Required server configuration is missing.' };
    return results.get(id) ?? { id, state: 'ready_to_test', message: 'Server configuration is present. Run a connection test.' };
  }

  async function verify(id: IntegrationId, sampleSize: number, includeWorkflows: boolean) {
    const signal = AbortSignal.timeout(8_000);
    const send = async (url: string, init: RequestInit = {}) => {
      const response = await request(url, { ...init, redirect: 'error', signal });
      if (!response.ok) {
        await cancelBody(response);
        throw new DiagnosticError(`Provider returned HTTP ${response.status}. Check credentials, permissions, region, or rate limits.`);
      }
      return response;
    };
    switch (id) {
      case 'crowdstrike': {
        step('Validate Falcon cloud region', 'running');
        if (!falconRegions.has(region)) throw new DiagnosticError('Choose an approved Falcon cloud region.');
        step('Validate Falcon cloud region', 'passed');
        step('Request OAuth token', 'running');
        const authorization = await send(`${region}/oauth2/token`, {
          method: 'POST',
          body: new URLSearchParams({ client_id: env.CROWDSTRIKE_CLIENT_ID!, client_secret: env.CROWDSTRIKE_CLIENT_SECRET!, grant_type: 'client_credentials' })
        });
        const token = await authorization.json() as { access_token?: unknown };
        if (typeof token.access_token !== 'string' || !token.access_token) throw new DiagnosticError('Falcon did not return an access token.');
        step('Request OAuth token', 'passed', authorization.status);
        step('Read host inventory sample', 'running');
        const response = await send(`${region}/devices/combined/devices/v1?limit=${sampleSize}`, { headers: { Authorization: `Bearer ${token.access_token}` } });
        const hosts = await response.json() as { resources?: unknown };
        if (!Array.isArray(hosts.resources) || hosts.resources.length > sampleSize) throw new DiagnosticError('Falcon returned an unexpected host sample.');
        const platforms: Record<string, number> = {};
        for (const host of hosts.resources) {
          const platform = host?.platform_name;
          const category = platform === 'Windows' || platform === 'Mac' || platform === 'Linux' ? platform : 'Other or unknown';
          platforms[category] = (platforms[category] ?? 0) + 1;
        }
        if (falcon) falcon.result = { count: hosts.resources.length, platforms };
        step('Read host inventory sample', 'passed', response.status);
        if (includeWorkflows) {
          const headers = { Authorization: `Bearer ${token.access_token}` };
          step('Read workflow definitions', 'running');
          const definitions = await send(`${region}/workflows/combined/definitions/v1?limit=10`, { headers });
          const definitionList = await definitions.json() as { resources?: unknown };
          if (!Array.isArray(definitionList.resources)) throw new DiagnosticError('Falcon returned an unexpected workflow definition response.');
          const preview: NonNullable<FalconRun['workflowPreview']> = { definitions: definitionList.resources.length };
          if (falcon) falcon.workflowPreview = preview;
          step('Read workflow definitions', 'passed', definitions.status);
          step('Read recent workflow executions', 'running');
          const executions = await send(`${region}/workflows/combined/executions/v1?limit=10`, { headers });
          const executionList = await executions.json() as { resources?: unknown };
          if (!Array.isArray(executionList.resources)) throw new DiagnosticError('Falcon returned an unexpected workflow execution response.');
          preview.executions = executionList.resources.length;
          step('Read recent workflow executions', 'passed', executions.status);
        }
        break;
      }
      case 'tenable': {
        const response = await send('https://cloud.tenable.com/server/status', { headers: { 'X-ApiKeys': `accessKey=${env.TENABLE_ACCESS_KEY}; secretKey=${env.TENABLE_SECRET_KEY};` } });
        const body = await response.json() as { status?: unknown };
        if (body.status !== 'ready') throw new DiagnosticError('Tenable did not report a ready server.');
        break;
      }
      case 'openai':
        await cancelBody(await send('https://api.openai.com/v1/models', { headers: { Authorization: `Bearer ${env.OPENAI_API_KEY}` } }));
        break;
      case 'anthropic':
        await cancelBody(await send('https://api.anthropic.com/v1/models?limit=1', { headers: { Authorization: `Bearer ${env.ANTHROPIC_API_KEY}`, 'anthropic-version': '2026-10-21' } }));
        break;
      case 'postgres': {
        const client = new pg.Client({ connectionString: env.DATABASE_URL, connectionTimeoutMillis: 4_000, query_timeout: 4_000, statement_timeout: 4_000, application_name: 'aegis-diagnostics' });
        try {
          await client.connect();
          const result = await client.query("SELECT to_regclass('aegis.schema_migrations') IS NOT NULL AS ready");
          if (!result.rows[0]?.ready) throw new DiagnosticError('Database reachable. The Aegis migrations table is missing or inaccessible.');
        } finally {
          await client.end();
        }
        break;
      }
    }
  }

  async function run(id: IntegrationId, sampleSize: number, includeWorkflows: boolean): Promise<IntegrationStatus> {
    const previous = status(id);
    const now = Date.now();
    if (previous.state === 'not_configured' || (previous.checkedAt && now - Date.parse(previous.checkedAt) < 15_000)) return previous;
    if (id === 'crowdstrike') {
      falcon = { startedAt: new Date(now).toISOString(), state: 'running', region: falconRegions.has(region) ? region : 'Invalid region', requestedLimit: sampleSize, steps: [] };
      publish();
    }
    let result: IntegrationStatus;
    try {
      await verify(id, sampleSize, includeWorkflows);
      const check = id === 'crowdstrike' && includeWorkflows ? 'OAuth, Hosts Read, and Workflow Read' : integrations[id].check;
      result = { id, state: 'passed', message: `${check} verified.` };
    } catch (error) {
      if (id === 'crowdstrike' && falcon) {
        const last = falcon.steps.at(-1);
        if (last?.state === 'running') step(last.name, 'failed');
      }
      result = { id, state: 'failed', message: error instanceof DiagnosticError ? error.message : 'Connection failed. Check server networking, TLS and configuration.' };
    }
    result.checkedAt = new Date().toISOString();
    result.latencyMs = Date.now() - now;
    results.set(id, result);
    if (id === 'crowdstrike' && falcon) {
      falcon.state = result.state === 'passed' ? 'passed' : 'failed';
      publish();
    }
    return result;
  }

  return {
    list: () => integrationIds.map(status),
    falconStatus: () => ({ region: falconRegions.has(region) ? region : 'Invalid region', connection: status('crowdstrike'), lastRun: falcon }),
    check(id: IntegrationId, sampleSize = 1, includeWorkflows = false) {
      const pending = running.get(id);
      if (pending) return pending;
      const check = run(id, sampleSize, includeWorkflows).finally(() => running.delete(id));
      running.set(id, check);
      return check;
    }
  };
}
