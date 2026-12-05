import { describe, expect, it, vi } from 'vitest';
import { createDiagnostics } from '../src/server/connectors/diagnostics.js';

describe('connection diagnostics', () => {
  const enabled = { ENABLE_CONNECTOR_DIAGNOSTICS: 'true' };

  it('makes no request while diagnostics are disabled', async () => {
    const request = vi.fn<typeof fetch>();
    const checks = createDiagnostics({ OPENAI_API_KEY: 'fixture' }, request);
    expect(await checks.check('openai')).toMatchObject({ state: 'not_configured' });
    expect(request).not.toHaveBeenCalled();
  });

  it('verifies Falcon authorization and host read, without exposing credentials', async () => {
    const request = vi.fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json({ access_token: 'fixture-token' }))
      .mockResolvedValueOnce(Response.json({ resources: [] }));
    const checks = createDiagnostics({ ...enabled, CROWDSTRIKE_CLIENT_ID: 'fixture-client', CROWDSTRIKE_CLIENT_SECRET: 'fixture-secret' }, request);
    const results = await Promise.all([checks.check('crowdstrike'), checks.check('crowdstrike')]);
    expect(results[0]).toMatchObject({ state: 'passed' });
    expect(results[0]).toEqual(results[1]);
    expect(request).toHaveBeenCalledTimes(2);
    expect(request.mock.calls[1][0]).toBe('https://api.crowdstrike.com/devices/combined/devices/v1?limit=1');
    expect(JSON.stringify(checks.list())).not.toMatch(/fixture/);
  });

  it('rejects an unapproved region before sending credentials', async () => {
    const request = vi.fn<typeof fetch>();
    const checks = createDiagnostics({ ...enabled, CROWDSTRIKE_CLIENT_ID: 'id', CROWDSTRIKE_CLIENT_SECRET: 'secret', CROWDSTRIKE_BASE_URL: 'https://example.test' }, request);
    expect(await checks.check('crowdstrike')).toMatchObject({ state: 'failed' });
    expect(request).not.toHaveBeenCalled();
  });

  it('streams Falcon stages and retains only aggregate results from read-only previews', async () => {
    const request = vi.fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json({ access_token: 'fixture-token' }))
      .mockResolvedValueOnce(Response.json({ resources: [{ hostname: 'sensitive-host', platform_name: 'Windows' }] }))
      .mockResolvedValueOnce(Response.json({ resources: [{ name: 'sensitive-workflow' }] }))
      .mockResolvedValueOnce(Response.json({ resources: [] }));
    const trace: string[] = [];
    const checks = createDiagnostics({ ...enabled, CROWDSTRIKE_CLIENT_ID: 'id', CROWDSTRIKE_CLIENT_SECRET: 'secret' }, request, () => {
      trace.push(JSON.stringify(checks.falconStatus()));
    });
    expect(await checks.check('crowdstrike', 10, true)).toMatchObject({ state: 'passed' });
    expect(checks.falconStatus().lastRun).toMatchObject({
      requestedLimit: 10, result: { count: 1, platforms: { Windows: 1 } },
      workflowPreview: { definitions: 1, executions: 0 }
    });
    expect(trace.join('\n')).toContain('Read recent workflow executions');
    expect(trace.join('\n')).not.toMatch(/sensitive-host|sensitive-workflow|fixture-token/);
    expect(request.mock.calls.slice(1).every(([, init]) => !init?.method)).toBe(true);
  });

  it('reports a provider failure without exposing the response body', async () => {
    const request = vi.fn<typeof fetch>().mockResolvedValue(new Response('sensitive payload', { status: 403 }));
    const checks = createDiagnostics({ ...enabled, TENABLE_ACCESS_KEY: 'key', TENABLE_SECRET_KEY: 'secret' }, request);
    const result = await checks.check('tenable');
    expect(result).toMatchObject({ state: 'failed', message: expect.stringContaining('403') });
    expect(JSON.stringify(result)).not.toContain('sensitive payload');
  });
});
