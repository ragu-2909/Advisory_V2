import Fastify, { type FastifyRequest } from 'fastify';
import cookie from '@fastify/cookie';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import staticPlugin from '@fastify/static';
import { randomUUID, timingSafeEqual } from 'node:crypto';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import { config } from './config.js';
import { DemoRepository } from './repository.js';
import { createDiagnostics } from './connectors/diagnostics.js';
import { integrationIds } from '../shared/integrations.js';
import { createKevFeed } from './connectors/kev.js';
import type { KevSnapshot } from '../shared/kev.js';
import { createNvdFeed } from './connectors/nvd.js';
import { decideTriage, type TriageSnapshot } from '../shared/triage.js';
import { openWorkspace, workspaceSchema } from './workspace.js';
import { affectedAssetsCsv, csvRows } from './investigation-demo.js';
import { createCveLookups } from './cve-lookup.js';
import { cveIdPattern, investigationModes } from '../shared/cve-lookup.js';

if (!config.DEMO_MODE) throw new Error('Live application startup requires production authentication and a PostgreSQL repository.');
if (!['127.0.0.1', '::1'].includes(config.HOST)) throw new Error('The demo must bind to a loopback address.');

const app = Fastify({ logger: { level: config.NODE_ENV === 'production' ? 'info' : 'debug', redact: ['req.headers.authorization', 'req.headers.cookie', '*.password', '*.token', '*.secret', '*.apiKey'] }, genReqId: () => randomUUID() });
const repository = new DemoRepository();
const workspace = await openWorkspace(process.env.WORKSPACE_SETTINGS_FILE ?? path.resolve('.local/workspace.json'));
const workspaceListeners = new Set<() => void>();
const connectorListeners = new Set<() => void>();
const diagnostics = createDiagnostics(process.env, fetch, () => connectorListeners.forEach(listener => listener()));
const sessions = new Map<string, { userId: string; role: 'administrator' | 'analyst' | 'approver' | 'viewer'; expires: number }>();
const allowedOrigins = new Set(config.INTERNAL_ORIGINS.split(',').map(v => v.trim()));
for (const host of ['127.0.0.1', 'localhost', '[::1]']) allowedOrigins.add(`http://${host}:${config.PORT}`);
const actorFor = (request: FastifyRequest) => sessions.get(request.cookies.aegis_session ?? '');
const streams = new Set<() => void>();
const kevListeners = new Set<(snapshot: KevSnapshot) => void>();
const triageListeners = new Set<() => void>();
const publishTriage = () => triageListeners.forEach(listener => listener());
const automaticMode = process.env.ENABLE_AUTOMATIC_CVE_INVESTIGATION === 'true'
  ? z.enum(investigationModes).default('anthropic').parse(process.env.AUTOMATIC_CVE_MODE) : undefined;
const kev = createKevFeed(snapshot => {
  kevListeners.forEach(listener => listener(snapshot));
  if (snapshot.status !== 'checking') publishTriage();
  if (snapshot.status === 'current') lookups.observe('kev', kev.ids());
});
const nvd = createNvdFeed(() => {
  publishTriage();
  const snapshot = nvd.snapshot();
  if (snapshot.status === 'current') lookups.observe('nvd', snapshot.records.filter(record => record.cvss !== null && record.cvss > cutoff).map(record => record.id));
});
const lookups = createCveLookups(id => {
  const { version } = kev.snapshot();
  return { listed: version ? kev.has(id) : null, catalogVersion: version };
}, {}, automaticMode);
const lookupId = z.string().trim().toUpperCase().regex(cveIdPattern);
const lookupKey = z.string().regex(/^CVE-\d{4}-\d{4,19}(?:~anthropic)?$/);
const mayLookup = (request: FastifyRequest) => ['administrator', 'analyst'].includes(actorFor(request)?.role ?? '');
const cutoffSchema = z.number().min(0).max(10);
let cutoff = cutoffSchema.parse(Number(process.env.TRIAGE_CVSS_CUTOFF || '9'));

function triageSnapshot(): TriageSnapshot {
  const source = nvd.snapshot();
  const records = new Map(source.records.map(record => [record.id, record]));
  for (const item of kev.snapshot().entries) {
    if (!records.has(item.id)) records.set(item.id, {
      id: item.id, description: item.title, modifiedAt: item.added, cvss: null, cvssVersion: null
    });
  }
  return {
    cutoff, nvdStatus: source.status, nvdLastChecked: source.lastChecked,
    nvdNextCheck: source.nextCheck, nvdTotal: source.records.length,
    records: [...records.values()].map(record => {
      const listed = kev.has(record.id);
      return { ...record, kev: listed, decision: decideTriage({ cvss: record.cvss, kev: listed }, cutoff) };
    }).filter(record => record.decision === 'start_analysis')
      .sort((a, b) => Number(b.kev) - Number(a.kev) || b.modifiedAt.localeCompare(a.modifiedAt))
  };
}

await app.register(helmet, { contentSecurityPolicy: config.NODE_ENV === 'production' });
await app.register(cors, { origin: (origin, cb) => cb(null, !origin || allowedOrigins.has(origin)), credentials: true });
await app.register(rateLimit, { max: 120, timeWindow: '1 minute' });
await app.register(cookie, { secret: config.SESSION_SECRET, hook: 'onRequest' });

app.setErrorHandler((error, request, reply) => {
  if (error instanceof z.ZodError) return reply.code(400).send({ error: 'Check the request fields and try again.' });
  const status = typeof error === 'object' && error && 'statusCode' in error && typeof error.statusCode === 'number' ? error.statusCode : 500;
  if (status >= 500) request.log.error({ status }, 'Request failed');
  return reply.code(status).send({ error: status >= 500 ? 'Request failed. Contact the application operator.' : 'The request could not be processed.' });
});

app.addHook('onRequest', async (request, reply) => {
  if (request.url.startsWith('/api/') && request.url !== '/api/events') reply.header('Cache-Control', 'no-store');
  if (!['GET', 'HEAD', 'OPTIONS'].includes(request.method)) {
    const origin = request.headers.origin;
    if (origin && !allowedOrigins.has(origin)) return reply.code(403).send({ error: 'Origin is not allowed' });
  }
  const route = request.url.split('?')[0];
  if (!request.url.startsWith('/api/') || ['/api/health', '/api/auth/login'].includes(route) || (request.method === 'GET' && route === '/api/workspace')) return;
  const token = request.cookies.aegis_session;
  const session = token ? sessions.get(token) : undefined;
  if (!session || session.expires < Date.now()) {
    if (token) sessions.delete(token);
    return reply.code(401).send({ error: 'Authentication required' });
  }
});

app.get('/api/health', async () => ({ status: 'ok', mode: config.DEMO_MODE ? 'demo' : 'production', database: config.DEMO_MODE ? 'simulated' : 'configured', timestamp: new Date().toISOString() }));
app.get('/api/workspace', async () => workspace.get());
app.put('/api/workspace', async (request, reply) => {
  if (actorFor(request)?.role !== 'administrator') return reply.code(403).send({ error: 'Administrator role required' });
  const settings = workspaceSchema.parse(request.body);
  await workspace.save(settings);
  request.log.info({ actor: actorFor(request)?.userId }, 'Workspace name updated');
  workspaceListeners.forEach(listener => listener());
  return workspace.get();
});

app.post('/api/auth/login', { config: { rateLimit: { max: 10, timeWindow: '1 minute' } } }, async (request, reply) => {
  const body = z.object({ username: z.enum(['administrator', 'analyst', 'approver', 'viewer']), password: z.string().min(1).max(256) }).parse(request.body);
  const expected = Buffer.from('demo'); const supplied = Buffer.from(body.password);
  if (expected.length !== supplied.length || !timingSafeEqual(expected, supplied)) return reply.code(401).send({ error: 'Invalid credentials' });
  const current = request.cookies.aegis_session;
  if (current) sessions.delete(current);
  for (const [id, session] of sessions) if (session.expires <= Date.now()) sessions.delete(id);
  const token = randomUUID(); const role = body.username;
  sessions.set(token, { userId: `demo:${body.username}`, role, expires: Date.now() + 8 * 60 * 60 * 1000 });
  reply.setCookie('aegis_session', token, { path: '/', httpOnly: true, sameSite: 'strict', secure: config.NODE_ENV === 'production', maxAge: 8 * 60 * 60 });
  return { user: { id: `demo:${body.username}`, role }, simulated: true };
});

app.post('/api/auth/logout', async (request, reply) => { const token = request.cookies.aegis_session; if (token) sessions.delete(token); reply.clearCookie('aegis_session', { path: '/' }); return { ok: true }; });
app.get('/api/dashboard', async request => {
  const actor = actorFor(request)!;
  return { ...await repository.dashboard(), actor: { id: actor.userId, role: actor.role } };
});
app.get('/api/integrations', async (request, reply) => {
  if (actorFor(request)?.role !== 'administrator') return reply.code(403).send({ error: 'Administrator role required' });
  return { connections: diagnostics.list() };
});
app.get('/api/operations/falcon', async (request, reply) => {
  if (actorFor(request)?.role !== 'administrator') return reply.code(403).send({ error: 'Administrator role required' });
  return diagnostics.falconStatus();
});
app.get('/api/triage', async () => triageSnapshot());
app.get('/api/cve-lookups', async (request, reply) => {
  if (!mayLookup(request)) return reply.code(403).send({ error: 'Analyst or administrator role required' });
  return lookups.list();
});
app.get('/api/cve-lookups/policy', async (request, reply) => {
  if (!mayLookup(request)) return reply.code(403).send({ error: 'Analyst or administrator role required' });
  return { automaticMode: automaticMode ?? null };
});
app.post('/api/cve-lookups', async (request, reply) => {
  if (!mayLookup(request)) return reply.code(403).send({ error: 'Analyst or administrator role required' });
  const { cveId, mode } = z.object({ cveId: lookupId, mode: z.enum(investigationModes).default(automaticMode ?? 'spotlight') }).parse(request.body);
  const record = lookups.start(cveId, mode);
  if (!record) return reply.code(429).send({ error: 'Another CVE lookup is running or just started. Retry shortly.' });
  return reply.code(record.status === 'running' ? 202 : 200).send(record);
});
app.get('/api/cve-lookups/:id', async (request, reply) => {
  if (!mayLookup(request)) return reply.code(403).send({ error: 'Analyst or administrator role required' });
  const { id } = z.object({ id: lookupKey }).parse(request.params);
  return lookups.get(id) ?? reply.code(404).send({ error: 'No lookup found for this CVE' });
});
app.get('/api/cve-lookups/:id/:file', async (request, reply) => {
  if (!mayLookup(request)) return reply.code(403).send({ error: 'Analyst or administrator role required' });
  const { id, file } = z.object({ id: lookupKey, file: z.enum(['hosts.csv', 'report.txt']) }).parse(request.params);
  const record = lookups.get(id);
  if (!record) return reply.code(404).send({ error: 'No lookup found for this CVE' });
  if (record.status !== 'completed') return reply.code(409).send({ error: 'Report is not ready' });
  const source = record.mode === 'spotlight' ? 'Falcon Spotlight' : 'Falcon Discover inventory version match';
  if (file === 'hosts.csv') {
    if (!record.coverage || record.coverage.state === 'unavailable') return reply.code(409).send({ error: 'Affected-host evidence is unavailable' });
    const csv = csvRows([
      ['CVE', 'Source', 'Asset ID', 'Hostname', 'Platform', 'Updated', 'Falcon host exposure', 'Source record IDs', 'Coverage'],
      ...record.hosts.map(host => [record.cveId, source, host.id, host.hostname, host.platform, host.lastUpdated, host.exposure, host.findingIds.join(' | '), record.coverage!.state])
    ]);
    return reply.header('Content-Disposition', `attachment; filename="${id}-hosts.csv"`).type('text/csv; charset=utf-8').send(csv);
  }
  const report = [
    `CVE investigation report: ${record.cveId}`, `Started: ${record.createdAt} · ${record.origin} · ${record.mode}`,
    `NVD: https://nvd.nist.gov/vuln/detail/${record.cveId}`, record.advisory?.description ?? 'Public advisory unavailable.',
    `CVSS: ${record.advisory?.cvss ?? 'Unknown'}${record.advisory?.cvssVersion ? ` (v${record.advisory.cvssVersion})` : ''}`,
    `CISA KEV: ${record.kev?.listed == null ? 'Unknown' : record.kev.listed ? 'Listed' : 'Not listed'}`,
    `Company host coverage: ${record.coverage?.state ?? 'unavailable'}`, record.coverage?.detail ?? '',
    record.coverage?.state === 'unavailable' ? 'Affected-host count: unknown' : `Hosts in this result (${source}): ${record.hosts.length}`,
    ...record.hosts.map(host => `- ${host.hostname} · ${host.platform} · ${host.id} · exposure: ${host.exposure} · findings: ${host.findingIds.join(', ')}`),
    '', ...record.steps.map(step => `${step.title}: ${step.state}. ${step.detail}`),
    ...(record.modelAnalysis ? ['', `Anthropic summary (${record.modelAnalysis.model}): ${record.modelAnalysis.summary}`, ...record.modelAnalysis.nextChecks.map(check => `- ${check}`)] : [])
  ];
  return reply.header('Content-Disposition', `attachment; filename="${id}-report.txt"`).type('text/plain; charset=utf-8').send(report.join('\r\n'));
});
app.put('/api/triage/policy', async (request, reply) => {
  if (actorFor(request)?.role !== 'administrator') return reply.code(403).send({ error: 'Administrator role required' });
  const policy = z.object({ cutoff: cutoffSchema }).parse(request.body);
  cutoff = policy.cutoff;
  request.log.info({ actor: actorFor(request)?.userId, cutoff }, 'Triage cutoff changed');
  publishTriage();
  return triageSnapshot();
});
app.post('/api/integrations/:id/check', async (request, reply) => {
  if (actorFor(request)?.role !== 'administrator') return reply.code(403).send({ error: 'Administrator role required' });
  const { id } = z.object({ id: z.enum(integrationIds) }).parse(request.params);
  const options = z.object({ hostLimit: z.number().int().min(1).max(50).default(1), includeWorkflows: z.boolean().default(false) }).parse(request.body ?? {});
  const result = await diagnostics.check(id, options.hostLimit, options.includeWorkflows);
  request.log.info({ connector: id, result: result.state }, 'Connector diagnostic');
  return result;
});
app.get('/api/investigations/:id', async (request, reply) => { const { id } = request.params as { id: string }; const result = await repository.investigation(id); return result ?? reply.code(404).send({ error: 'Not found' }); });
app.post('/api/investigations/demo-run', async (request, reply) => {
  if (!['administrator', 'analyst'].includes(actorFor(request)?.role ?? '')) return reply.code(403).send({ error: 'Analyst or administrator role required' });
  return repository.startDemo();
});
app.get('/api/investigations/:id/assets.csv', async (request, reply) => {
  const { id } = request.params as { id: string };
  const record = await repository.investigation(id);
  if (!record) return reply.code(404).send({ error: 'Investigation not found' });
  if (!record.risk || ['running', 'failed'].includes(record.status)) return reply.code(409).send({ error: 'Report is not ready' });
  const { vulnerabilities, assets } = await repository.dashboard();
  const vulnerability = vulnerabilities.find(item => item.id === record.vulnerabilityId);
  if (!vulnerability) return reply.code(404).send({ error: 'CVE record not found' });
  return reply.header('Content-Disposition', `attachment; filename="${vulnerability.cveId}-assets.csv"`)
    .type('text/csv; charset=utf-8').send(affectedAssetsCsv(record, vulnerability, assets));
});

app.post('/api/investigations/:id/dashboard-decision', async (request, reply) => {
  const actor = actorFor(request)!;
  if (actor.role !== 'approver') return reply.code(403).send({ error: 'Approver role required' });
  const { id } = request.params as { id: string };
  const body = z.object({ decision: z.enum(['approved', 'rejected', 'further_investigation']), comments: z.string().max(4000).default(''), version: z.number().int().positive() }).parse(request.body);
  const investigation = await repository.investigation(id);
  if (!investigation) return reply.code(404).send({ error: 'Not found' });
  if (investigation.version !== body.version) return reply.code(409).send({ error: 'Investigation version changed; reload before deciding' });
  try {
    return await repository.decide(id, { id: randomUUID(), investigationId: id, stage: 'dashboard', decision: body.decision, approverId: actor.userId, comments: body.comments, decidedAt: new Date().toISOString(), investigationVersion: body.version, reportVersion: 1, simulated: config.DEMO_MODE });
  } catch (error) { return reply.code(409).send({ error: error instanceof Error ? error.message : 'Decision rejected' }); }
});

app.get('/api/events', async (request, reply) => {
  reply.hijack();
  reply.raw.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache, no-transform', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
  let cursor = request.headers['last-event-id']?.toString();
  let sending = false;
  const send = async () => {
    if (sending || reply.raw.destroyed || reply.raw.writableEnded) return;
    const session = actorFor(request);
    if (!session || session.expires <= Date.now()) return close();
    sending = true;
    try {
      for (const event of await repository.events(cursor)) {
        if (!reply.raw.write(`id: ${event.id}\ndata: ${JSON.stringify(event)}\n\n`)) return close();
        cursor = event.id;
      }
    } finally {
      sending = false;
    }
  };
  const unsubscribe = repository.subscribe(() => void send().catch(close));
  const unsubscribeLookup = mayLookup(request) ? lookups.subscribe(id => {
    if (!actorFor(request) || actorFor(request)!.expires <= Date.now()) return close();
    reply.raw.write(`event: cve-lookup\ndata: ${JSON.stringify({ id })}\n\n`);
  }) : () => {};
  const timer = setInterval(() => void send().catch(close), 3000);
  const heartbeat = setInterval(() => reply.raw.write(': heartbeat\n\n'), 15000);
  function close() {
    unsubscribe();
    unsubscribeLookup();
    clearInterval(timer);
    clearInterval(heartbeat);
    streams.delete(close);
    kevListeners.delete(sendKev);
    triageListeners.delete(sendTriage);
    workspaceListeners.delete(sendWorkspace);
    connectorListeners.delete(sendConnector);
    reply.raw.end();
  }
  function sendKev(snapshot: KevSnapshot) {
    const session = actorFor(request);
    if (!session || session.expires <= Date.now()) return close();
    if (reply.raw.writableLength > 512_000) return reply.raw.destroy();
    reply.raw.write(`event: kev\ndata: ${JSON.stringify(snapshot)}\n\n`);
  }
  function sendTriage() {
    const session = actorFor(request);
    if (!session || session.expires <= Date.now()) return close();
    reply.raw.write('event: triage\ndata: {}\n\n');
  }
  function sendWorkspace() {
    if (!actorFor(request) || actorFor(request)!.expires <= Date.now()) return close();
    reply.raw.write(`event: workspace\ndata: ${JSON.stringify(workspace.get())}\n\n`);
  }
  function sendConnector() {
    const session = actorFor(request);
    if (!session || session.expires <= Date.now() || session.role !== 'administrator') return close();
    reply.raw.write(`event: falcon\ndata: ${JSON.stringify(diagnostics.falconStatus())}\n\n`);
  }
  streams.add(close);
  kevListeners.add(sendKev);
  triageListeners.add(sendTriage);
  workspaceListeners.add(sendWorkspace);
  if (actorFor(request)?.role === 'administrator') connectorListeners.add(sendConnector);
  reply.raw.once('close', close);
  reply.raw.flushHeaders();
  sendWorkspace();
  if (actorFor(request)?.role === 'administrator') sendConnector();
  sendKev(kev.snapshot());
  await send().catch(close);
});

const publicDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../public');
if (existsSync(publicDir)) await app.register(staticPlugin, { root: publicDir });
app.setNotFoundHandler((_request, reply) => reply.code(404).send({ error: 'Not found' }));

let stopping = false;
const shutdown = async (signal: string) => { if (stopping) return; stopping = true; app.log.info({ signal }, 'Graceful shutdown started'); repository.stop(); lookups.stop(); kev.stop(); nvd.stop(); streams.forEach(close => close()); await app.close(); process.exit(signal.startsWith('SIG') ? 0 : 1); };
process.on('SIGINT', () => void shutdown('SIGINT')); process.on('SIGTERM', () => void shutdown('SIGTERM'));
process.on('uncaughtException', error => { app.log.fatal(error); void shutdown('uncaughtException'); });
process.on('unhandledRejection', error => { app.log.fatal(error); void shutdown('unhandledRejection'); });
await app.listen({ host: config.HOST, port: config.PORT });
void kev.check();
void nvd.check();
