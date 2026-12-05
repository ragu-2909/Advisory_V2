import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import type { ApprovalDecision, Asset, Investigation, LiveEvent, Vulnerability } from '../shared/domain';
import { integrations, type FalconRun, type IntegrationStatus } from '../shared/integrations';
import { kevSource, type KevSnapshot } from '../shared/kev';
import type { TriageSnapshot } from '../shared/triage';
import { investigationSkills } from '../shared/investigation-skills';
import { cveIdPattern, type CveLookup, type InvestigationMode } from '../shared/cve-lookup';
import './styles.css';

const navigation = [
  ['Overview', '▦'], ['Live CVEs', '◉'], ['Triage', '◎'], ['CVE Lookup', '⌕'], ['Investigations', '◈'], ['Vulnerabilities', '⊞'], ['Assets', '▤'],
  ['Approvals', '✓'], ['Activity', '≋'], ['Operations', '◫'], ['Integrations', '↔'], ['Configuration', '⚙']
] as const;
type Page = typeof navigation[number][0];
type Actor = { id: string; role: string };
type FalconStatus = { region: string; connection: IntegrationStatus; lastRun?: FalconRun };
type Dashboard = { actor: Actor; vulnerabilities: Vulnerability[]; assets: Asset[]; investigations: Investigation[]; approvals: ApprovalDecision[] };

class ApiError extends Error {
  constructor(readonly status: number, message: string) { super(message); }
}

async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers);
  if (options.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
  const response = await fetch(path, { ...options, headers });
  if (!response.ok) {
    const payload = await response.json().catch(() => null);
    throw new ApiError(response.status, payload?.error ?? `Request failed (HTTP ${response.status}).`);
  }
  return response.json() as Promise<T>;
}

const label = (value: string) => value.replaceAll('_', ' ').replace(/^./, x => x.toUpperCase());
const message = (error: unknown) => error instanceof Error ? error.message : 'Something went wrong.';
const time = (value: string) => new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value));

function Badge({ children, tone = '' }: { children: ReactNode; tone?: string }) {
  return <span className={`badge ${tone}`}>{children}</span>;
}

function Panel({ title, action, children }: { title: string; action?: ReactNode; children: ReactNode }) {
  return <section className="panel"><div className="panel-head"><h2>{title}</h2>{action}</div>{children}</section>;
}

function Login({ onLogin, name }: { onLogin: () => Promise<void>; name: string }) {
  const [role, setRole] = useState('analyst');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      await api('/api/auth/login', { method: 'POST', body: JSON.stringify({ username: role, password }) });
      await onLogin();
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  }
  return <main className="login"><form className="login-card" onSubmit={submit}>
    <Brand name={name}/><Badge tone="amber">Local demo</Badge>
    <h1>Sign in</h1><p>Review exposure, evidence, and remediation decisions.</p>
    <label>Demo role<select value={role} onChange={event => setRole(event.target.value)}>
      {['analyst', 'approver', 'viewer', 'administrator'].map(item => <option key={item} value={item}>{label(item)}</option>)}
    </select></label>
    <label>Password<input value={password} onChange={event => setPassword(event.target.value)} type="password" autoComplete="current-password" required /></label>
    <p className="hint">Use <code>demo</code> for any demo role.</p>
    {error && <p className="error" role="alert">{error}</p>}
    <button className="primary" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
  </form></main>;
}

function Brand({ name }: { name: string }) {
  return <div className="brand"><span aria-hidden="true">◈</span><div><strong>{name}</strong><small>Exposure Intelligence</small></div></div>;
}

function Integrations() {
  const [connections, setConnections] = useState<IntegrationStatus[]>([]);
  const [pending, setPending] = useState<string | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    api<{ connections: IntegrationStatus[] }>('/api/integrations', { signal: controller.signal })
      .then(result => setConnections(result.connections))
      .catch(failure => { if (!controller.signal.aborted) setError(message(failure)); });
    return () => controller.abort();
  }, []);
  async function check(id: string) {
    setPending(id);
    setError('');
    try {
      const result = await api<IntegrationStatus>(`/api/integrations/${id}/check`, { method: 'POST' });
      setConnections(items => items.map(item => item.id === id ? result : item));
    } catch (failure) {
      setError(message(failure));
    } finally {
      setPending(null);
    }
  }
  return <>
    <div className="callout"><strong>Server-managed credentials</strong><span>Set the listed variables in the protected server environment and restart the application. Connection tests verify the listed capability. Dashboard records remain simulated.</span></div>
    {error && <p className="error" role="alert">{error}</p>}
    {!connections.length && !error && <p role="status">Loading connections…</p>}
    <div className="connector-grid">{connections.map(connection => {
      const info = integrations[connection.id];
      return <article className="connector" key={connection.id}>
        <div className="connector-top"><span>{info.category}</span><Badge tone={connection.state === 'passed' ? 'green' : connection.state === 'failed' ? 'red' : ''}>{label(connection.state)}</Badge></div>
        <h2>{info.name}</h2><p>{info.check}</p>
        <div className="keys">{info.keys.map(key => <code key={key}>{key}</code>)}</div>
        <p className="connection-message" role="status">{connection.message}{connection.checkedAt && <small>{time(connection.checkedAt)} · {connection.latencyMs} ms</small>}</p>
        <button className="secondary" onClick={() => void check(connection.id)} disabled={pending !== null || connection.state === 'not_configured'}>
          {pending === connection.id ? 'Testing…' : 'Test connection'}
        </button>
      </article>;
    })}</div>
  </>;
}

function InvestigationDetail({ value, actor, onChange, onClose }: {
  value: Investigation; actor: Actor; onChange: () => Promise<void>; onClose: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [comments, setComments] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => { dialog.current?.showModal(); }, []);
  async function decide(decision: ApprovalDecision['decision']) {
    setBusy(true);
    setError('');
    try {
      await api(`/api/investigations/${value.id}/dashboard-decision`, { method: 'POST', body: JSON.stringify({ decision, comments, version: value.version }) });
      await onChange();
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  }
  return <dialog ref={dialog} className="drawer" onCancel={onClose} aria-labelledby="record-title">
    <header className="drawer-head"><Badge tone="amber">Simulated record</Badge><button className="secondary" onClick={onClose}>Close</button></header>
    <h2 id="record-title">{value.title}</h2><Badge>{label(value.status)}</Badge><p>{value.summary}</p>
    {value.risk && <div className="callout"><strong>Risk {value.risk.score}/100 · {label(value.risk.priority)}</strong><span>Policy {value.risk.policyVersion} · Technical severity {value.risk.technicalSeverity}/100</span></div>}
    {value.risk && !['running', 'failed'].includes(value.status) && <div className="callout">
      <strong>One CVE report · {value.affectedAssetIds.length} affected assets</strong>
      <a href={`/api/investigations/${value.id}/assets.csv`}>Download affected-assets CSV</a>
      {value.id === 'demo-node-runtime' && <span>Notification preview: CVE-2099-10001 · Node.js runtime exposure drill · {value.affectedAssetIds.length} affected assets. Delivery unavailable in the demo.</span>}
    </div>}
    <h3>Investigation timeline</h3>
    <ol className="detail-list">{value.steps.map(step => <li key={step.id}><strong>{step.action}</strong> <Badge tone={step.status === 'running' ? 'amber' : step.status === 'completed' ? 'green' : ''}>{label(step.status)}</Badge><small>{step.role}{step.startedAt ? ` · ${time(step.startedAt)}` : ''}</small><p>{step.summary}</p></li>)}</ol>
    <h3>Evidence</h3>
    {value.evidence.map(evidence => <details key={evidence.id}><summary>{label(evidence.kind)} · {evidence.source}</summary><p>{label(evidence.confidence)} · {time(evidence.observedAt)}</p><code>{evidence.sourceRecordId}</code><pre>{JSON.stringify(evidence.value, null, 2)}</pre></details>)}
    <h3>Uncertainty</h3><ul>{value.uncertainty.map(item => <li key={item}>{item}</li>)}</ul>
    {value.status === 'awaiting_dashboard_approval' && <section>
      <h3>Dashboard decision</h3>
      {actor.role === 'approver' ? <>
        <label>Review comments<textarea value={comments} maxLength={4000} onChange={event => setComments(event.target.value)} /></label>
        {error && <p className="error" role="alert">{error}</p>}
        <div className="actions">
          <button className="secondary" disabled={busy} onClick={() => void decide('rejected')}>Reject</button>
          <button className="secondary" disabled={busy} onClick={() => void decide('further_investigation')}>Request more evidence</button>
          <button className="primary" disabled={busy} onClick={() => void decide('approved')}>Approve report</button>
        </div>
      </> : <p>Sign in with the Approver role to record a decision.</p>}
    </section>}
  </dialog>;
}

function Activity({ items }: { items: LiveEvent[] }) {
  if (!items.length) return <p className="empty">Waiting for operational events.</p>;
  return <ol className="activity">{items.map(event => <li key={event.id}>
    <strong>{typeof event.payload.message === 'string' ? event.payload.message : label(event.type.replaceAll('.', ' '))}</strong>
    <small>{time(event.occurredAt)} · {event.simulated ? 'Simulated' : 'Live'} · {event.correlationId}</small>
  </li>)}</ol>;
}

function LiveCves({ snapshot, stream }: { snapshot?: KevSnapshot; stream: string }) {
  const [query, setQuery] = useState('');
  const entries = snapshot?.entries.filter(entry =>
    [entry.id, entry.title, entry.vendor, entry.product].join(' ').toLowerCase().includes(query.trim().toLowerCase())) ?? [];
  const feedStatus = snapshot?.status === 'current' ? 'Source reachable' :
    snapshot?.status === 'unavailable' ? 'Source unavailable' : 'Checking source';
  return <>
    <div className="callout"><strong>Live public intelligence · Manual triage</strong>
      <span>The server retrieves CISA’s Known Exploited Vulnerabilities catalog and streams check results to this page. A CISA listing is a prioritization signal. Verify applicability against your own inventory.</span>
      <a href={kevSource} target="_blank" rel="noreferrer">CISA’s catalog mirror ↗</a>
    </div>
    <div className="metrics">
      <article><p>Feed status</p><Badge tone={snapshot?.status === 'current' ? 'green' : 'amber'}>{feedStatus}</Badge><p>Browser stream · {stream}</p></article>
      <article><p>Catalog CVEs</p><strong>{snapshot?.version ? snapshot.total.toLocaleString() : '—'}</strong></article>
      <article><p>Last source check</p><b>{snapshot?.checkedAt ? time(snapshot.checkedAt) : 'Waiting for first check'}</b></article>
      <article><p>Next scheduled check</p><b>{snapshot?.nextCheckAt ? time(snapshot.nextCheckAt) : '—'}</b></article>
    </div>
    <Panel title="Source activity">
      {snapshot?.history.length ? <ol className="activity">{snapshot.history.map(item => <li key={item.at}><strong>{item.message}</strong><small>{time(item.at)}</small></li>)}</ol>
        : <p className="empty" role="status">Waiting for the first catalog response.</p>}
    </Panel>
    <Panel title="Latest 100 listed CVEs" action={<input className="search" type="search" aria-label="Search live CVEs" placeholder="Search CVE or product…" value={query} onChange={event => setQuery(event.target.value)} />}>
      {entries.length ? <div className="record-list">{entries.map(entry => <details key={entry.id}>
        <summary><strong>{entry.id}</strong> · {entry.title}</summary>
        <p>{entry.vendor} · {entry.product} · Listed {entry.added}</p>
        <p><strong>CISA remediation guidance</strong> {entry.remediation}</p>
        <p><a href={`https://www.cve.org/CVERecord?id=${entry.id}`} target="_blank" rel="noreferrer">Open CVE record ↗</a></p>
      </details>)}</div> : <p className="empty">{snapshot?.version ? 'No matching CVEs.' : 'No source data available yet.'}</p>}
    </Panel>
  </>;
}

function Triage({ snapshot, administrator, onChange }: {
  snapshot?: TriageSnapshot; administrator: boolean; onChange: (value: TriageSnapshot) => void;
}) {
  const [draft, setDraft] = useState<string>();
  const [source, setSource] = useState('all');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  async function save(event: FormEvent) {
    event.preventDefault();
    if (draft === undefined || draft.trim() === '') return;
    setBusy(true);
    setNotice('');
    try {
      onChange(await api<TriageSnapshot>('/api/triage/policy', { method: 'PUT', body: JSON.stringify({ cutoff: Number(draft) }) }));
      setDraft(undefined);
      setNotice('Cutoff updated and triage recalculated.');
    } catch (failure) {
      setNotice(message(failure));
    } finally {
      setBusy(false);
    }
  }
  if (!snapshot) return <p role="status">Waiting for triage status…</p>;
  const records = snapshot.records.filter(record => source === 'all' || record.kev === (source === 'kev'));
  return <>
    <div className="callout"><strong>CVSS above {snapshot.cutoff.toFixed(1)} or listed by CISA</strong>
      <span>Qualifying records enter the analysis queue. Asset applicability is pending until verified enterprise evidence is available.</span>
    </div>
    <Panel title="Triage policy">
      <div className="record-list">
        {administrator && <form className="actions" onSubmit={save}>
          <label>CVSS cutoff (exclusive)<input type="number" min="0" max="10" step="0.1" required value={draft ?? snapshot.cutoff} onChange={event => setDraft(event.target.value)} /></label>
          <button className="primary" disabled={busy || draft === undefined}>Save cutoff</button>
        </form>}
        <p role="status">{notice}</p>
        <p>NVD · {label(snapshot.nvdStatus)} · {snapshot.nvdTotal} records in the last successful window.</p>
        {snapshot.nvdLastChecked && <p>Last check {time(snapshot.nvdLastChecked)}. Next check {snapshot.nvdNextCheck ? time(snapshot.nvdNextCheck) : 'pending'}.</p>}
        {snapshot.nvdStatus === 'unavailable' && <p>NVD could not complete the latest check. A prior window may still be displayed.</p>}
      </div>
    </Panel>
    <Panel title={`Analysis queue (${records.length})`} action={<label>Source<select value={source} onChange={event => setSource(event.target.value)}>
      <option value="all">All qualifying records</option><option value="kev">CISA KEV</option><option value="nvd">CVSS cutoff</option>
    </select></label>}>
      <div className="record-list">{records.map(record => <details key={record.id}>
        <summary><strong>{record.id}</strong> · {record.kev ? 'CISA KEV' : `CVSS ${record.cvss} (v${record.cvssVersion})`}</summary>
        <p>{record.description}</p><p><strong>Next check</strong> Compare affected products and versions with verified asset inventory.</p>
      </details>)}</div>
      {!records.length && <p className="empty">No qualifying records in this view.</p>}
    </Panel>
  </>;
}

function Settings({ name, administrator, onName }: { name: string; administrator: boolean; onName: (name: string) => void }) {
  const [draft, setDraft] = useState<string>();
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  async function save(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setNotice('');
    try {
      const settings = await api<{ name: string }>('/api/workspace', { method: 'PUT', body: JSON.stringify({ name: draft }) });
      onName(settings.name);
      setDraft(undefined);
      setNotice('Workspace name saved.');
    } catch (failure) {
      setNotice(message(failure));
    } finally {
      setBusy(false);
    }
  }
  return <>
    <Panel title="Workspace identity"><div className="record-list">
      {administrator ? <form className="actions" onSubmit={save}>
        <label>Workspace name<input value={draft ?? name} minLength={2} maxLength={60} required onChange={event => setDraft(event.target.value)} /></label>
        <button className="primary" disabled={busy || draft === undefined}>Save name</button>
      </form> : <p>{name} · Administrators can change the workspace name.</p>}
      <p role="status">{notice}</p>
    </div></Panel>
    <Panel title="Runtime configuration"><dl className="settings"><dt>Workspace</dt><dd>Local simulation with public intelligence feeds</dd><dt>Credential storage</dt><dd>Server environment</dd><dt>Data storage</dt><dd>Sample investigations reset on restart</dd><dt>Falcon approvals and email</dt><dd>Execution unavailable</dd></dl></Panel>
  </>;
}

function Operations({ kev, triage, falcon, stream }: { kev?: KevSnapshot; triage?: TriageSnapshot; falcon?: FalconStatus; stream: string }) {
  const [sampleSize, setSampleSize] = useState(10);
  const [includeWorkflows, setIncludeWorkflows] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  async function run() {
    setBusy(true);
    setNotice('');
    try {
      const result = await api<IntegrationStatus>('/api/integrations/crowdstrike/check', { method: 'POST', body: JSON.stringify({ hostLimit: sampleSize, includeWorkflows }) });
      setNotice(result.message);
    } catch (error) {
      setNotice(message(error));
    } finally {
      setBusy(false);
    }
  }
  const stages = [
    { name: 'CISA catalog intake', state: kev ? label(kev.status) : 'Waiting', detail: kev?.checkedAt ? `Last attempt ${time(kev.checkedAt)} · ${kev.total} catalog entries` : 'Waiting for the first source check' },
    { name: 'NVD intake and CVSS normalization', state: triage ? label(triage.nvdStatus) : 'Waiting', detail: triage?.nvdLastChecked ? `Last attempt ${time(triage.nvdLastChecked)} · ${triage.nvdTotal} CVE records` : 'Waiting for the first source check' },
    { name: 'Policy and queue calculation', state: triage ? 'Calculated' : 'Waiting', detail: triage ? `${triage.records.length} qualify · CVSS > ${triage.cutoff.toFixed(1)} or CISA KEV` : 'Waiting for source and policy state' },
    { name: 'Enterprise applicability', state: 'Awaiting evidence', detail: 'Falcon host sampling alone does not establish affected software or versions.' },
    { name: 'Falcon human approval and delivery', state: 'Unavailable', detail: 'The connector can read workflow summaries. This build cannot submit approvals or initiate delivery.' }
  ];
  return <>
    <Panel title="Analysis pipeline" action={<Badge tone={stream === 'Connected' ? 'green' : ''}>{stream}</Badge>}>
      <ol className="activity">{stages.map(stage => <li key={stage.name}><strong>{stage.name}</strong> <Badge>{stage.state}</Badge><small>{stage.detail}</small></li>)}</ol>
    </Panel>
    <Panel title="CrowdStrike Falcon">
      <div className="record-list">
        <dl className="settings"><dt>Cloud region</dt><dd>{falcon?.region ?? 'Waiting for connector state'}</dd><dt>Connection</dt><dd>{falcon?.connection.message ?? 'Waiting'}</dd><dt>Required permission</dt><dd>Hosts: Read</dd></dl>
        <div className="actions">
          <label>Host sample size<select value={sampleSize} onChange={event => setSampleSize(Number(event.target.value))}>
            {[1, 10, 25, 50].map(size => <option key={size} value={size}>{size}</option>)}
          </select></label>
          <label><input type="checkbox" checked={includeWorkflows} onChange={event => setIncludeWorkflows(event.target.checked)} /> Include workflow preview (requires Workflow: Read)</label>
          <button className="primary" onClick={() => void run()} disabled={busy || !falcon || falcon.connection.state === 'not_configured' || falcon.lastRun?.state === 'running'}>{busy || falcon?.lastRun?.state === 'running' ? 'Reading Falcon…' : 'Run connector check'}</button>
        </div>
        <p role="status">{notice}</p>
        {falcon?.lastRun && <p>Last run {time(falcon.lastRun.startedAt)} · requested up to {falcon.lastRun.requestedLimit} hosts · {label(falcon.lastRun.state)}</p>}
      </div>
      {falcon?.lastRun?.steps.length ? <ol className="activity">{falcon.lastRun.steps.map((stage, index) =>
        <li key={index}><strong>{stage.name}</strong> <Badge tone={stage.state === 'failed' ? 'red' : stage.state === 'passed' ? 'green' : ''}>{label(stage.state)}</Badge><small>{time(stage.at)}{stage.httpStatus ? ` · HTTP ${stage.httpStatus}` : ''}</small></li>
      )}</ol> : <p className="empty">No Falcon run recorded.</p>}
      {falcon?.lastRun?.result && <div className="record-list"><strong>{falcon.lastRun.result.count} hosts returned</strong><p>{Object.entries(falcon.lastRun.result.platforms).map(([platform, count]) => `${platform} ${count}`).join(' · ')}</p></div>}
      {falcon?.lastRun?.workflowPreview && <div className="record-list"><strong>Workflow preview</strong><p>{falcon.lastRun.workflowPreview.definitions} definitions · {falcon.lastRun.workflowPreview.executions ?? 'Unavailable'} executions</p></div>}
    </Panel>
  </>;
}

function LookupModule({ revision, stream }: { revision: number; stream: string }) {
  const [input, setInput] = useState('');
  const [active, setActive] = useState('');
  const [result, setResult] = useState<CveLookup>();
  const [history, setHistory] = useState<Pick<CveLookup, 'id' | 'cveId' | 'mode' | 'origin' | 'status' | 'createdAt'>[]>([]);
  const [mode, setMode] = useState<InvestigationMode>();
  const [automaticMode, setAutomaticMode] = useState<InvestigationMode | null>(null);
  const [error, setError] = useState('');
  const [starting, setStarting] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    void api<{ automaticMode: InvestigationMode | null }>('/api/cve-lookups/policy', { signal: controller.signal })
      .then(policy => setAutomaticMode(policy.automaticMode)).catch(() => {});
    return () => controller.abort();
  }, []);
  useEffect(() => {
    const controller = new AbortController();
    const options = { signal: controller.signal };
    const showError = (failure: unknown) => { if (!controller.signal.aborted) setError(message(failure)); };
    void api<typeof history>('/api/cve-lookups', options).then(setHistory).catch(showError);
    if (active) void api<CveLookup>(`/api/cve-lookups/${active}`, options).then(setResult).catch(showError);
    return () => controller.abort();
  }, [active, revision]);

  async function start(event: FormEvent) {
    event.preventDefault();
    const cveId = input.trim().toUpperCase();
    setError('');
    if (!cveIdPattern.test(cveId)) { setError('Enter a CVE ID such as CVE-2014-0160.'); return; }
    setStarting(true);
    try {
      const run = await api<CveLookup>('/api/cve-lookups', { method: 'POST', body: JSON.stringify({ cveId, mode: mode ?? automaticMode ?? 'anthropic' }) });
      setActive(run.id);
      setResult(run);
      setHistory(items => [run, ...items.filter(item => item.id !== run.id)]);
    } catch (failure) {
      setError(message(failure));
    } finally {
      setStarting(false);
    }
  }

  const reportReady = result?.status === 'completed';
  const modeName = (item: InvestigationMode) => item === 'spotlight' ? 'Spotlight findings' : 'Anthropic + inventory';
  return <>
    <Panel title="Look up a CVE by ID" action={<Badge tone={stream === 'Connected' ? 'green' : ''}>{stream}</Badge>}>
      <div className="record-list">
        <p>Investigate a CVE even if it predates deployment or falls below the automatic triage cutoff.</p>
        <p>Automatic intake: {automaticMode ? modeName(automaticMode) : 'Disabled'}.</p>
        <form className="actions" onSubmit={start}>
          <label>CVE ID<input placeholder="CVE-2014-0160" maxLength={28} value={input} onChange={event => setInput(event.target.value)} required /></label>
          <label>Investigation mode<select value={mode ?? automaticMode ?? 'anthropic'} onChange={event => setMode(event.target.value as InvestigationMode)}>
            <option value="anthropic">Anthropic + inventory</option><option value="spotlight">Spotlight findings</option>
          </select></label>
          <button className="primary" disabled={starting}>Analyze CVE</button>
        </form>
        {error && <p className="error" role="alert">{error}</p>}
      </div>
    </Panel>
    {result && <>
      <Panel title={result.cveId} action={<Badge>{label(result.status)}</Badge>}>
        <div className="record-list">
          <p>{result.advisory?.description ?? 'No verified advisory is currently available.'}</p>
          <p>{modeName(result.mode)} · {label(result.origin)} investigation</p>
          <p>CVSS {result.advisory?.cvss ?? 'Unknown'}{result.advisory?.cvssVersion && ` (v${result.advisory.cvssVersion})`} · CISA KEV {result.kev?.listed == null ? 'unknown' : result.kev.listed ? 'listed' : 'not listed in loaded catalog'}</p>
          <div className="actions">
            <a href={`https://nvd.nist.gov/vuln/detail/${result.cveId}`} target="_blank" rel="noreferrer">NVD record ↗</a>
            {reportReady && <a href={`/api/cve-lookups/${result.id}/report.txt`}>Download report</a>}
          </div>
        </div>
        <ol className="activity">{result.steps.map(step => <li key={step.title}><strong>{step.title}</strong> <Badge tone={step.state === 'completed' ? 'green' : step.state === 'running' || step.state === 'unavailable' ? 'amber' : ''}>{label(step.state)}</Badge><small>{step.detail}</small></li>)}</ol>
      </Panel>
      {result.mode === 'anthropic' && <Panel title="Anthropic analysis">
        <div className="record-list">{result.modelAnalysis ? <>
          <p>{result.modelAnalysis.summary}</p>
          <ul>{result.modelAnalysis.nextChecks.map(check => <li key={check}>{check}</li>)}</ul>
          <small>{result.modelAnalysis.model} · {result.modelAnalysis.inputTokens} input tokens · {result.modelAnalysis.outputTokens} output tokens</small>
        </> : <p>{result.steps.find(step => step.title === 'Anthropic investigation')?.detail || 'Waiting for analysis.'}</p>}</div>
      </Panel>}
      <Panel title={result.mode === 'anthropic' ? 'Inventory version matches' : 'Affected hosts'} action={reportReady && result.coverage?.state !== 'unavailable' ? <a href={`/api/cve-lookups/${result.id}/hosts.csv`}>Download hosts CSV</a> : undefined}>
        <div className="record-list">
          <strong>{!result.coverage || result.coverage.state === 'unavailable' ? 'Affected-host count unknown' : result.mode === 'anthropic' ? `${result.hosts.length} hosts match a published version rule` : `${result.hosts.length} hosts reported by Falcon`}</strong>
          <p>{result.coverage?.detail ?? 'Waiting for the affected-host evidence check.'}</p>
        </div>
        {result.hosts.length > 0 && <div className="table-scroll"><table><caption className="sr-only">Host evidence grouped by asset ID</caption>
          <thead><tr>{['Hostname', 'Asset ID', 'Platform', 'Falcon host exposure', 'Source record IDs', 'Last updated'].map(column => <th key={column}>{column}</th>)}</tr></thead>
          <tbody>{result.hosts.map(host => <tr key={host.id}><td>{host.hostname}</td><td>{host.id}</td><td>{host.platform}</td><td>{host.exposure}</td><td>{host.findingIds.join(', ')}</td><td>{host.lastUpdated || 'Unknown'}</td></tr>)}</tbody>
        </table></div>}
      </Panel>
      {!!result.candidates?.length && <Panel title="Observed software inventory"><div className="record-list"><ul>
        {result.candidates.map((item, index) => <li key={`${item.id}-${index}`}>{item.hostname} · {item.product} {item.installedVersion} · {label(item.match)}</li>)}
      </ul></div></Panel>}
    </>}
    <Panel title="Investigation history">
      {history.length ? <ul className="activity">{history.map(item => <li key={item.id}>
        <button className="link" onClick={() => { setActive(item.id); setInput(item.cveId); setMode(item.mode); setError(''); }}>{item.cveId}</button> <Badge>{label(item.status)}</Badge>
        <small>{modeName(item.mode)} · {label(item.origin)} · {time(item.createdAt)}</small>
      </li>)}</ul> : <p className="empty">No investigations yet.</p>}
    </Panel>
  </>;
}

function Console({ data, refresh, signOut, name, onName }: { data: Dashboard; refresh: () => Promise<void>; signOut: () => Promise<void>; name: string; onName: (name: string) => void }) {
  const [page, setPage] = useState<Page>('Overview');
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<string>();
  const [events, setEvents] = useState<LiveEvent[]>([]);
  const [stream, setStream] = useState('Connecting');
  const [kev, setKev] = useState<KevSnapshot>();
  const [triage, setTriage] = useState<TriageSnapshot>();
  const [falcon, setFalcon] = useState<FalconStatus>();
  const [lookupRevision, setLookupRevision] = useState(0);
  const [error, setError] = useState('');
  const [startingDemo, setStartingDemo] = useState(false);
  const refreshRef = useRef(refresh);
  refreshRef.current = refresh;
  useEffect(() => {
    const source = new EventSource('/api/events');
    const controller = new AbortController();
    const loadTriage = () => void api<TriageSnapshot>('/api/triage', { signal: controller.signal })
      .then(setTriage).catch(failure => { if (!controller.signal.aborted) setError(message(failure)); });
    const refreshDashboard = () => void refreshRef.current().catch(failure => { if (!controller.signal.aborted) setError(message(failure)); });
    source.onopen = () => { setStream('Connected'); loadTriage(); refreshDashboard(); setLookupRevision(value => value + 1); };
    source.onerror = () => setStream('Reconnecting');
    source.addEventListener('kev', event => setKev(JSON.parse(event.data) as KevSnapshot));
    source.addEventListener('triage', loadTriage);
    source.addEventListener('falcon', event => setFalcon(JSON.parse(event.data) as FalconStatus));
    source.addEventListener('cve-lookup', () => setLookupRevision(value => value + 1));
    source.addEventListener('workspace', event => onName((JSON.parse(event.data) as { name: string }).name));
    source.onmessage = event => {
      const item = JSON.parse(event.data) as LiveEvent;
      setEvents(items => [item, ...items.filter(existing => existing.id !== item.id)].slice(0, 100));
      if (item.type.startsWith('approval.') || item.type === 'investigation.drill.stage') refreshDashboard();
    };
    return () => { source.close(); controller.abort(); };
  }, []);
  const match = (...fields: string[]) => fields.join(' ').toLowerCase().includes(query.trim().toLowerCase());
  const cve = (id: string) => data.vulnerabilities.find(item => item.id === id)?.cveId ?? 'Unlinked CVE';
  const selectedRecord = data.investigations.find(item => item.id === selected);
  const approvals = data.investigations.filter(item => item.status.includes('approval'));
  const records = (page === 'Approvals' ? approvals : data.investigations).filter(item => match(item.title, cve(item.vulnerabilityId), label(item.status)));
  const table = <div className="table-scroll"><table><caption className="sr-only">Investigation records</caption>
    <thead><tr><th>Investigation</th><th>Status</th><th>Risk</th><th>Assets</th></tr></thead>
    <tbody>{records.map(item => <tr key={item.id}>
      <td><button className="link" onClick={() => setSelected(item.id)}>{item.title}</button><small>{cve(item.vulnerabilityId)}</small></td>
      <td><Badge tone={item.status.includes('approval') ? 'amber' : ''}>{label(item.status)}</Badge></td>
      <td>{item.risk ? <Badge tone={item.risk.priority === 'critical' ? 'red' : ''}>{item.risk.score} · {label(item.risk.priority)}</Badge> : '—'}</td><td>{item.affectedAssetIds.length}</td>
    </tr>)}</tbody></table>{!records.length && <p className="empty">No investigations match this view.</p>}</div>;
  const search = <input className="search" type="search" aria-label={`Search ${page.toLowerCase()}`} placeholder={`Search ${page.toLowerCase()}…`} value={query} onChange={event => setQuery(event.target.value)} />;
  function navigate(next: Page) { setPage(next); setQuery(''); }
  return <div className="shell">
    <a className="skip" href="#workspace">Skip to workspace</a>
    <aside className="sidebar"><Brand name={name}/><nav aria-label="Workspace">{navigation.filter(([item]) =>
      (!['Integrations', 'Operations'].includes(item) || data.actor.role === 'administrator') &&
      (item !== 'CVE Lookup' || ['administrator', 'analyst'].includes(data.actor.role))
    ).map(([name, icon]) =>
      <button key={name} aria-current={page === name ? 'page' : undefined} onClick={() => navigate(name)}><span aria-hidden="true">{icon}</span>{name}</button>
    )}</nav></aside>
    <main className="workspace" id="workspace">
      <div className="topbar"><span>Security operations / {page}</span><div><span>{label(data.actor.role)}</span><button className="secondary" onClick={() => void signOut().catch(failure => setError(message(failure)))}>Sign out</button></div></div>
      <div className="page-content">
        <header className="page-heading"><div><h1>{page === 'Overview' ? 'Exposure overview' : page}</h1><p>{page === 'Overview' ? 'Prioritize investigations and monitor review decisions.' : page === 'Integrations' ? 'Configure and verify provider access from the server.' : page === 'Live CVEs' ? 'Known exploited vulnerabilities from CISA.' : page === 'Operations' ? 'Source, policy, and connector activity' : ''}</p></div><Badge tone={page === 'Live CVEs' ? 'green' : 'amber'}>{page === 'Live CVEs' ? 'Public source' : 'Demo workspace'}</Badge></header>
        {error && <p className="error" role="alert">{error}</p>}
        {page === 'Overview' && <>
          <div className="metrics">
            {[
              ['Tracked vulnerabilities', data.vulnerabilities.length],
              ['Critical investigations', data.investigations.filter(item => item.risk?.priority === 'critical').length],
              ['Internet-facing assets', data.assets.filter(item => item.internetFacing).length],
              ['Pending approvals', approvals.length]
            ].map(([title, number]) => <article key={title}><p>{title}</p><strong>{number}</strong></article>)}
          </div>
          <Panel title="Investigation queue" action={<button className="link" onClick={() => navigate('Investigations')}>All investigations →</button>}>{table}</Panel>
          <div className="overview-grid"><Panel title="Recent activity" action={<Badge tone={stream === 'Connected' ? 'green' : ''}>{stream}</Badge>}><Activity items={events.slice(0, 4)} /></Panel>
            <Panel title="Risk distribution"><ul className="risk-list">{['critical', 'high', 'medium', 'low'].map(priority => {
              const count = data.investigations.filter(item => item.risk?.priority === priority).length;
              return <li key={priority}><span>{label(priority)}</span><meter min={0} max={Math.max(1, data.investigations.length)} value={count} aria-label={label(priority)} /><strong>{count}</strong></li>;
            })}</ul></Panel></div>
        </>}
        {page === 'Investigations' && <>
          <div className="callout"><strong>Live investigation drill</strong>
            <span>Run a fictional Node.js CVE through the seven investigation roles. Stages run on the server and stream their progress. The drill uses synthetic records and makes zero model calls.</span>
            <div className="actions">
              {['administrator', 'analyst'].includes(data.actor.role) && !data.investigations.some(item => item.id === 'demo-node-runtime') &&
                <button className="primary" disabled={startingDemo} onClick={async () => {
                  setStartingDemo(true);
                  try {
                    const run = await api<Investigation>('/api/investigations/demo-run', { method: 'POST' });
                    await refresh();
                    setSelected(run.id);
                  } catch (failure) {
                    setError(message(failure));
                  } finally {
                    setStartingDemo(false);
                  }
                }}>Run Node.js investigation drill</button>}
              <Badge tone={stream === 'Connected' ? 'green' : ''}>{stream}</Badge>
            </div>
          </div>
          <Panel title="All investigations" action={search}>{table}</Panel>
          <Panel title="Investigation roles and skills"><ol className="activity">{investigationSkills.map(skill => <li key={skill.id}>
            <strong>{skill.role} · {skill.action}</strong><small>{skill.source}</small><p>{skill.output}</p>
          </li>)}</ol></Panel>
        </>}
        {page === 'Live CVEs' && <LiveCves snapshot={kev} stream={stream} />}
        {page === 'Triage' && <Triage snapshot={triage} administrator={data.actor.role === 'administrator'} onChange={setTriage} />}
        {page === 'CVE Lookup' && <LookupModule revision={lookupRevision} stream={stream} />}
        {page === 'Approvals' && <><Panel title="Pending reviews" action={search}>{table}</Panel>
          <Panel title="Decision history">{data.approvals.length ? <ul className="activity">{data.approvals.map(item => <li key={item.id}><strong>{label(item.decision)} · {label(item.stage)}</strong><small>{item.approverId} · {time(item.decidedAt)}</small>{item.comments && <p>{item.comments}</p>}</li>)}</ul> : <p className="empty">No decisions recorded.</p>}</Panel></>}
        {page === 'Vulnerabilities' && <Panel title="Vulnerability register" action={search}>
          <div className="record-list">{data.vulnerabilities.filter(item => match(item.cveId, item.title, label(item.state))).map(item => <details key={item.id}><summary><strong>{item.cveId}</strong> · {item.title} <Badge>{label(item.state)}</Badge></summary><p>{item.description}</p><p>CVSS {item.cvss} · EPSS {(item.epss * 100).toFixed(1)}% · {item.affectedTechnologies.join(', ')}</p></details>)}</div>
          {!data.vulnerabilities.some(item => match(item.cveId, item.title, label(item.state))) && <p className="empty">No matching vulnerabilities.</p>}
        </Panel>}
        {page === 'Assets' && <Panel title="Asset inventory" action={search}>
          <div className="record-list">{data.assets.filter(item => match(item.hostname, item.owner, item.ipAddress)).map(item => <details key={item.id}><summary><strong>{item.hostname}</strong> · {item.owner} <Badge tone={item.internetFacing ? 'amber' : ''}>{item.internetFacing ? 'Internet-facing' : 'Internal'}</Badge></summary><p>{item.ipAddress} · {item.operatingSystem}</p><p>Business criticality {item.businessCriticality}/100</p></details>)}</div>
          {!data.assets.some(item => match(item.hostname, item.owner, item.ipAddress)) && <p className="empty">No matching assets.</p>}
        </Panel>}
        {page === 'Activity' && <Panel title="Event stream" action={<Badge tone={stream === 'Connected' ? 'green' : ''}>{stream}</Badge>}><Activity items={events} /></Panel>}
        {page === 'Integrations' && data.actor.role === 'administrator' && <Integrations />}
        {page === 'Operations' && data.actor.role === 'administrator' && <Operations kev={kev} triage={triage} falcon={falcon} stream={stream}/>}
        {page === 'Configuration' && <Settings name={name} administrator={data.actor.role === 'administrator'} onName={onName}/>}
      </div>
    </main>
    {selectedRecord && <InvestigationDetail key={selectedRecord.id} value={selectedRecord} actor={data.actor} onChange={refresh} onClose={() => setSelected(undefined)} />}
  </div>;
}

function App() {
  const [data, setData] = useState<Dashboard | null | undefined>();
  const [name, setName] = useState('Security Workspace');
  const [error, setError] = useState('');
  async function refresh() { setData(await api<Dashboard>('/api/dashboard')); }
  async function initialize() {
    setError('');
    try { await refresh(); }
    catch (failure) {
      if (failure instanceof ApiError && failure.status === 401) setData(null);
      else setError(message(failure));
    }
  }
  useEffect(() => {
    void initialize();
    void api<{ name: string }>('/api/workspace').then(workspace => setName(workspace.name)).catch(() => {});
  }, []);
  useEffect(() => { document.title = name; }, [name]);
  if (data === undefined) return <main className="login"><div className="login-card" role="status">{error || 'Connecting to the workspace…'}{error && <button className="secondary" onClick={() => void initialize()}>Try again</button>}</div></main>;
  if (data === null) return <Login onLogin={refresh} name={name} />;
  return <Console data={data} refresh={refresh} name={name} onName={setName} signOut={async () => {
    try { await api('/api/auth/logout', { method: 'POST' }); }
    catch (failure) { if (!(failure instanceof ApiError && failure.status === 401)) throw failure; }
    setData(null);
  }} />;
}

createRoot(document.getElementById('root')!).render(<App />);
