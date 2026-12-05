import { z } from 'zod';
import type { NvdRecord, TriageSnapshot } from '../../shared/triage.js';

const interval = 2 * 60 * 60 * 1000;
const score = z.object({ cvssData: z.object({ baseScore: z.number().min(0).max(10) }) });
const platformRule = z.object({
  vulnerable: z.boolean(), criteria: z.string(),
  versionStartIncluding: z.string().optional(), versionStartExcluding: z.string().optional(),
  versionEndIncluding: z.string().optional(), versionEndExcluding: z.string().optional()
});
const platformNode = z.object({ operator: z.string(), negate: z.boolean().optional(), cpeMatch: z.array(platformRule).optional() });
const responseSchema = z.object({
  totalResults: z.number().int().nonnegative(),
  vulnerabilities: z.array(z.object({ cve: z.object({
    id: z.string().regex(/^CVE-\d{4}-\d{4,19}$/),
    lastModified: z.string(),
    vulnStatus: z.string().optional(),
    descriptions: z.array(z.object({ lang: z.string(), value: z.string() })).optional(),
    configurations: z.array(z.object({ operator: z.string().optional(), negate: z.boolean().optional(), nodes: z.array(platformNode) })).optional(),
    metrics: z.object({
      cvssMetricV40: z.array(score).optional(),
      cvssMetricV31: z.array(score).optional(),
      cvssMetricV30: z.array(score).optional(),
      cvssMetricV2: z.array(score).optional()
    }).optional()
  }) })).max(2000)
});

export function normalizeNvd(payload: unknown, includeLegacy = false) {
  const feed = responseSchema.parse(payload);
  if (feed.totalResults !== feed.vulnerabilities.length) throw new Error('NVD returned an incomplete window');
  return feed.vulnerabilities.filter(({ cve }) => cve.vulnStatus !== 'Rejected').map(({ cve }): NvdRecord => {
    const versions = [
      ['4.0', cve.metrics?.cvssMetricV40],
      ['3.1', cve.metrics?.cvssMetricV31],
      ['3.0', cve.metrics?.cvssMetricV30],
      ['2.0', includeLegacy ? cve.metrics?.cvssMetricV2 : undefined]
    ] as const;
    const assessment = versions.find(([, values]) => values?.length);
    return {
      id: cve.id, modifiedAt: cve.lastModified,
      description: (cve.descriptions?.find(description => description.lang === 'en')?.value ?? '').slice(0, 1600),
      cvss: assessment ? Math.max(...assessment[1]!.map(value => value.cvssData.baseScore)) : null,
      cvssVersion: assessment?.[0] ?? null
    };
  });
}

export async function lookupNvd(cveId: string, lifecycle: AbortSignal, request = fetch) {
  const url = new URL('https://services.nvd.nist.gov/rest/json/cves/2.0');
  url.searchParams.set('cveIds', cveId);
  const response = await request(url, {
    redirect: 'error', signal: AbortSignal.any([lifecycle, AbortSignal.timeout(25_000)])
  });
  if (response.status === 404) {
    await response.body?.cancel();
    return undefined;
  }
  if (!response.ok) {
    await response.body?.cancel();
    throw new Error(`NVD returned HTTP ${response.status}.`);
  }
  const payload: unknown = await response.json();
  const normalized = normalizeNvd(payload, true).find(record => record.id === cveId);
  if (!normalized) return undefined;
  const raw = responseSchema.parse(payload).vulnerabilities.find(record => record.cve.id === cveId)?.cve;
  const rules = (raw?.configurations ?? []).flatMap(config => config.nodes.flatMap(node => (node.cpeMatch ?? [])
    .filter(rule => rule.vulnerable && rule.criteria.startsWith('cpe:2.3:a:'))
    .map(rule => ({
      ...rule,
      simple: !config.negate && !node.negate && node.operator === 'OR' &&
        (config.operator === 'OR' || (!config.operator && config.nodes.length === 1))
    }))));
  return { ...normalized, rules };
}

export type SoftwareRule = z.infer<typeof platformRule> & { simple: boolean };

export function createNvdFeed(publish: () => void) {
  let records: NvdRecord[] = [];
  let status: TriageSnapshot['nvdStatus'] = 'checking';
  let lastChecked: string | undefined;
  let nextCheck: string | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const lifecycle = new AbortController();
  async function check() {
    status = 'checking';
    publish();
    const end = new Date();
    const start = new Date(end.getTime() - 86_400_000);
    const url = new URL('https://services.nvd.nist.gov/rest/json/cves/2.0');
    url.search = new URLSearchParams({ lastModStartDate: start.toISOString(), lastModEndDate: end.toISOString() }).toString();
    try {
      const response = await fetch(url, { redirect: 'error', signal: AbortSignal.any([lifecycle.signal, AbortSignal.timeout(30_000)]) });
      if (!response.ok) throw new Error('NVD request failed');
      records = normalizeNvd(await response.json());
      status = 'current';
    } catch {
      status = 'unavailable';
    }
    if (lifecycle.signal.aborted) return;
    lastChecked = new Date().toISOString();
    nextCheck = new Date(Date.now() + interval).toISOString();
    publish();
    timer = setTimeout(() => void check(), interval);
    timer.unref();
  }
  return { check, snapshot: () => ({ records, status, lastChecked, nextCheck }), stop() { clearTimeout(timer); lifecycle.abort(); } };
}
