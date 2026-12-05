import { z } from 'zod';
import { kevIntervalMs, type KevSnapshot } from '../../shared/kev.js';

const url = 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json';
const catalog = z.object({
  catalogVersion: z.string().max(50),
  count: z.number().int().nonnegative(),
  vulnerabilities: z.array(z.object({
    cveID: z.string().regex(/^CVE-\d{4}-\d{4,19}$/),
    vulnerabilityName: z.string().max(500),
    vendorProject: z.string().max(250),
    product: z.string().max(250),
    dateAdded: z.iso.date(),
    requiredAction: z.string().max(2000)
  })).max(15_000)
});

export function createKevFeed(publish: (value: KevSnapshot) => void, request = fetch) {
  let snapshot: KevSnapshot = { status: 'loading', total: 0, entries: [], history: [] };
  let etag: string | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let active: AbortController | undefined;
  let stopped = false;
  let ids = new Set<string>();

  function update(changes: Partial<KevSnapshot>) {
    snapshot = { ...snapshot, ...changes };
    publish(snapshot);
  }

  async function check() {
    if (stopped || active) return;
    const controller = new AbortController();
    active = controller;
    clearTimeout(timer);
    update({ status: 'checking', nextCheckAt: undefined });
    let result = 'Catalog is unchanged';
    let status: KevSnapshot['status'] = 'current';
    let data: Partial<KevSnapshot> = {};
    try {
      const response = await request(url, {
        headers: etag ? { 'If-None-Match': etag } : {}, redirect: 'error',
        signal: AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)])
      });
      if (response.status !== 304 || !snapshot.version) {
        if (!response.ok) throw new Error('Feed request failed');
        const payload = catalog.parse(await response.json());
        if (payload.count !== payload.vulnerabilities.length) throw new Error('Catalog record count did not match');
        const entries = [...new Map(payload.vulnerabilities.map(entry => [entry.cveID, entry])).values()]
          .sort((a, b) => b.dateAdded.localeCompare(a.dateAdded) || b.cveID.localeCompare(a.cveID))
          .slice(0, 100).map(entry => ({
            id: entry.cveID, title: entry.vulnerabilityName, added: entry.dateAdded,
            vendor: entry.vendorProject, product: entry.product, remediation: entry.requiredAction
          }));
        data = { entries, total: payload.count, version: payload.catalogVersion };
        ids = new Set(payload.vulnerabilities.map(entry => entry.cveID));
        if (snapshot.version !== payload.catalogVersion) result = `Loaded catalog ${payload.catalogVersion} · ${payload.count} CVEs`;
        etag = response.headers.get('etag');
      }
    } catch {
      status = 'unavailable';
      result = snapshot.version ? 'Source check failed · showing the last successful catalog' : 'Source check failed · no catalog is cached';
    } finally {
      active = undefined;
    }
    if (stopped) return;
    const at = new Date().toISOString();
    update({
      ...data, status, checkedAt: at,
      nextCheckAt: new Date(Date.now() + kevIntervalMs).toISOString(),
      history: [{ at, message: result }, ...snapshot.history].slice(0, 8)
    });
    timer = setTimeout(() => void check(), kevIntervalMs);
    timer.unref();
  }
  return {
    snapshot: () => snapshot,
    has: (cveId: string) => ids.has(cveId),
    ids: () => [...ids],
    check,
    stop() { stopped = true; clearTimeout(timer); active?.abort(); }
  };
}
