import { z } from 'zod';
import type { CveLookup } from '../../shared/cve-lookup.js';
import type { SoftwareRule } from './nvd.js';
import { falconRegions } from './falcon-regions.js';

type Candidate = NonNullable<CveLookup['candidates']>[number];
type Coverage = NonNullable<CveLookup['coverage']>;
const str = z.string().max(512);
const schema = z.object({
  resources: z.array(z.object({
    id: str, name: str, vendor: str.nullish(), version: str.nullish(), last_updated_timestamp: str.nullish(),
    host: z.object({
      id: str, hostname: str.nullish(), platform_name: str.nullish(), internet_exposure: z.union([str, z.boolean()]).nullish()
    })
  })).max(100), errors: z.array(z.unknown()).max(0).optional(),
  meta: z.object({ pagination: z.object({ after: str.nullish(), total: z.number().int().nonnegative().optional() }).optional() }).optional()
});
const word = /^[a-z0-9][a-z0-9 ._+-]{0,79}$/i;
const numberVersion = /^\d{1,9}(?:\.\d{1,9}){0,5}$/;
const parts = (rule: SoftwareRule) => rule.criteria.split(':');

function compare(left: string, right: string) {
  const a = left.split('.').map(Number);
  const b = right.split('.').map(Number);
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const diff = (a[i] ?? 0) - (b[i] ?? 0);
    if (diff) return diff;
  }
  return 0;
}

export function matchInventoryVersion(rule: SoftwareRule, installed: string): Candidate['match'] {
  const cpe = parts(rule);
  const version = cpe[5];
  // Restrict automatic matching to uncomplicated application CPEs and numeric versions.
  if (!rule.simple || cpe.length !== 13 || cpe.slice(6).some(value => value !== '*') || !numberVersion.test(installed)) return 'version_unverified';
  const bounds = [[rule.versionStartIncluding, (n: number) => n >= 0], [rule.versionStartExcluding, (n: number) => n > 0],
    [rule.versionEndIncluding, (n: number) => n <= 0], [rule.versionEndExcluding, (n: number) => n < 0]] as const;
  if (bounds.some(([value]) => value && !numberVersion.test(value)) || (version !== '*' && !numberVersion.test(version))) return 'version_unverified';
  if (version === '*' && !bounds.some(([value]) => value)) return 'version_unverified';
  if (version !== '*' && compare(installed, version) !== 0) return 'outside_published_range';
  return bounds.every(([value, valid]) => !value || valid(compare(installed, value))) ? 'matches_inventory_version' : 'outside_published_range';
}

export async function lookupDiscover(rules: SoftwareRule[], env: NodeJS.ProcessEnv, lifecycle: AbortSignal, request = fetch):
Promise<{ candidates: Candidate[]; coverage: Coverage }> {
  const unavailable = (detail: string) => ({ candidates: [], coverage: { state: 'unavailable' as const, detail } });
  if (env.ENABLE_CVE_INVENTORY_LOOKUP !== 'true') return unavailable('Falcon Discover inventory lookup is disabled.');
  if (!env.CROWDSTRIKE_CLIENT_ID || !env.CROWDSTRIKE_CLIENT_SECRET) return unavailable('Falcon credentials are not configured.');
  const base = (env.CROWDSTRIKE_BASE_URL || 'https://api.crowdstrike.com').replace(/\/$/, '');
  if (!falconRegions.has(base)) return unavailable('Falcon cloud region is not approved.');
  const products = new Map<string, { vendor: string; name: string; rules: SoftwareRule[] }>();
  for (const rule of rules) {
    const [, , , rawVendor, rawName] = parts(rule);
    if (!rawVendor || !rawName || !word.test(rawVendor) || !word.test(rawName)) continue;
    const vendor = rawVendor.replaceAll('_', ' ');
    const name = rawName.replaceAll('_', ' ');
    const key = `${vendor.toLowerCase()}/${name.toLowerCase()}`;
    const product = products.get(key) ?? { vendor, name, rules: [] };
    product.rules.push(rule);
    products.set(key, product);
  }
  if (!products.size) return unavailable('NVD has no usable application identifiers for an exact inventory query. Product applicability remains unknown.');
  const signal = AbortSignal.any([lifecycle, AbortSignal.timeout(30_000)]);
  const candidates: Candidate[] = [];
  let received = false;
  let limited = products.size > 5;
  const read = async (url: string, init?: RequestInit) => {
    const response = await request(url, { ...init, redirect: 'error', signal });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`Falcon returned HTTP ${response.status}.`);
    }
    return response.json() as Promise<unknown>;
  };
  try {
    const token = z.object({ access_token: z.string().min(1) }).parse(await read(`${base}/oauth2/token`, {
      method: 'POST', body: new URLSearchParams({ client_id: env.CROWDSTRIKE_CLIENT_ID, client_secret: env.CROWDSTRIKE_CLIENT_SECRET })
    }));
    for (const product of [...products.values()].slice(0, 5)) {
      const query = new URLSearchParams({ limit: '100', facet: 'host_info', filter: `name:'${product.name}'+vendor:'${product.vendor}'` });
      const result = schema.parse(await read(`${base}/discover/combined/applications/v1?${query}`, {
        headers: { Authorization: `Bearer ${token.access_token}` }
      }));
      received = true;
      limited ||= Boolean(result.meta?.pagination?.after) || (result.meta?.pagination?.total ?? 0) > result.resources.length;
      for (const app of result.resources) {
        if (app.name.toLowerCase() !== product.name.toLowerCase() || app.vendor?.toLowerCase() !== product.vendor.toLowerCase() || !app.host.id.trim()) {
          limited = true;
          continue;
        }
        const results = product.rules.map(rule => matchInventoryVersion(rule, app.version ?? ''));
        const match = results.includes('matches_inventory_version') ? 'matches_inventory_version' :
          results.includes('version_unverified') ? 'version_unverified' : 'outside_published_range';
        candidates.push({ id: app.host.id, hostname: app.host.hostname ?? 'Unknown', platform: app.host.platform_name ?? 'Unknown',
          exposure: String(app.host.internet_exposure ?? 'Unknown'), lastUpdated: app.last_updated_timestamp ?? '',
          findingIds: [app.id], product: app.name, installedVersion: app.version ?? 'Unknown', match });
      }
    }
    return { candidates, coverage: { state: 'partial',
      detail: limited ? 'Bounded Falcon Discover results; some inventory pages or products were not checked.' :
        'Exact Falcon Discover product and vendor matches only. Aliases, uncovered assets, and complex applicability remain unverified.' } };
  } catch (error) {
    const detail = error instanceof Error && /^Falcon returned HTTP \d{3}\.$/.test(error.message)
      ? error.message : 'Falcon Discover did not return usable inventory evidence.';
    return received ? { candidates, coverage: { state: 'partial', detail } } : unavailable(detail);
  }
}
