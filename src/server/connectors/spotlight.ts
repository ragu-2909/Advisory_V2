import { z } from 'zod';
import { cveIdPattern, type AffectedHost, type CveLookup } from '../../shared/cve-lookup.js';
import { falconRegions } from './falcon-regions.js';

const text = z.string().max(512);
const responseSchema = z.object({
  resources: z.array(z.object({
    aid: text, id: text, status: text, updated_timestamp: text.optional(),
    cve: z.object({ id: text }),
    host_info: z.object({
      hostname: text.optional(), platform_name: text.optional(), internet_exposure: z.union([text, z.boolean()]).optional()
    }).optional()
  })).max(200),
  meta: z.object({ pagination: z.object({ after: text.nullish(), total: z.number().int().nonnegative().optional() }).optional() }).optional(),
  errors: z.array(z.unknown()).max(0).optional()
});

export async function lookupSpotlight(cveId: string, env: NodeJS.ProcessEnv, lifecycle: AbortSignal, request = fetch):
Promise<{ hosts: AffectedHost[]; coverage: NonNullable<CveLookup['coverage']> }> {
  const unavailable = (detail: string) => ({ hosts: [], coverage: { state: 'unavailable' as const, detail } });
  if (!cveIdPattern.test(cveId)) throw new Error('Invalid CVE identifier');
  if (env.ENABLE_CVE_HOST_LOOKUP !== 'true') return unavailable('Falcon Spotlight host lookup is disabled.');
  if (!env.CROWDSTRIKE_CLIENT_ID || !env.CROWDSTRIKE_CLIENT_SECRET) return unavailable('Falcon credentials are not configured.');
  const region = (env.CROWDSTRIKE_BASE_URL || 'https://api.crowdstrike.com').replace(/\/$/, '');
  if (!falconRegions.has(region)) return unavailable('Falcon cloud region is not approved.');
  const hosts = new Map<string, AffectedHost>();
  let after: string | undefined;
  let inspected = 0;
  let incomplete = false;
  const seenCursors = new Set<string>();
  const signal = AbortSignal.any([lifecycle, AbortSignal.timeout(30_000)]);
  const send = async (url: string, options?: RequestInit) => {
    const response = await request(url, { ...options, signal, redirect: 'error' });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`Falcon returned HTTP ${response.status}.`);
    }
    return response.json() as Promise<unknown>;
  };
  try {
    const token = z.object({ access_token: z.string().min(1) }).parse(await send(`${region}/oauth2/token`, {
      method: 'POST', body: new URLSearchParams({ client_id: env.CROWDSTRIKE_CLIENT_ID, client_secret: env.CROWDSTRIKE_CLIENT_SECRET, grant_type: 'client_credentials' })
    }));
    for (let page = 0; page < 5; page++) {
      const query = new URLSearchParams({ filter: `cve.id:'${cveId}'+status:'open'`, limit: '200' });
      query.append('facet', 'host_info');
      query.append('facet', 'cve');
      if (after) query.set('after', after);
      const result = responseSchema.parse(await send(`${region}/spotlight/combined/vulnerabilities/v1?${query}`, {
        headers: { Authorization: `Bearer ${token.access_token}` }
      }));
      for (const finding of result.resources) {
        if (finding.cve.id !== cveId || finding.status.toLowerCase() !== 'open' || !finding.aid.trim() || !finding.id.trim()) {
          incomplete = true;
          continue;
        }
        const prior = hosts.get(finding.aid);
        const findingIds = [...new Set([...(prior?.findingIds ?? []), finding.id])];
        const updated = finding.updated_timestamp ?? '';
        if (prior && prior.lastUpdated.localeCompare(updated) > 0) {
          prior.findingIds = findingIds;
          continue;
        }
        hosts.set(finding.aid, { id: finding.aid, findingIds, lastUpdated: updated,
          hostname: finding.host_info?.hostname || prior?.hostname || 'Unknown',
          platform: finding.host_info?.platform_name || prior?.platform || 'Unknown',
          exposure: String(finding.host_info?.internet_exposure ?? 'Unknown')
        });
      }
      inspected += result.resources.length;
      after = result.meta?.pagination?.after || undefined;
      if (!after) {
        incomplete ||= inspected < (result.meta?.pagination?.total ?? inspected);
        break;
      }
      if (seenCursors.has(after)) break;
      seenCursors.add(after);
    }
    return { hosts: [...hosts.values()], coverage: {
      state: after || incomplete ? 'partial' : 'complete',
      detail: after || incomplete ? 'Some Falcon findings could not be verified or the page limit was reached.' : 'Completed the Falcon Spotlight query for open findings visible to this API client.'
    } };
  } catch (error) {
    const detail = error instanceof Error && /^Falcon returned HTTP \d{3}\.$/.test(error.message)
      ? error.message : 'Falcon Spotlight did not return a usable response.';
    return { hosts: [...hosts.values()], coverage: { state: inspected ? 'partial' : 'unavailable', detail } };
  }
}
