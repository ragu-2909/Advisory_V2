import { setTimeout as pause } from 'node:timers/promises';
import { investigationSkills } from '../shared/investigation-skills.js';
import { calculateRisk } from '../shared/risk.js';
import { validateEvidence } from '../shared/evidence.js';
import type { Asset, Evidence, Investigation, Vulnerability } from '../shared/domain.js';

export const scenario = {
  id: 'demo-node-runtime',
  cveId: 'CVE-2099-10001',
  title: 'Node.js runtime exposure drill',
  description: 'Fictional Node.js vulnerability for demonstrating the investigation process.',
  cvss: 9.8, epss: 0, kev: false, activeExploitation: false, publicExploit: false,
  affectedTechnologies: ['Node.js'], state: 'investigation_requested',
  publishedAt: '2099-01-01T00:00:00Z', modifiedAt: '2099-01-01T00:00:00Z', simulated: true
} satisfies Vulnerability;

const observations = [
  { source: 'CrowdStrike fixture', id: 'falcon-drill-01', assetId: 'asset-1', version: 'scenario-build-a' },
  { source: 'Tenable fixture', id: 'tenable-drill-01', assetId: 'asset-1', version: 'scenario-build-a' },
  { source: 'Tenable fixture', id: 'tenable-drill-02', assetId: 'asset-2', version: 'scenario-build-a' }
];

export function createDemoCase(): Investigation {
  const now = new Date().toISOString();
  return {
    id: scenario.id, vulnerabilityId: scenario.id, title: scenario.title, status: 'queued',
    summary: 'Simulation queued. The scenario uses a fictional CVE and synthetic evidence.',
    steps: investigationSkills.map(({ id, role, action }) => ({ id, role, action, status: 'pending' })),
    evidence: [], affectedAssetIds: [], uncertainty: [], createdAt: now, updatedAt: now, simulated: true, version: 1
  };
}

export async function runDemoCase(
  record: Investigation, assets: Asset[], publish: (message: string) => void,
  delayMs = 850, signal?: AbortSignal
) {
  function addEvidence(kind: string, assetId: string, source: string, sourceRecordId: string, value: unknown) {
    const evidence: Evidence = { id: `drill-${record.evidence.length + 1}`, investigationId: record.id, cveId: scenario.cveId,
      kind, assetId, source, sourceRecordId, value, observedAt: new Date().toISOString(), confidence: 'simulated', conflictsWith: [] };
    record.evidence.push(evidence);
  }
  const execute = {
    advisory: () => `Loaded fictional ${scenario.cveId} for Node.js (CVSS ${scenario.cvss}).`,
    plan: () => 'Selected fixture inventory, exposure and reporting checks. Model calls: 0.',
    assets: () => {
      const matched = observations.filter(item => assets.some(asset => asset.id === item.assetId));
      matched.forEach(item => addEvidence('software_version', item.assetId, item.source, item.id, { detectedVersion: item.version, affectedByScenario: true }));
      record.affectedAssetIds = [...new Set(matched.map(item => item.assetId))];
      return `${matched.length} source records matched ${record.affectedAssetIds.length} distinct affected assets.`;
    },
    exposure: () => {
      if (record.affectedAssetIds.includes('asset-1')) addEvidence('network_exposure', 'asset-1', 'Network inventory fixture', 'network-drill-01', { status: 'public_service_observed' });
      return 'One fixture contains a public-service observation. Assets without service evidence remain unknown.';
    },
    evidence: () => {
      const checked = record.affectedAssetIds.map(id => ({
        name: assets.find(asset => asset.id === id)?.hostname ?? id,
        result: validateEvidence(record.evidence.filter(item => item.assetId === id))
      }));
      const gaps = checked.flatMap(({name, result}) => result.missing.map(reason => `${name}: ${reason}.`));
      record.uncertainty = ['The advisory and every observation in this drill are simulated.', ...gaps];
      return `${record.evidence.length} source observations retained. ${checked.filter(item => !item.result.valid).length} assets have evidence gaps.`;
    },
    risk: () => {
      record.risk = calculateRisk({ cvss: scenario.cvss, epss: 0, kev: false, activeExploitation: false,
        internetFacing: record.evidence.some(item => item.kind === 'network_exposure'),
        businessCriticality: Math.max(0, ...assets.filter(asset => record.affectedAssetIds.includes(asset.id)).map(asset => asset.businessCriticality)),
        applicability: record.affectedAssetIds.length ? 100 : 0, attackPathSignificance: 0, compensatingControlStrength: 0, evidenceConfidence: 50 },
      record.evidence.map(item => item.id));
      return `Simulated risk score: ${record.risk.score}/100 (policy ${record.risk.policyVersion}).`;
    },
    report: () => {
      record.summary = `Fictional Node.js advisory · ${record.affectedAssetIds.length} distinct affected assets · one CVE report and CSV. Validate the deployed version and verify service reachability before planning remediation.`;
      record.status = 'awaiting_dashboard_approval';
      return 'The CVE report and affected-assets CSV are ready for one dashboard review.';
    }
  };
  record.status = 'running';
  for (const [index, skill] of investigationSkills.entries()) {
    const step = record.steps[index];
    step.status = 'running';
    step.startedAt = record.updatedAt = new Date().toISOString();
    publish(`Started: ${skill.action}`);
    await pause(delayMs, undefined, { signal });
    step.summary = execute[skill.id]();
    step.status = 'completed';
    step.completedAt = record.updatedAt = new Date().toISOString();
    publish(step.summary);
  }
}

const cell = (value: string) => {
  const neutral = /^[\s\uFEFF]*[=+@-]|^[\t\r\n]/.test(value) ? `'${value}` : value;
  return `"${neutral.replaceAll('"', '""')}"`;
};
export const csvRows = (rows: string[][]) => `${rows.map(row => row.map(cell).join(',')).join('\r\n')}\r\n`;

export function affectedAssetsCsv(record: Investigation, vulnerability: Vulnerability, assets: Asset[]) {
  const output = [['CVE', 'Title', 'CVSS', 'KEV listed', 'Asset ID', 'Hostname', 'Detected versions', 'Exposure', 'Owner', 'Source records', 'Simulated']];
  for (const id of new Set(record.affectedAssetIds)) {
    const asset = assets.find(item => item.id === id);
    const evidence = record.evidence.filter(item => item.assetId === id);
    const exposure = evidence.find(item => item.kind === 'network_exposure')?.value as { status?: string; internetFacing?: boolean } | undefined;
    const versions = evidence.filter(item => item.kind === 'software_version').map(item => {
      const data = item.value as { detectedVersion?: string; detected?: string } | null;
      return data?.detectedVersion ?? data?.detected ?? '';
    });
    output.push([
      vulnerability.cveId, vulnerability.title, String(vulnerability.cvss), String(vulnerability.kev), id, asset?.hostname ?? '',
      [...new Set(versions.filter(Boolean))].join(' | '),
      exposure?.status === 'public_service_observed' || exposure?.internetFacing === true ? 'Public service observed in evidence' : 'Unknown',
      asset?.owner ?? '',
      evidence.map(item => `${item.source}: ${item.sourceRecordId}`).join(' | '), String(record.simulated)
    ]);
  }
  return csvRows(output);
}
