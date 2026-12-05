import { describe, expect, it } from 'vitest';
import { affectedAssetsCsv, createDemoCase, runDemoCase, scenario } from '../src/server/investigation-demo.js';
import { DemoRepository } from '../src/server/repository.js';
import type { Asset } from '../src/shared/domain.js';

const fixtures: Asset[] = ['asset-1', 'asset-2'].map((id, index) => ({
  id, hostname: index ? '=2+2' : 'test "computer"', ipAddress: '', operatingSystem: '',
  businessCriticality: 50, internetFacing: false, owner: '', sourceIds: {}, simulated: true
}));

describe('per-vulnerability investigation drill', () => {
  it('publishes genuine intermediate states and writes one row per distinct affected asset', async () => {
    const record = createDemoCase();
    const messages: string[] = [];
    const run = runDemoCase(record, fixtures, message => messages.push(message), 0);
    expect(record.status).toBe('running');
    expect(record.steps[0].status).toBe('running');
    await run;
    expect(record.status).toBe('awaiting_dashboard_approval');
    expect(record.steps.every(step => step.status === 'completed')).toBe(true);
    expect(record.affectedAssetIds).toEqual(['asset-1', 'asset-2']);
    expect(messages).toHaveLength(14);
    expect(record.uncertainty.join(' ')).toContain('Network exposure is unknown');
    const rows = affectedAssetsCsv(record, scenario, fixtures).trimEnd().split('\r\n');
    expect(rows).toHaveLength(3);
    expect(rows[1]).toContain('test ""computer""');
    expect(rows[1]).toContain('falcon-drill-01');
    expect(rows[1]).toContain('tenable-drill-01');
    expect(rows[2]).toContain(`"'=2+2"`);
    expect(rows[2]).toContain('"Unknown"');
  });

  it('reuses the same case when a second user starts the same CVE scenario', async () => {
    const repository = new DemoRepository();
    try {
      expect(repository.startDemo()).toBe(repository.startDemo());
      expect((await repository.dashboard()).investigations.filter(item => item.vulnerabilityId === scenario.id)).toHaveLength(1);
    } finally {
      repository.stop();
    }
  });
});
