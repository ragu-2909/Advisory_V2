import { expect, it } from 'vitest';
import { decideTriage, type ApplicabilityEvidence } from '../src/shared/triage.js';
import { normalizeNvd } from '../src/server/connectors/nvd.js';

it('uses a strict cutoff and allows CISA listings to bypass missing or low scores', () => {
  expect(decideTriage({ cvss: 9.1, kev: false }, 9)).toBe('start_analysis');
  expect(decideTriage({ cvss: 9, kev: false }, 9)).toBe('below_cutoff');
  expect(decideTriage({ cvss: 9, kev: false }, 8.9)).toBe('start_analysis');
  expect(decideTriage({ cvss: null, kev: false }, 9)).toBe('unscored');
  expect(decideTriage({ cvss: 4, kev: true }, 9)).toBe('start_analysis');
  expect(decideTriage({ cvss: null, kev: true }, 9)).toBe('start_analysis');
});

it('dismisses only with timely verified non-applicability and no conflicting evidence', () => {
  const record = { cvss: 9.8, kev: true };
  const now = Date.parse('2026-12-05T18:00:00Z');
  const proof: ApplicabilityEvidence = {
    verdict: 'not_affected', verified: true, confidence: 0.98,
    observedAt: '2026-12-05T17:00:00Z', references: ['verified-inventory:123']
  };
  expect(decideTriage(record, 9, [proof], now)).toBe('dismissed');
  expect(decideTriage(record, 9, [{ ...proof, verified: false, confidence: 1 }], now)).toBe('start_analysis');
  expect(decideTriage(record, 9, [{ ...proof, observedAt: '2026-12-01T10:00:00Z' }], now)).toBe('start_analysis');
  expect(decideTriage(record, 9, [{ ...proof, references: [] }], now)).toBe('start_analysis');
  expect(decideTriage(record, 9, [proof, { ...proof, verdict: 'affected' }], now)).toBe('start_analysis');
});

it('normalizes NVD CVSS and refuses to treat a partial window as complete', () => {
  const item = { cve: {
    id: 'CVE-2026-90001', lastModified: '2026-12-05T17:00:00.000',
    metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8 } }] }
  } };
  expect(normalizeNvd({ totalResults: 1, vulnerabilities: [item] })[0]).toMatchObject({ cvss: 9.8, cvssVersion: '3.1' });
  expect(() => normalizeNvd({ totalResults: 2, vulnerabilities: [item] })).toThrow('incomplete');
});
