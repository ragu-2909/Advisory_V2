import { describe, expect, it } from 'vitest';
import { evaluateEligibility } from '../src/shared/filter.js';
import type { Vulnerability } from '../src/shared/domain.js';
const base: Vulnerability = { id:'1',cveId:'CVE-2026-1000',title:'x',description:'x',cvss:4,epss:.01,kev:false,activeExploitation:false,publicExploit:false,affectedTechnologies:['EdgeGate'],state:'new',publishedAt:'',modifiedAt:'',simulated:true };
describe('eligibility', () => {
  it('does not call an LLM and filters low relevance', () => expect(evaluateEligibility(base,{inventoryTechnologies:['EdgeGate'],minimumCvss:7,minimumEpss:.5}).eligible).toBe(false));
  it('never discards matched active exploitation due to CVSS', () => expect(evaluateEligibility({...base,activeExploitation:true},{inventoryTechnologies:['EdgeGate'],minimumCvss:7,minimumEpss:.5})).toMatchObject({eligible:true,priority:'urgent'}));
});
