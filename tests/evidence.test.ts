import { describe, expect, it } from 'vitest';
import { validateEvidence } from '../src/shared/evidence.js';
describe('evidence validation', () => { it('preserves unknowns as missing evidence', () => expect(validateEvidence([])).toMatchObject({ valid:false, confidence:0 })); });
