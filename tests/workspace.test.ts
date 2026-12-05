import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { expect, it } from 'vitest';
import { openWorkspace, workspaceSchema } from '../src/server/workspace.js';

it('saves administrator branding for the next application start', async () => {
  const folder = await mkdtemp(path.join(os.tmpdir(), 'workspace-test-'));
  try {
    const file = path.join(folder, 'settings.json');
    const workspace = await openWorkspace(file);
    expect(workspace.get().name).toBe('Security Workspace');
    await workspace.save(workspaceSchema.parse({ name: '  Operations Lab  ' }));
    expect((await openWorkspace(file)).get().name).toBe('Operations Lab');
    expect(workspaceSchema.safeParse({ name: 'Hidden\u0007' }).success).toBe(false);
  } finally {
    await rm(folder, { recursive: true });
  }
});
