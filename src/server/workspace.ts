import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { z } from 'zod';

export const workspaceSchema = z.object({ name: z.string().trim().min(2).max(60).regex(/^[^\p{Cc}\p{Cf}]+$/u) });
const defaults = { name: 'Security Workspace' };

export async function openWorkspace(file: string) {
  let current = defaults;
  try {
    current = workspaceSchema.parse(JSON.parse(await readFile(file, 'utf8')));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw new Error('The local workspace settings file is invalid or unreadable.');
  }
  let pending = Promise.resolve();
  return {
    get: () => current,
    save(next: z.infer<typeof workspaceSchema>) {
      const operation = pending.then(async () => {
        await mkdir(path.dirname(file), { recursive: true });
        const temp = `${file}.${randomUUID()}.tmp`;
        try {
          await writeFile(temp, JSON.stringify(next), { flag: 'wx' });
          await rename(temp, file);
          current = next;
        } finally {
          await rm(temp, { force: true });
        }
      });
      pending = operation.catch(() => {});
      return operation;
    }
  };
}
