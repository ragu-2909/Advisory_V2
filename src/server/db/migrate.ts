import pg from 'pg';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { config } from '../config.js';

if (!config.DATABASE_URL) throw new Error('DATABASE_URL is required for migrations');
const client = new pg.Client({ connectionString: config.DATABASE_URL, application_name: 'aegis-migrator', connectionTimeoutMillis: 5000 });
await client.connect();
try {
  await client.query('BEGIN');
  await client.query("SET LOCAL lock_timeout = '10s'");
  await client.query('SELECT pg_advisory_xact_lock(762145, 1)');
  await client.query('CREATE SCHEMA IF NOT EXISTS aegis');
  await client.query('CREATE TABLE IF NOT EXISTS aegis.schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())');
  const migrations = ['001_initial.sql', '002_review_and_event_indexes.sql'];
  for (const name of migrations) {
    const version = name.split('_')[0];
    const exists = await client.query('SELECT 1 FROM aegis.schema_migrations WHERE version=$1', [version]);
    if (exists.rowCount) continue;
    const sql = await readFile(path.join(path.dirname(fileURLToPath(import.meta.url)), 'migrations', name), 'utf8');
    await client.query(sql); await client.query('INSERT INTO aegis.schema_migrations(version) VALUES($1)', [version]);
    console.log(`Applied migration ${name}`);
  }
  await client.query('COMMIT');
} catch (error) { await client.query('ROLLBACK'); throw error; } finally { await client.end(); }
