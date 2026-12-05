import { z } from 'zod';

const schema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  DEMO_MODE: z.string().default('true').transform(v => v.toLowerCase() === 'true'),
  HOST: z.string().default('127.0.0.1'),
  PORT: z.coerce.number().int().min(1).max(65535).default(8080),
  DATABASE_URL: z.string().optional(),
  SESSION_SECRET: z.string().min(32).default('demo-only-session-secret-change-me-now'),
  INTERNAL_ORIGINS: z.string().default('http://127.0.0.1:5173,http://127.0.0.1:8080'),
  AI_PROVIDER: z.enum(['mock', 'openai', 'anthropic']).default('mock'),
  MAX_MODEL_CALLS: z.coerce.number().int().positive().default(8),
  MAX_ESTIMATED_COST_USD: z.coerce.number().positive().default(2),
  OPENAI_API_KEY: z.string().optional(),
  ANTHROPIC_API_KEY: z.string().optional()
});

export const config = schema.parse(process.env);
if (config.NODE_ENV === 'production' && config.DEMO_MODE) throw new Error('DEMO_MODE cannot be enabled in production');
if (config.NODE_ENV === 'production' && config.SESSION_SECRET === 'demo-only-session-secret-change-me-now') throw new Error('A unique SESSION_SECRET is required in production');
if (!config.DEMO_MODE && !config.DATABASE_URL) throw new Error('DATABASE_URL is required outside demo mode');
