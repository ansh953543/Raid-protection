import dotenv from 'dotenv';
import path from 'node:path';
import { z } from 'zod';

dotenv.config({ quiet: true });

const envSchema = z.object({
  DISCORD_TOKEN: z.string().trim().optional().default(''),
  DISCORD_CLIENT_ID: z.string().trim().optional().default(''),
  TEST_GUILD_ID: z.string().trim().optional().default(''),
  REGISTER_GLOBAL_COMMANDS: z
    .enum(['true', 'false', ''])
    .optional()
    .default('false')
    .transform((v) => v === 'true'),
  SQLITE_DB_PATH: z.preprocess(
    (v) => (typeof v === 'string' && v.trim() === '' ? undefined : v),
    z.string().trim().min(1).optional().default('./data/braf-rp.sqlite'),
  ),
  PORT: z.coerce.number().int().min(1).max(65535).optional().default(3000),
  LOG_LEVEL: z
    .enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace'])
    .optional()
    .default('info'),
  DRY_RUN: z
    .enum(['true', 'false', ''])
    .optional()
    .default('false')
    .transform((v) => v === 'true'),
  TOPGG_API_TOKEN: z.string().trim().optional().default(''),
  BRAVE_SEARCH_API_KEY: z.string().trim().optional().default(''),
  GOOGLE_CSE_API_KEY: z.string().trim().optional().default(''),
  GOOGLE_CSE_ID: z.string().trim().optional().default(''),
  ALLOWED_GUILD_IDS: z
    .string()
    .trim()
    .optional()
    .default('')
    .transform((raw) =>
      raw
        .split(',')
        .map((s) => s.trim())
        .filter((s) => /^\d{17,20}$/.test(s)),
    ),
  UPTIME_WEBHOOK_URL: z.string().trim().optional().default(''),
  KEEP_ALIVE_URL: z.string().trim().optional().default(''),
  KEEP_ALIVE_INTERVAL_SEC: z.preprocess(
    (v) => (typeof v === 'string' && v.trim() === '' ? undefined : v),
    z.coerce.number().int().min(60).max(3600).optional().default(240),
  ),
  SHUTDOWN_TIMEOUT_MS: z.preprocess(
    (v) => (typeof v === 'string' && v.trim() === '' ? undefined : v),
    z.coerce.number().int().min(1000).max(60000).optional().default(10000),
  ),
});

export type AppEnv = z.infer<typeof envSchema>;

export function loadEnv(source: NodeJS.ProcessEnv = process.env): AppEnv {
  const parsed = envSchema.safeParse(source);
  if (!parsed.success) {
    const details = parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ');
    throw new Error(`Invalid environment configuration: ${details}`);
  }
  return {
    ...parsed.data,
    SQLITE_DB_PATH: path.resolve(process.cwd(), parsed.data.SQLITE_DB_PATH),
  };
}

export const env: AppEnv = loadEnv();

export function hasDiscordCredentials(config: AppEnv = env): boolean {
  return config.DISCORD_TOKEN.length > 0 && config.DISCORD_CLIENT_ID.length > 0;
}

export const DEFAULT_GUILD_CONFIG = {
  memberActionThreshold: 2,
  memberActionWindowSec: 60,
  memberModerationThreshold: 2,
  memberModerationWindowSec: 60,
  botDestructiveThreshold: 3,
  botDestructiveWindowSec: 60,
  externalAppBurstThreshold: 4,
  externalAppBurstWindowSec: 15,
  externalAppRepeatThreshold: 3,
  installerTimeoutMinutes: 60,
  unverifiedBotMonitorHours: 24,
  autoLockdownOnDamage: true,
} as const;
