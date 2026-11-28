import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import { z } from 'zod';

/**
 * Walks up from cwd to load the monorepo root `.env` if present.
 */
function loadMonorepoEnv(): void {
  let current = process.cwd();
  for (let i = 0; i < 6; i += 1) {
    const candidate = path.join(current, '.env');
    if (fs.existsSync(candidate)) {
      dotenv.config({ path: candidate, override: false });
      return;
    }
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
}

loadMonorepoEnv();

const DEFAULT_DEV_JWT_ACCESS_SECRET = 'chainrelease_dev_access_secret_change_me_32chars_min';
const DEFAULT_DEV_JWT_REFRESH_SECRET = 'chainrelease_dev_refresh_secret_change_me_32chars_min';

export const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  LOG_LEVEL: z.enum(['debug', 'info', 'warn', 'error']).default('info'),
  API_PORT: z.coerce.number().int().positive().default(4000),
  API_HOST: z.string().default('0.0.0.0'),
  CORS_ORIGIN: z.string().default('http://localhost:3000'),
  DATABASE_URL: z.string().min(1).default('pglite://.data/pglite'),
  REDIS_URL: z.string().default('redis://localhost:6379'),
  USE_EXTERNAL_WORKER: z.enum(['true', 'false']).default('false'),
  JWT_ACCESS_SECRET: z
    .string()
    .min(16)
    .default(DEFAULT_DEV_JWT_ACCESS_SECRET),
  JWT_REFRESH_SECRET: z
    .string()
    .min(16)
    .default(DEFAULT_DEV_JWT_REFRESH_SECRET),
  JWT_ACCESS_TTL: z.string().default('15m'),
  JWT_REFRESH_TTL: z.string().default('7d'),
  DEFAULT_CHAIN_ID: z.coerce.number().int().positive().default(31337),
  DEFAULT_RPC_URL: z.string().default('http://127.0.0.1:8545'),
  SEPOLIA_RPC_URL: z.string().default('https://rpc.sepolia.org'),
  ARBITRUM_RPC_URL: z.string().default('https://arb1.arbitrum.io/rpc'),
  BASE_RPC_URL: z.string().default('https://mainnet.base.org'),
  RELEASE_REGISTRY_ADDRESS: z.string().optional().default(''),
  REGISTRY_SIGNER_PRIVATE_KEY: z.string().optional().default(''),
  ETHERSCAN_API_KEY: z.string().optional().default(''),
  SLITHER_BIN: z.string().default('slither'),
  FOUNDRY_BIN: z.string().default('forge'),
  PLATFORM_ADMIN_EMAILS: z.string().optional().default(''),
  ALLOW_LOCALHOST_RPC: z.string().optional().default('true'),
}).superRefine((val, ctx) => {
  if (val.NODE_ENV === 'production') {
    if (val.JWT_ACCESS_SECRET === DEFAULT_DEV_JWT_ACCESS_SECRET) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['JWT_ACCESS_SECRET'],
        message: 'Default development JWT_ACCESS_SECRET is forbidden in production',
      });
    }
    if (val.JWT_REFRESH_SECRET === DEFAULT_DEV_JWT_REFRESH_SECRET) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['JWT_REFRESH_SECRET'],
        message: 'Default development JWT_REFRESH_SECRET is forbidden in production',
      });
    }
  }
});

export type AppEnv = z.infer<typeof envSchema>;

let cachedEnv: AppEnv | null = null;

export function getEnv(overrides?: Partial<Record<string, string>>): AppEnv {
  if (overrides) {
    return envSchema.parse({ ...process.env, ...overrides });
  }
  if (!cachedEnv) {
    cachedEnv = envSchema.parse(process.env);
  }
  return cachedEnv;
}

export function resetEnvCache(): void {
  cachedEnv = null;
}
