import { getEnv } from '@chainrelease/config';
import { createDatabaseConnection, runMigrationsAndSeeds } from './index';

async function main(): Promise<void> {
  const env = getEnv();
  console.log(`[db:migrate] Connecting with DATABASE_URL=${env.DATABASE_URL}`);
  const conn = await createDatabaseConnection(env.DATABASE_URL);
  try {
    await runMigrationsAndSeeds(conn);
    console.log(`[db:migrate] Migrations and default chain seeds complete (driver=${conn.driver}).`);
  } finally {
    await conn.close();
  }
}

main().catch((err) => {
  console.error('[db:migrate] Failed:', err);
  process.exit(1);
});
