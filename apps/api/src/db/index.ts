import fs from 'node:fs';
import path from 'node:path';
import { PGlite } from '@electric-sql/pglite';
import { drizzle as drizzleNodePg, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import { migrate as migrateNodePg } from 'drizzle-orm/node-postgres/migrator';
import { drizzle as drizzlePglite } from 'drizzle-orm/pglite';
import { migrate as migratePglite } from 'drizzle-orm/pglite/migrator';
import { Pool } from 'pg';
import * as schema from './schema';

export type AppDatabase = NodePgDatabase<typeof schema>;

export interface DatabaseConnection {
  db: AppDatabase;
  execRaw: (sqlText: string) => Promise<void>;
  close: () => Promise<void>;
  driver: 'pg' | 'pglite';
}

const DEFAULT_CHAINS = [
  {
    chainId: 31337,
    name: 'Hardhat Localhost',
    shortName: 'hardhat',
    rpcUrl: process.env.DEFAULT_RPC_URL || 'http://127.0.0.1:8545',
    explorerUrl: '',
    isTestnet: true,
    isActive: true,
  },
  {
    chainId: 1,
    name: 'Ethereum Mainnet',
    shortName: 'eth',
    rpcUrl: 'https://eth.llamarpc.com',
    explorerUrl: 'https://etherscan.io',
    isTestnet: false,
    isActive: true,
  },
  {
    chainId: 11155111,
    name: 'Ethereum Sepolia',
    shortName: 'sepolia',
    rpcUrl: process.env.SEPOLIA_RPC_URL || 'https://rpc.sepolia.org',
    explorerUrl: 'https://sepolia.etherscan.io',
    isTestnet: true,
    isActive: true,
  },
  {
    chainId: 42161,
    name: 'Arbitrum One',
    shortName: 'arb1',
    rpcUrl: process.env.ARBITRUM_RPC_URL || 'https://arb1.arbitrum.io/rpc',
    explorerUrl: 'https://arbiscan.io',
    isTestnet: false,
    isActive: true,
  },
  {
    chainId: 8453,
    name: 'Base Mainnet',
    shortName: 'base',
    rpcUrl: process.env.BASE_RPC_URL || 'https://mainnet.base.org',
    explorerUrl: 'https://basescan.org',
    isTestnet: false,
    isActive: true,
  },
];

export async function createDatabaseConnection(databaseUrl: string): Promise<DatabaseConnection> {
  if (databaseUrl.startsWith('pglite://') || databaseUrl === 'memory://') {
    let client: PGlite;
    if (databaseUrl === 'memory://') {
      client = new PGlite();
    } else {
      const relOrAbs = databaseUrl.replace(/^pglite:\/\//, '');
      const dirPath = path.isAbsolute(relOrAbs)
        ? relOrAbs
        : path.resolve(process.cwd(), relOrAbs);
      fs.mkdirSync(path.dirname(dirPath), { recursive: true });
      client = new PGlite(dirPath);
    }
    const db = drizzlePglite(client, { schema }) as unknown as AppDatabase;
    return {
      db,
      driver: 'pglite',
      execRaw: async (sqlText: string) => {
        await client.exec(sqlText);
      },
      close: async () => {
        await client.close();
      },
    };
  }

  const pool = new Pool({
    connectionString: databaseUrl,
    max: 20,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 5_000,
  });
  pool.on('error', (err) => {
    console.error('[chainrelease-db] Unexpected idle PostgreSQL pool error:', err.message);
  });

  const db = drizzleNodePg(pool, { schema });
  return {
    db,
    driver: 'pg',
    execRaw: async (sqlText: string) => {
      await pool.query(sqlText);
    },
    close: async () => {
      await pool.end();
    },
  };
}

/**
 * Applies versioned Drizzle SQL migrations (preserving existing data) and idempotently
 * seeds default EVM chain definitions. Never falls back to create-only inline DDL.
 */
export async function runMigrationsAndSeeds(
  conn: DatabaseConnection,
  options?: { migrationsFolder?: string },
): Promise<void> {
  const migrationsFolder = options?.migrationsFolder ?? path.resolve(__dirname, '../../drizzle');
  const journalPath = path.join(migrationsFolder, 'meta', '_journal.json');

  if (!fs.existsSync(migrationsFolder) || !fs.existsSync(journalPath)) {
    throw new Error(
      `Drizzle migrations directory or journal missing at '${migrationsFolder}'. Refusing to start without tracked SQL migrations.`,
    );
  }

  if (conn.driver === 'pglite') {
    await migratePglite(conn.db as unknown as Parameters<typeof migratePglite>[0], {
      migrationsFolder,
    });
  } else {
    await migrateNodePg(conn.db, { migrationsFolder });
  }

  for (const chain of DEFAULT_CHAINS) {
    await conn.db
      .insert(schema.chains)
      .values(chain)
      .onConflictDoNothing({ target: schema.chains.chainId });
  }
}

export * from './schema';
