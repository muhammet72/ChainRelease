import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PGlite } from '@electric-sql/pglite';
import { eq, sql } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';
import {
  createDatabaseConnection,
  organizations,
  projects,
  runMigrationsAndSeeds,
  users,
} from '../src/db/index';

describe('Task 14 — Drizzle Migrations, Data Preservation, Transaction Consistency & Backup/Restore', () => {
  it('applies all versioned Drizzle SQL migrations (19 tables), preserves existing data on re-run, and refuses missing migration directories', async () => {
    const conn = await createDatabaseConnection('memory://');
    try {
      // 1. Missing migrations folder must throw cleanly (no inline DDL fallback)
      await expect(
        runMigrationsAndSeeds(conn, { migrationsFolder: '/nonexistent/drizzle/dir' }),
      ).rejects.toThrow(/migrations directory or journal missing/i);

      // 2. Apply real Drizzle migrations (0000_init_schema + 0001_proxy_upgrades)
      await runMigrationsAndSeeds(conn);

      const tablesRes = await conn.db.execute(
        sql`SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name`,
      );
      const tableNames = (tablesRes.rows as Array<{ table_name: string }>).map(
        (r) => r.table_name,
      );
      expect(tableNames).toContain('users');
      expect(tableNames).toContain('organizations');
      expect(tableNames).toContain('contracts');
      expect(tableNames).toContain('releases');
      expect(tableNames).toContain('monitoring_rules');
      expect(tableNames).toContain('proxy_upgrades');
      expect(tableNames.length).toBeGreaterThanOrEqual(19);

      // 3. Insert real data, re-run migrations -> data 100% preserved
      const [org] = await conn.db
        .insert(organizations)
        .values({ name: 'Persistence Org', slug: 'persistence-org' })
        .returning();
      const [user] = await conn.db
        .insert(users)
        .values({
          email: 'persist@chainrelease.dev',
          passwordHash: 'hash',
          fullName: 'Persist User',
        })
        .returning();

      await runMigrationsAndSeeds(conn);

      const [orgAfter] = await conn.db
        .select()
        .from(organizations)
        .where(eq(organizations.id, org.id));
      const [userAfter] = await conn.db
        .select()
        .from(users)
        .where(eq(users.id, user.id));
      expect(orgAfter?.name).toBe('Persistence Org');
      expect(userAfter?.email).toBe('persist@chainrelease.dev');

      // 4. Multi-table transaction rollback leaves zero partial rows
      await expect(
        conn.db.transaction(async (tx) => {
          await tx.insert(projects).values({
            organizationId: org.id,
            name: 'Rolled Back Project',
            slug: 'rolled-back',
            onchainProjectId: '0x' + 'aa'.repeat(32),
          });
          throw new Error('Simulated mid-transaction failure');
        }),
      ).rejects.toThrow(/Simulated mid-transaction failure/);

      const projRows = await conn.db
        .select()
        .from(projects)
        .where(eq(projects.organizationId, org.id));
      expect(projRows).toHaveLength(0);
    } finally {
      await conn.close();
    }
  }, 30_000);

  it('verifies file-backed PostgreSQL (PGlite) backup directory snapshot and clean restore into a new instance', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'chainrelease-db-backup-'));
    const primaryDir = path.join(tmpRoot, 'primary');
    const backupDir = path.join(tmpRoot, 'backup-copy');

    try {
      const conn1 = await createDatabaseConnection(`pglite://${primaryDir}`);
      await runMigrationsAndSeeds(conn1);
      const [org] = await conn1.db
        .insert(organizations)
        .values({ name: 'Backup Verified Org', slug: 'backup-verified-org' })
        .returning();
      await conn1.close();

      // Snapshot backup directory and restore into a separate PGlite instance
      fs.cpSync(primaryDir, backupDir, { recursive: true });

      const restoredClient = new PGlite(backupDir);
      const res = await restoredClient.query<{ id: string; name: string }>(
        `SELECT id, name FROM organizations WHERE slug = 'backup-verified-org'`,
      );
      expect(res.rows).toHaveLength(1);
      expect(res.rows[0].id).toBe(org.id);
      expect(res.rows[0].name).toBe('Backup Verified Org');
      await restoredClient.close();
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  }, 30_000);
});
