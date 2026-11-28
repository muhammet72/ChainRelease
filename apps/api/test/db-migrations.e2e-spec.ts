import { sql } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';
import {
  createDatabaseConnection,
  organizations,
  projects,
  runMigrationsAndSeeds,
  users,
} from '../src/db';

const EXPECTED_TABLES = [
  'api_keys',
  'audit_logs',
  'chains',
  'contract_versions',
  'contracts',
  'integrations',
  'monitoring_events',
  'monitoring_rules',
  'notifications',
  'organization_members',
  'organizations',
  'projects',
  'refresh_tokens',
  'release_approvals',
  'releases',
  'security_findings',
  'security_scans',
  'users',
];

describe('Drizzle SQL Migrations, Schema Integrity & Transaction Rollback', () => {
  it('applies Drizzle SQL migrations to an empty DB, verifies all 18 tables, and is idempotent on re-run', async () => {
    const conn = await createDatabaseConnection('memory://');
    try {
      await runMigrationsAndSeeds(conn);

      // Re-run migrations & seeds to verify idempotency
      await runMigrationsAndSeeds(conn);

      const tableRows = await conn.db.execute(
        sql`SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name`,
      );
      const tableNames = tableRows.rows.map((r) => String(r.table_name));
      for (const expected of EXPECTED_TABLES) {
        expect(tableNames).toContain(expected);
      }

      const chainRows = await conn.db.execute(sql`SELECT count(*)::int AS cnt FROM chains`);
      expect(Number(chainRows.rows[0]?.cnt)).toBe(5);
    } finally {
      await conn.close();
    }
  });

  it('enforces unique constraints and rolls back failed transactions cleanly', async () => {
    const conn = await createDatabaseConnection('memory://');
    try {
      await runMigrationsAndSeeds(conn);

      const [org] = await conn.db
        .insert(organizations)
        .values({ name: 'Migration Test Org', slug: 'mig-test-org' })
        .returning();

      await conn.db.insert(projects).values({
        organizationId: org.id,
        name: 'Vault',
        slug: 'vault',
        onchainProjectId: '0x' + '11'.repeat(32),
      });

      // Duplicate (organization_id, slug) violates uq_projects_org_slug
      await expect(
        conn.db.insert(projects).values({
          organizationId: org.id,
          name: 'Vault Dup',
          slug: 'vault',
          onchainProjectId: '0x' + '22'.repeat(32),
        }),
      ).rejects.toThrow();

      // Transaction rollback on error leaves zero partial rows
      await expect(
        conn.db.transaction(async (tx) => {
          await tx.insert(users).values({
            email: 'rollback-test@chainrelease.io',
            passwordHash: 'hash',
            fullName: 'Rollback User',
          });
          throw new Error('Simulated transaction failure');
        }),
      ).rejects.toThrow('Simulated transaction failure');

      const userCheck = await conn.db.execute(
        sql`SELECT count(*)::int AS cnt FROM users WHERE email = 'rollback-test@chainrelease.io'`,
      );
      expect(Number(userCheck.rows[0]?.cnt)).toBe(0);
    } finally {
      await conn.close();
    }
  });

  it('handles unreachable pg.Pool connection errors cleanly without hanging', async () => {
    const conn = await createDatabaseConnection(
      'postgresql://postgres:postgres@127.0.0.1:59999/nonexistent?connect_timeout=1',
    );
    expect(conn.driver).toBe('pg');
    try {
      await expect(conn.execRaw('SELECT 1')).rejects.toThrow();
    } finally {
      await conn.close();
    }
  });
});
