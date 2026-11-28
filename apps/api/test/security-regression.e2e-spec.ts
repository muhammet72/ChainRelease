import 'reflect-metadata';
import { createRequire } from 'node:module';
import type { INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { createZipBuffer } from '@chainrelease/blockchain';
import rateLimit from 'express-rate-limit';
import helmet from 'helmet';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const cjsRequire = createRequire(import.meta.url);
const { AppModule } = cjsRequire('../dist/app.module.js');
const { ApiExceptionFilter } = cjsRequire('../dist/common/envelope.js');
const { AuditLogsService, sanitizeAuditMetadata } = cjsRequire(
  '../dist/audit-logs/audit-logs.module.js',
);
const { resetEnvCache } = cjsRequire('@chainrelease/config');

const SIMPLE_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract TenantVault {
    uint256 public balance;
    function set(uint256 v) external { balance = v; }
}`;

describe('Task 13 — Multi-Tenant Isolation, Brute-Force Lockout, Rate Limit, Helmet, Log Redaction & Upload Security', () => {
  let app: INestApplication;
  let orgAToken = '';
  let orgAId = '';
  let orgBToken = '';
  let orgBId = '';
  let orgBApiKey = '';
  let orgAProjectId = '';
  let orgAContractId = '';

  beforeAll(async () => {
    process.env.DATABASE_URL = 'memory://';
    process.env.REDIS_URL = '';
    process.env.USE_EXTERNAL_WORKER = 'false';
    process.env.NODE_ENV = 'test';
    resetEnvCache();

    app = await NestFactory.create(AppModule, { logger: false });
    app.setGlobalPrefix('api/v1');
    app.use(helmet());
    app.use(
      '/api/v1/health',
      rateLimit({
        windowMs: 60_000,
        max: 3,
        standardHeaders: true,
        legacyHeaders: false,
      }),
    );
    app.useGlobalFilters(new ApiExceptionFilter());
    await app.init();

    const server = app.getHttpServer();

    const orgA = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'tenant-a@chainrelease.dev',
        password: 'StrongPassword123!',
        fullName: 'Tenant A Owner',
        organizationName: 'Org Alpha',
      })
      .expect(201);
    orgAToken = orgA.body.data.accessToken;
    orgAId = orgA.body.data.organization.id;

    const orgB = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'tenant-b@chainrelease.dev',
        password: 'StrongPassword123!',
        fullName: 'Tenant B Owner',
        organizationName: 'Org Beta',
      })
      .expect(201);
    orgBToken = orgB.body.data.accessToken;
    orgBId = orgB.body.data.organization.id;

    // Issue Org B API key with full scopes
    const keyRes = await request(server)
      .post(`/api/v1/organizations/${orgBId}/api-keys`)
      .set('Authorization', `Bearer ${orgBToken}`)
      .send({ name: 'Org B Full Key', scopes: ['read', 'write', 'scan', 'release', 'monitor'] })
      .expect(201);
    orgBApiKey = keyRes.body.data.secretKey;

    // Seed Org A resources
    const proj = await request(server)
      .post(`/api/v1/organizations/${orgAId}/projects`)
      .set('Authorization', `Bearer ${orgAToken}`)
      .send({ name: 'Alpha Secret Project', defaultChainId: 31337 })
      .expect(201);
    orgAProjectId = proj.body.data.id;

    const contract = await request(server)
      .post(`/api/v1/organizations/${orgAId}/contracts`)
      .set('Authorization', `Bearer ${orgAToken}`)
      .send({
        projectId: orgAProjectId,
        chainId: 31337,
        name: 'TenantVault',
        address: '0x1111111111111111111111111111111111111111',
        version: '1.0.0',
        sourceCode: SIMPLE_SRC,
      })
      .expect(201);
    orgAContractId = contract.body.data.contract.id;
  }, 60_000);

  afterAll(async () => {
    if (app) await app.close();
  });

  it('strictly enforces cross-tenant isolation for both JWT users and full-scope API keys across all org endpoints', async () => {
    const server = app.getHttpServer();

    const readEndpoints = [
      `/api/v1/organizations/${orgAId}/projects`,
      `/api/v1/organizations/${orgAId}/contracts`,
      `/api/v1/organizations/${orgAId}/contracts/${orgAContractId}`,
      `/api/v1/organizations/${orgAId}/releases`,
      `/api/v1/organizations/${orgAId}/monitoring/rules`,
      `/api/v1/organizations/${orgAId}/monitoring/events`,
      `/api/v1/organizations/${orgAId}/integrations`,
      `/api/v1/organizations/${orgAId}/audit-logs`,
    ];

    for (const url of readEndpoints) {
      // Unauthenticated -> 401
      await request(server).get(url).expect(401);
      // Org B JWT -> 403
      await request(server).get(url).set('Authorization', `Bearer ${orgBToken}`).expect(403);
      // Org B API key -> 403
      await request(server).get(url).set('X-API-Key', orgBApiKey).expect(403);
    }

    // Cross-tenant mutation attempt -> 403
    await request(server)
      .post(`/api/v1/organizations/${orgAId}/projects`)
      .set('Authorization', `Bearer ${orgBToken}`)
      .send({ name: 'Hijacked Project', defaultChainId: 31337 })
      .expect(403);

    await request(server)
      .post(`/api/v1/organizations/${orgAId}/contracts/${orgAContractId}/scans`)
      .set('X-API-Key', orgBApiKey)
      .send({})
      .expect(403);
  });

  it('enforces per-account brute-force login lockout, rate limits, Helmet security headers, sensitive log redaction, and safe ZIP uploads', async () => {
    const server = app.getHttpServer();

    // 1. Helmet security headers & Express rate limit on /health (max 3)
    const h1 = await request(server).get('/api/v1/health').expect(200);
    expect(h1.headers['x-content-type-options']).toBe('nosniff');
    expect(h1.headers['x-frame-options']).toBeTruthy();
    await request(server).get('/api/v1/health').expect(200);
    await request(server).get('/api/v1/health').expect(200);
    await request(server).get('/api/v1/health').expect(429);

    // 2. Per-account brute-force lockout after 5 consecutive failed logins
    for (let i = 0; i < 5; i += 1) {
      await request(server)
        .post('/api/v1/auth/login')
        .send({ email: 'tenant-a@chainrelease.dev', password: 'WrongPassword999!' })
        .expect(401);
    }
    const lockedRes = await request(server)
      .post('/api/v1/auth/login')
      .send({ email: 'tenant-a@chainrelease.dev', password: 'StrongPassword123!' })
      .expect(429);
    expect(lockedRes.body.error.code).toBe('LOGIN_RATE_LIMITED');

    // 3. Audit log secret redaction (never stores raw secrets/passwords/tokens)
    const sanitized = sanitizeAuditMetadata({
      action: 'test',
      password: 'plainPassword',
      nested: {
        webhookSecret: 'super_secret_123',
        privateKey: '0xdeadbeef',
        accessToken: 'jwt.token.here',
        safeField: 'visible',
      },
    }) as Record<string, unknown>;
    expect(sanitized.password).toBe('***');
    const nested = sanitized.nested as Record<string, unknown>;
    expect(nested.webhookSecret).toBe('***');
    expect(nested.privateKey).toBe('***');
    expect(nested.accessToken).toBe('***');
    expect(nested.safeField).toBe('visible');

    const auditSvc = app.get(AuditLogsService);
    await auditSvc.record({
      organizationId: orgAId,
      action: 'security.redaction_test',
      resourceType: 'system',
      metadata: { apiKey: 'cr_live_secret_xyz', ok: true },
    });
    const logs = await request(server)
      .get(`/api/v1/organizations/${orgAId}/audit-logs`)
      .set('Authorization', `Bearer ${orgAToken}`)
      .expect(200);
    expect(JSON.stringify(logs.body.data)).not.toContain('cr_live_secret_xyz');

    // 4. Malicious file upload (Zip Slip path traversal) rejected with 400
    const maliciousZip = createZipBuffer({
      '../../etc/passwd': 'root:x:0:0:',
      'contracts/Vault.sol': SIMPLE_SRC,
    });
    await request(server)
      .post(`/api/v1/organizations/${orgAId}/contracts`)
      .set('Authorization', `Bearer ${orgAToken}`)
      .send({
        projectId: orgAProjectId,
        chainId: 31337,
        name: 'TenantVault',
        address: '0x3333333333333333333333333333333333333333',
        version: '1.0.0',
        projectZipBase64: maliciousZip.toString('base64'),
      })
      .expect(400);
  });
});
