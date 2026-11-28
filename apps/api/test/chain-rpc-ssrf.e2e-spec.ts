import 'reflect-metadata';
import { INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { resetEnvCache } from '@chainrelease/config';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AppModule } from '../dist/app.module';
import { ApiExceptionFilter } from '../dist/common/envelope';

const VAULT_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VaultV1 {
    address public owner;
    constructor() { owner = msg.sender; }
}`;

describe('Global Chain Authorization & SSRF Protection', () => {
  let app: INestApplication;
  let platformAdminToken: string;
  let platformAdminApiKey: string;
  let tenantOwnerToken: string;
  let orgId: string;
  let releaseId: string;

  beforeAll(async () => {
    process.env.DATABASE_URL = 'memory://';
    process.env.USE_EXTERNAL_WORKER = 'false';
    process.env.PLATFORM_ADMIN_EMAILS = 'platform-admin@chainrelease.io';
    resetEnvCache();

    app = await NestFactory.create(AppModule, { logger: ['error'] });
    app.setGlobalPrefix('api/v1');
    app.useGlobalFilters(new ApiExceptionFilter());
    await app.init();

    const server = app.getHttpServer();

    const adminRes = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'platform-admin@chainrelease.io',
        password: 'StrongPassword123!',
        fullName: 'Platform Admin',
        organizationName: 'Platform Ops Org',
      })
      .expect(201);
    platformAdminToken = adminRes.body.data.accessToken as string;
    const adminOrgId = adminRes.body.data.organization.id as string;

    const adminKeyRes = await request(server)
      .post(`/api/v1/organizations/${adminOrgId}/api-keys`)
      .set('Authorization', `Bearer ${platformAdminToken}`)
      .send({ name: 'Admin Tenant Key', scopes: ['read', 'write', 'release'] })
      .expect(201);
    platformAdminApiKey = adminKeyRes.body.data.secretKey as string;

    const tenantRes = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'tenant-owner@defi.io',
        password: 'StrongPassword123!',
        fullName: 'Tenant Owner',
        organizationName: 'Tenant DeFi Org',
      })
      .expect(201);
    tenantOwnerToken = tenantRes.body.data.accessToken as string;
    orgId = tenantRes.body.data.organization.id as string;

    const projRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/projects`)
      .set('Authorization', `Bearer ${tenantOwnerToken}`)
      .send({ name: 'SSRF Test Project', defaultChainId: 31337 })
      .expect(201);

    const contractRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts`)
      .set('Authorization', `Bearer ${tenantOwnerToken}`)
      .send({
        projectId: projRes.body.data.id,
        chainId: 31337,
        name: 'VaultV1',
        address: '0x1000000000000000000000000000000000000001',
        version: '1.0.0',
        sourceCode: VAULT_SRC,
      })
      .expect(201);

    const relRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/releases`)
      .set('Authorization', `Bearer ${tenantOwnerToken}`)
      .send({
        contractId: contractRes.body.data.contract.id,
        contractVersionId: contractRes.body.data.version.id,
        version: '1.0.0',
      })
      .expect(201);
    releaseId = relRes.body.data.id as string;
  }, 30_000);

  afterAll(async () => {
    if (app) {
      await app.close();
    }
  });

  it('rejects unauthenticated, tenant-user, and API-key requests to POST /api/v1/chains', async () => {
    const server = app.getHttpServer();
    const validChainPayload = {
      chainId: 99999,
      name: 'Public Testnet',
      shortName: 'pubtest',
      rpcUrl: 'https://1.1.1.1/rpc',
      isTestnet: true,
    };

    await request(server).post('/api/v1/chains').send(validChainPayload).expect(401);

    await request(server)
      .post('/api/v1/chains')
      .set('Authorization', `Bearer ${tenantOwnerToken}`)
      .send(validChainPayload)
      .expect(403);

    await request(server)
      .post('/api/v1/chains')
      .set('X-API-Key', platformAdminApiKey)
      .send(validChainPayload)
      .expect(403);
  });

  it('allows platform admin to upsert global chain with public HTTPS RPC and rejects SSRF targets', async () => {
    const server = app.getHttpServer();

    const okRes = await request(server)
      .post('/api/v1/chains')
      .set('Authorization', `Bearer ${platformAdminToken}`)
      .send({
        chainId: 99998,
        name: 'Verified Public Chain',
        shortName: 'vpub',
        rpcUrl: 'https://1.1.1.1/rpc',
        isTestnet: true,
      })
      .expect(201);
    expect(okRes.body.data.chainId).toBe(99998);

    const ssrfTargets = [
      'http://10.0.0.1:8545',
      'http://192.168.1.1:8545',
      'http://169.254.169.254/latest/meta-data/',
      'https://user:pass@1.1.1.1/rpc',
      'ftp://1.1.1.1/rpc',
    ];

    for (const rpcUrl of ssrfTargets) {
      await request(server)
        .post('/api/v1/chains')
        .set('Authorization', `Bearer ${platformAdminToken}`)
        .send({
          chainId: 99997,
          name: 'Blocked SSRF Chain',
          shortName: 'ssrf',
          rpcUrl,
          isTestnet: true,
        })
        .expect(400);
    }
  });

  it('rejects SSRF rpcUrl overrides in tenant register-onchain requests', async () => {
    const server = app.getHttpServer();

    await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${releaseId}/register-onchain`)
      .set('Authorization', `Bearer ${tenantOwnerToken}`)
      .send({
        rpcUrl: 'http://169.254.169.254/latest/meta-data/',
        simulateLocalIfUnavailable: true,
      })
      .expect(400);
  });
});
