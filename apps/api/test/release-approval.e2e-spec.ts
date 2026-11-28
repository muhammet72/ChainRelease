import 'reflect-metadata';
import { INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { resetEnvCache } from '@chainrelease/config';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AppModule } from '../dist/app.module';
import { ApiExceptionFilter } from '../dist/common/envelope';

const VAULT_V1_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VaultV1 {
    address public owner;
    constructor() { owner = msg.sender; }
}`;

const VAULT_V2_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VaultV1 {
    address public owner;
    uint256 public feeBps;
    constructor() { owner = msg.sender; }
    function setFee(uint256 fee) external { feeBps = fee; }
}`;

describe('Release Approval Security, Concurrency & Manifest Consistency', () => {
  let app: INestApplication;
  let orgId: string;
  let contractId: string;
  let v1Id: string;
  let v2Id: string;

  let ownerToken: string;
  let devToken: string;
  let reviewer1Token: string;
  let reviewer2Token: string;
  let outsiderToken: string;

  beforeAll(async () => {
    process.env.DATABASE_URL = 'memory://';
    process.env.USE_EXTERNAL_WORKER = 'false';
    resetEnvCache();

    app = await NestFactory.create(AppModule, { logger: ['error'] });
    app.setGlobalPrefix('api/v1');
    app.useGlobalFilters(new ApiExceptionFilter());
    await app.init();

    const server = app.getHttpServer();

    const registerUser = async (email: string, fullName: string, orgName: string) => {
      const res = await request(server)
        .post('/api/v1/auth/register')
        .send({ email, password: 'StrongPassword123!', fullName, organizationName: orgName })
        .expect(201);
      return res.body.data as {
        accessToken: string;
        user: { id: string; email: string };
        organization: { id: string };
      };
    };

    const owner = await registerUser('rel-owner@chainrelease.io', 'Owner', 'Release Security Org');
    ownerToken = owner.accessToken;
    orgId = owner.organization.id;

    const dev = await registerUser('rel-dev@chainrelease.io', 'Developer', 'Dev Org');
    devToken = dev.accessToken;

    const rev1 = await registerUser('rel-rev1@chainrelease.io', 'Reviewer 1', 'Rev1 Org');
    reviewer1Token = rev1.accessToken;

    const rev2 = await registerUser('rel-rev2@chainrelease.io', 'Reviewer 2', 'Rev2 Org');
    reviewer2Token = rev2.accessToken;

    const outsider = await registerUser('rel-outsider@chainrelease.io', 'Outsider', 'Outsider Org');
    outsiderToken = outsider.accessToken;

    await request(server)
      .post(`/api/v1/organizations/${orgId}/members`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ email: 'rel-dev@chainrelease.io', role: 'developer' })
      .expect(201);

    await request(server)
      .post(`/api/v1/organizations/${orgId}/members`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ email: 'rel-rev1@chainrelease.io', role: 'reviewer' })
      .expect(201);

    await request(server)
      .post(`/api/v1/organizations/${orgId}/members`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ email: 'rel-rev2@chainrelease.io', role: 'reviewer' })
      .expect(201);

    const projRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/projects`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ name: 'Approval Security Project', defaultChainId: 31337 })
      .expect(201);

    const contractRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        projectId: projRes.body.data.id,
        chainId: 31337,
        name: 'VaultV1',
        address: '0x1000000000000000000000000000000000000001',
        version: '1.0.0',
        sourceCode: VAULT_V1_SRC,
      })
      .expect(201);

    contractId = contractRes.body.data.contract.id as string;
    v1Id = contractRes.body.data.version.id as string;

    const v2Res = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts/${contractId}/versions`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ version: '2.0.0', sourceCode: VAULT_V2_SRC })
      .expect(201);
    v2Id = v2Res.body.data.id as string;
  }, 60_000);

  afterAll(async () => {
    if (app) {
      await app.close();
    }
  });

  it('blocks draft approval, self-approval, unauthorized users, and duplicate approvals while syncing manifest.approvals', async () => {
    const server = app.getHttpServer();

    const relRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/releases`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ contractId, contractVersionId: v1Id, version: '1.0.0', requiredApprovals: 1 })
      .expect(201);
    const relId = relRes.body.data.id as string;
    const initialHash = relRes.body.data.manifestHash as string;

    // 1. Draft release cannot be approved directly
    await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relId}/approve`)
      .set('Authorization', `Bearer ${reviewer1Token}`)
      .send({ decision: 'approved' })
      .expect(400);

    // Submit release -> pending_approval
    await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relId}/submit`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(201);

    // 2. Creator (even owner) cannot approve their own release
    await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relId}/approve`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ decision: 'approved' })
      .expect(403);

    // 3. Unauthorized user (developer or outsider) cannot approve
    await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relId}/approve`)
      .set('Authorization', `Bearer ${devToken}`)
      .send({ decision: 'approved' })
      .expect(403);

    await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relId}/approve`)
      .set('Authorization', `Bearer ${outsiderToken}`)
      .send({ decision: 'approved' })
      .expect(403);

    // 4. Authorized separate reviewer approves submitted release
    const approveRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relId}/approve`)
      .set('Authorization', `Bearer ${reviewer1Token}`)
      .send({ decision: 'approved', comment: 'LGTM' })
      .expect(201);

    expect(approveRes.body.data.status).toBe('approved');
    expect(approveRes.body.data.manifestHash).toBe(initialHash);
    expect(approveRes.body.data.approvals).toHaveLength(1);
    expect(approveRes.body.data.manifest.approvals).toHaveLength(1);
    expect(approveRes.body.data.manifest.approvals[0].reviewerEmail).toBe('rel-rev1@chainrelease.io');
    expect(approveRes.body.data.manifest.approvals[0].decision).toBe('approved');

    // 5. Duplicate approval or re-approval on already approved release is rejected
    await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relId}/approve`)
      .set('Authorization', `Bearer ${reviewer1Token}`)
      .send({ decision: 'approved' })
      .expect(400);

    await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relId}/approve`)
      .set('Authorization', `Bearer ${reviewer2Token}`)
      .send({ decision: 'approved' })
      .expect(400);
  });

  it('handles concurrent approvals without race conditions or lost manifest updates', async () => {
    const server = app.getHttpServer();

    const relRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/releases`)
      .set('Authorization', `Bearer ${devToken}`)
      .send({ contractId, contractVersionId: v2Id, version: '2.0.0', requiredApprovals: 2 })
      .expect(201);
    const relId = relRes.body.data.id as string;

    await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relId}/submit`)
      .set('Authorization', `Bearer ${devToken}`)
      .expect(201);

    // Concurrent duplicate requests from the same reviewer -> exactly 1 succeeds, 1 fails with 409
    const [dupA, dupB] = await Promise.all([
      request(server)
        .post(`/api/v1/organizations/${orgId}/releases/${relId}/approve`)
        .set('Authorization', `Bearer ${reviewer1Token}`)
        .send({ decision: 'approved' }),
      request(server)
        .post(`/api/v1/organizations/${orgId}/releases/${relId}/approve`)
        .set('Authorization', `Bearer ${reviewer1Token}`)
        .send({ decision: 'approved' }),
    ]);
    const dupStatuses = [dupA.status, dupB.status].sort();
    expect(dupStatuses).toEqual([201, 409]);

    // Second distinct reviewer approves -> reaches 2/2 approvals and transitions to 'approved'
    const finalRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relId}/approve`)
      .set('Authorization', `Bearer ${reviewer2Token}`)
      .send({ decision: 'approved' })
      .expect(201);

    expect(finalRes.body.data.status).toBe('approved');
    expect(finalRes.body.data.approvals).toHaveLength(2);
    expect(finalRes.body.data.manifest.approvals).toHaveLength(2);

    const manifestEmails = finalRes.body.data.manifest.approvals
      .map((a: { reviewerEmail: string }) => a.reviewerEmail)
      .sort();
    expect(manifestEmails).toEqual(['rel-rev1@chainrelease.io', 'rel-rev2@chainrelease.io']);
  });
});
