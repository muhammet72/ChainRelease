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
    uint256 public totalDeposits;
    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }
    constructor() { owner = msg.sender; }
    function deposit() external payable {
        totalDeposits += msg.value;
    }
}`;

const VAULT_V2_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VaultV1 {
    address public owner;
    uint256 public totalDeposits;
    uint256 public withdrawalFeeBps;
    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }
    constructor() { owner = msg.sender; }
    function deposit() external payable {
        totalDeposits += msg.value;
    }
    function setFee(uint256 fee) external onlyOwner { withdrawalFeeBps = fee; }
}`;

describe('API Key RBAC, Scope Enforcement, Org Isolation & Audit Attribution', () => {
  let app: INestApplication;
  let orgAId: string;
  let orgBId: string;
  let projectId: string;
  let contractId: string;
  let v1Id: string;
  let v2Id: string;
  let releaseId: string;

  let ownerReadKey: string;
  let devWriteReleaseKey: string;
  let devWriteReleaseKeyId: string;
  let reviewerReleaseKey: string;
  let reviewerReleaseKeyId: string;
  let viewerFullScopeKey: string;
  let ownerScanKey: string;
  let ownerScanKeyId: string;
  let ownerToken: string;

  beforeAll(async () => {
    process.env.DATABASE_URL = 'memory://';
    process.env.USE_EXTERNAL_WORKER = 'false';
    resetEnvCache();

    app = await NestFactory.create(AppModule, { logger: ['error'] });
    app.setGlobalPrefix('api/v1');
    app.useGlobalFilters(new ApiExceptionFilter());
    await app.init();

    const server = app.getHttpServer();

    // Register Owner (Org A), Developer, Reviewer, Viewer, and Outsider (Org B)
    const ownerRes = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'rbac-owner@chainrelease.io',
        password: 'StrongPassword123!',
        fullName: 'Owner User',
        organizationName: 'RBAC Org A',
      })
      .expect(201);
    ownerToken = ownerRes.body.data.accessToken as string;
    orgAId = ownerRes.body.data.organization.id as string;

    const devRes = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'rbac-dev@chainrelease.io',
        password: 'StrongPassword123!',
        fullName: 'Developer User',
        organizationName: 'Dev Private Org',
      })
      .expect(201);
    const devToken = devRes.body.data.accessToken as string;

    const reviewerRes = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'rbac-reviewer@chainrelease.io',
        password: 'StrongPassword123!',
        fullName: 'Reviewer User',
        organizationName: 'Reviewer Private Org',
      })
      .expect(201);
    const reviewerToken = reviewerRes.body.data.accessToken as string;

    const viewerRes = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'rbac-viewer@chainrelease.io',
        password: 'StrongPassword123!',
        fullName: 'Viewer User',
        organizationName: 'Viewer Private Org',
      })
      .expect(201);
    const viewerToken = viewerRes.body.data.accessToken as string;

    const outsiderRes = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'rbac-outsider@chainrelease.io',
        password: 'StrongPassword123!',
        fullName: 'Outsider User',
        organizationName: 'RBAC Org B',
      })
      .expect(201);
    orgBId = outsiderRes.body.data.organization.id as string;

    // Add members to Org A with their respective roles
    await request(server)
      .post(`/api/v1/organizations/${orgAId}/members`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ email: 'rbac-dev@chainrelease.io', role: 'developer' })
      .expect(201);

    await request(server)
      .post(`/api/v1/organizations/${orgAId}/members`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ email: 'rbac-reviewer@chainrelease.io', role: 'reviewer' })
      .expect(201);

    await request(server)
      .post(`/api/v1/organizations/${orgAId}/members`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ email: 'rbac-viewer@chainrelease.io', role: 'viewer' })
      .expect(201);

    // Create Project, Contract (v1 + v2), and Pending Release in Org A
    const projRes = await request(server)
      .post(`/api/v1/organizations/${orgAId}/projects`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ name: 'RBAC Vault Project', defaultChainId: 31337 })
      .expect(201);
    projectId = projRes.body.data.id as string;

    const contractRes = await request(server)
      .post(`/api/v1/organizations/${orgAId}/contracts`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        projectId,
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
      .post(`/api/v1/organizations/${orgAId}/contracts/${contractId}/versions`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        version: '2.0.0',
        sourceCode: VAULT_V2_SRC,
      })
      .expect(201);
    v2Id = v2Res.body.data.id as string;

    const relRes = await request(server)
      .post(`/api/v1/organizations/${orgAId}/releases`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        contractId,
        contractVersionId: v2Id,
        version: '2.0.0',
        requiredApprovals: 1,
      })
      .expect(201);
    releaseId = relRes.body.data.id as string;

    await request(server)
      .post(`/api/v1/organizations/${orgAId}/releases/${releaseId}/submit`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(201);

    // Create API Keys with distinct roles and scopes
    const ownerReadRes = await request(server)
      .post(`/api/v1/organizations/${orgAId}/api-keys`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ name: 'Owner Read Key', scopes: ['read'] })
      .expect(201);
    ownerReadKey = ownerReadRes.body.data.secretKey as string;

    const ownerScanRes = await request(server)
      .post(`/api/v1/organizations/${orgAId}/api-keys`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ name: 'Owner Scan Key', scopes: ['scan'] })
      .expect(201);
    ownerScanKey = ownerScanRes.body.data.secretKey as string;
    ownerScanKeyId = ownerScanRes.body.data.id as string;

    const devKeyRes = await request(server)
      .post(`/api/v1/organizations/${orgAId}/api-keys`)
      .set('Authorization', `Bearer ${devToken}`)
      .send({ name: 'Dev Write Release Key', scopes: ['read', 'write', 'release'] })
      .expect(201);
    devWriteReleaseKey = devKeyRes.body.data.secretKey as string;
    devWriteReleaseKeyId = devKeyRes.body.data.id as string;

    // Reviewer cannot create API keys via POST /api-keys (requires owner/admin/developer),
    // so create a key as owner? No, key's role comes from createdBy!
    // Wait: let's verify reviewer's role in Org A or test reviewer role via a key created before role change:
    // Actually, let's test: owner creates a key for reviewer? No, createdBy is req.auth.userId.
    // Let's temporarily give reviewer developer? No, let's check: in api-keys.module.ts, POST /api-keys has @RequireOrgRoles('owner', 'admin', 'developer').
    // So a reviewer can't create an API key directly, unless they were developer when creating it or admin.
    // Let's create a key while user is developer, then update member role to reviewer!
    const tempReviewerRes = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'rbac-reviewer-key@chainrelease.io',
        password: 'StrongPassword123!',
        fullName: 'Reviewer Key User',
        organizationName: 'Reviewer Key Private Org',
      })
      .expect(201);
    const tempReviewerToken = tempReviewerRes.body.data.accessToken as string;
    const memberAddRes = await request(server)
      .post(`/api/v1/organizations/${orgAId}/members`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ email: 'rbac-reviewer-key@chainrelease.io', role: 'developer' })
      .expect(201);
    const reviewerMemberId = memberAddRes.body.data.id as string;

    const revKeyRes = await request(server)
      .post(`/api/v1/organizations/${orgAId}/api-keys`)
      .set('Authorization', `Bearer ${tempReviewerToken}`)
      .send({ name: 'Reviewer Release Key', scopes: ['read', 'release'] })
      .expect(201);
    reviewerReleaseKey = revKeyRes.body.data.secretKey as string;
    reviewerReleaseKeyId = revKeyRes.body.data.id as string;

    await request(server)
      .patch(`/api/v1/organizations/${orgAId}/members/${reviewerMemberId}`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ role: 'reviewer' })
      .expect(200);

    // Fetch viewer's memberId from members list, temporarily promote to developer to create key, then demote to viewer
    const membersList = await request(server)
      .get(`/api/v1/organizations/${orgAId}/members`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);
    const viewerMember = membersList.body.data.find(
      (m: { email: string; id: string }) => m.email === 'rbac-viewer@chainrelease.io',
    );
    await request(server)
      .patch(`/api/v1/organizations/${orgAId}/members/${viewerMember.id}`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ role: 'developer' })
      .expect(200);

    const viewerKeyRes = await request(server)
      .post(`/api/v1/organizations/${orgAId}/api-keys`)
      .set('Authorization', `Bearer ${viewerToken}`)
      .send({
        name: 'Viewer Full Scope Key',
        scopes: ['read', 'write', 'scan', 'release', 'monitor'],
      })
      .expect(201);
    viewerFullScopeKey = viewerKeyRes.body.data.secretKey as string;

    await request(server)
      .patch(`/api/v1/organizations/${orgAId}/members/${viewerMember.id}`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ role: 'viewer' })
      .expect(200);
  }, 60_000);

  afterAll(async () => {
    if (app) {
      await app.close();
    }
  });

  it('allows read-scoped API key to access permitted GET endpoints', async () => {
    const server = app.getHttpServer();

    await request(server)
      .get(`/api/v1/organizations/${orgAId}`)
      .set('X-API-Key', ownerReadKey)
      .expect(200);

    await request(server)
      .get(`/api/v1/organizations/${orgAId}/projects`)
      .set('X-API-Key', ownerReadKey)
      .expect(200);

    await request(server)
      .get(`/api/v1/organizations/${orgAId}/contracts`)
      .set('X-API-Key', ownerReadKey)
      .expect(200);

    await request(server)
      .get(`/api/v1/organizations/${orgAId}/releases`)
      .set('X-API-Key', ownerReadKey)
      .expect(200);

    await request(server)
      .get(`/api/v1/organizations/${orgAId}/audit-logs`)
      .set('X-API-Key', ownerReadKey)
      .expect(200);
  });

  it('forbids read-scoped API key from approving releases, creating/submitting/registering releases, or deleting projects', async () => {
    const server = app.getHttpServer();

    await request(server)
      .post(`/api/v1/organizations/${orgAId}/releases/${releaseId}/approve`)
      .set('X-API-Key', ownerReadKey)
      .send({ decision: 'approved' })
      .expect(403);

    await request(server)
      .post(`/api/v1/organizations/${orgAId}/releases`)
      .set('X-API-Key', ownerReadKey)
      .send({
        contractId,
        contractVersionId: v2Id,
        version: '2.0.1',
      })
      .expect(403);

    await request(server)
      .post(`/api/v1/organizations/${orgAId}/releases/${releaseId}/submit`)
      .set('X-API-Key', ownerReadKey)
      .expect(403);

    await request(server)
      .post(`/api/v1/organizations/${orgAId}/releases/${releaseId}/register-onchain`)
      .set('X-API-Key', ownerReadKey)
      .send({ simulateLocalIfUnavailable: true })
      .expect(403);

    await request(server)
      .delete(`/api/v1/organizations/${orgAId}/projects/${projectId}`)
      .set('X-API-Key', ownerReadKey)
      .expect(403);
  });

  it('never assigns automatic admin role to API key requests and enforces @RequireOrgRoles', async () => {
    const server = app.getHttpServer();

    // Developer key has 'write' and 'release' scopes, but developer role cannot delete projects (owner/admin only)
    await request(server)
      .delete(`/api/v1/organizations/${orgAId}/projects/${projectId}`)
      .set('X-API-Key', devWriteReleaseKey)
      .expect(403);

    // Developer key has 'release' scope, but developer role cannot approve releases (owner/admin/reviewer only)
    await request(server)
      .post(`/api/v1/organizations/${orgAId}/releases/${releaseId}/approve`)
      .set('X-API-Key', devWriteReleaseKey)
      .send({ decision: 'approved' })
      .expect(403);

    // Viewer key has ALL scopes, but viewer role cannot create projects (owner/admin/developer only)
    await request(server)
      .post(`/api/v1/organizations/${orgAId}/projects`)
      .set('X-API-Key', viewerFullScopeKey)
      .send({ name: 'Should Fail Viewer Project', defaultChainId: 31337 })
      .expect(403);
  });

  it('returns 403 when API key lacks the required endpoint scope even if org role is owner', async () => {
    const server = app.getHttpServer();

    // ownerScanKey has only ['scan'] scope, not 'read', 'write', or 'monitor'
    await request(server)
      .get(`/api/v1/organizations/${orgAId}/projects`)
      .set('X-API-Key', ownerScanKey)
      .expect(403);

    await request(server)
      .post(`/api/v1/organizations/${orgAId}/projects`)
      .set('X-API-Key', ownerScanKey)
      .send({ name: 'Should Fail Missing Write Scope', defaultChainId: 31337 })
      .expect(403);

    await request(server)
      .post(`/api/v1/organizations/${orgAId}/monitoring/rules`)
      .set('X-API-Key', ownerScanKey)
      .send({
        contractId,
        ruleType: 'proxy_upgrade',
        name: 'Should Fail Missing Monitor Scope',
      })
      .expect(403);
  });

  it('succeeds when both required scope and required organization role are present, and records actorApiKeyId in audit logs', async () => {
    const server = app.getHttpServer();

    // Developer with 'write' scope creates a project
    const devProjRes = await request(server)
      .post(`/api/v1/organizations/${orgAId}/projects`)
      .set('X-API-Key', devWriteReleaseKey)
      .send({ name: 'Dev API Key Project', defaultChainId: 31337 })
      .expect(201);
    expect(devProjRes.body.data.name).toBe('Dev API Key Project');

    // Reviewer with 'release' scope approves the pending release
    const approveRes = await request(server)
      .post(`/api/v1/organizations/${orgAId}/releases/${releaseId}/approve`)
      .set('X-API-Key', reviewerReleaseKey)
      .send({ decision: 'approved', comment: 'Approved via reviewer API key' })
      .expect(201);
    expect(approveRes.body.data.status).toBe('approved');

    // Owner with 'scan' scope triggers a security scan
    const scanRes = await request(server)
      .post(`/api/v1/organizations/${orgAId}/contracts/${contractId}/scans`)
      .set('X-API-Key', ownerScanKey)
      .send({})
      .expect(202);
    const scanId = scanRes.body.data.id as string;
    expect(scanId).toBeTruthy();

    // Wait for in-process async scan to finish before app.close()
    for (let i = 0; i < 150; i++) {
      const pollRes = await request(server)
        .get(`/api/v1/organizations/${orgAId}/scans/${scanId}`)
        .set('X-API-Key', ownerReadKey)
        .expect(200);
      if (pollRes.body.data.status === 'completed' || pollRes.body.data.status === 'failed') {
        break;
      }
      await new Promise((r) => setTimeout(r, 100));
    }

    // Verify actorApiKeyId attribution in audit logs
    const auditRes = await request(server)
      .get(`/api/v1/organizations/${orgAId}/audit-logs`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);

    const logs = auditRes.body.data as Array<{
      action: string;
      resourceId: string | null;
      actorApiKeyId: string | null;
    }>;

    const projAudit = logs.find(
      (l) => l.action === 'project.created' && l.resourceId === devProjRes.body.data.id,
    );
    expect(projAudit?.actorApiKeyId).toBe(devWriteReleaseKeyId);

    const approveAudit = logs.find(
      (l) => l.action === 'release.approved' && l.resourceId === releaseId,
    );
    expect(approveAudit?.actorApiKeyId).toBe(reviewerReleaseKeyId);

    const scanAudit = logs.find(
      (l) => l.action === 'security_scan.queued' && l.resourceId === scanRes.body.data.id,
    );
    expect(scanAudit?.actorApiKeyId).toBe(ownerScanKeyId);

    // JWT-originated audit log should have actorApiKeyId === null
    const jwtReleaseAudit = logs.find(
      (l) => l.action === 'release.created' && l.resourceId === releaseId,
    );
    expect(jwtReleaseAudit?.actorApiKeyId).toBeNull();
  });

  it('prevents API keys from crossing organization isolation boundaries', async () => {
    const server = app.getHttpServer();

    await request(server)
      .get(`/api/v1/organizations/${orgBId}/projects`)
      .set('X-API-Key', ownerReadKey)
      .expect(403);

    await request(server)
      .post(`/api/v1/organizations/${orgBId}/projects`)
      .set('X-API-Key', devWriteReleaseKey)
      .send({ name: 'Cross Org Injection', defaultChainId: 31337 })
      .expect(403);
  });
});
