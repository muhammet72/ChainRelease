import 'reflect-metadata';
import http from 'node:http';
import { createRequire } from 'node:module';
import { INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { computeReleaseKey, verifyWebhookSignature } from '@chainrelease/blockchain';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AppModule } from '../dist/app.module';
import { ApiExceptionFilter } from '../dist/common/envelope';

const cjsRequire = createRequire(import.meta.url);
const { resetEnvCache } = cjsRequire('@chainrelease/config');

const VAULT_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VaultV1 {
    address public owner;
    constructor() { owner = msg.sender; }
}`;

describe('On-Chain Attestation Parity, Outbound Webhooks/Slack & GitHub CI Template', () => {
  let app: INestApplication;
  let ownerToken: string;
  let reviewerToken: string;
  let orgId: string;
  let projectOnchainId: string;
  let contractOnchainId: string;
  let releaseId: string;

  beforeAll(async () => {
    process.env.DATABASE_URL = 'memory://';
    process.env.USE_EXTERNAL_WORKER = 'false';
    process.env.JWT_ACCESS_SECRET = 'test_prod_safe_access_secret_32chars_minimum_001';
    process.env.JWT_REFRESH_SECRET = 'test_prod_safe_refresh_secret_32chars_minimum_002';
    resetEnvCache();

    app = await NestFactory.create(AppModule, { logger: ['error'] });
    app.setGlobalPrefix('api/v1');
    app.useGlobalFilters(new ApiExceptionFilter());
    await app.init();

    const server = app.getHttpServer();

    const ownerRes = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'int-owner@chainrelease.io',
        password: 'StrongPassword123!',
        fullName: 'Integration Owner',
        organizationName: 'Integration Org',
      })
      .expect(201);
    ownerToken = ownerRes.body.data.accessToken as string;
    orgId = ownerRes.body.data.organization.id as string;

    const revRes = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'int-rev@chainrelease.io',
        password: 'StrongPassword123!',
        fullName: 'Integration Reviewer',
        organizationName: 'Rev Org',
      })
      .expect(201);
    reviewerToken = revRes.body.data.accessToken as string;

    await request(server)
      .post(`/api/v1/organizations/${orgId}/members`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ email: 'int-rev@chainrelease.io', role: 'reviewer' })
      .expect(201);

    const projRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/projects`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ name: 'Attestation Project', defaultChainId: 31337 })
      .expect(201);
    projectOnchainId = projRes.body.data.onchainProjectId as string;

    const contractRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        projectId: projRes.body.data.id,
        chainId: 31337,
        name: 'VaultV1',
        address: '0x7000000000000000000000000000000000000001',
        version: '1.0.0',
        sourceCode: VAULT_SRC,
      })
      .expect(201);
    contractOnchainId = contractRes.body.data.contract.onchainContractId as string;

    const relRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/releases`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        contractId: contractRes.body.data.contract.id,
        contractVersionId: contractRes.body.data.version.id,
        version: '1.0.0',
      })
      .expect(201);
    releaseId = relRes.body.data.id as string;

    await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${releaseId}/submit`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(201);

    await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${releaseId}/approve`)
      .set('Authorization', `Bearer ${reviewerToken}`)
      .send({ decision: 'approved' })
      .expect(201);
  }, 60_000);

  afterAll(async () => {
    process.env.NODE_ENV = 'test';
    resetEnvCache();
    if (app) await app.close();
  });

  it('forbids simulated local attestation in production and computes ReleaseRegistry-compatible releaseKey locally', async () => {
    const server = app.getHttpServer();

    // Production mode must NEVER allow simulateLocalIfUnavailable
    process.env.NODE_ENV = 'production';
    resetEnvCache();
    try {
      await request(server)
        .post(`/api/v1/organizations/${orgId}/releases/${releaseId}/register-onchain`)
        .set('Authorization', `Bearer ${ownerToken}`)
        .send({ simulateLocalIfUnavailable: true })
        .expect(400);
    } finally {
      // Non-production explicit simulation marks isSimulated: true and uses ABI-encoded releaseKey
      process.env.NODE_ENV = 'test';
      resetEnvCache();
    }
    const simRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${releaseId}/register-onchain`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ simulateLocalIfUnavailable: true })
      .expect(201);

    expect(simRes.body.data.mode).toBe('local_deterministic_attestation');
    expect(simRes.body.data.isSimulated).toBe(true);
    expect(simRes.body.data.attestationStatus).toBe('SIMULATED_LOCAL');
    expect(simRes.body.data.releaseKey).toBe(
      computeReleaseKey(
        projectOnchainId as `0x${string}`,
        contractOnchainId as `0x${string}`,
        '1.0.0',
      ),
    );

    const verifyRes = await request(server)
      .get(`/api/v1/organizations/${orgId}/releases/${releaseId}/verify-onchain`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);
    expect(verifyRes.body.data.isSimulated).toBe(true);
    expect(verifyRes.body.data.verificationStatus).toBe('SIMULATED_LOCAL');
  });

  it('blocks SSRF webhook URLs, redacts secrets, delivers signed webhooks & Slack with deduplication, and generates valid GitHub CI YAML', async () => {
    const server = app.getHttpServer();

    // 1. SSRF URL blocked on integration creation
    await request(server)
      .post(`/api/v1/organizations/${orgId}/integrations`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        type: 'webhook',
        name: 'SSRF Hook',
        config: { url: 'http://169.254.169.254/latest/meta-data/' },
      })
      .expect(400);

    // 2. Start local HTTP receiver for webhook + Slack
    const deliveries: Array<{ path: string; body: string; sig?: string }> = [];
    const receiver = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        deliveries.push({
          path: req.url ?? '',
          body,
          sig: req.headers['x-chainrelease-signature'] as string | undefined,
        });
        res.writeHead(200);
        res.end('ok');
      });
    });
    await new Promise<void>((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    const port = (receiver.address() as { port: number }).port;

    try {
      const secretVal = 'super_secret_hmac_key_999';
      await request(server)
        .post(`/api/v1/organizations/${orgId}/integrations`)
        .set('Authorization', `Bearer ${ownerToken}`)
        .send({
          type: 'webhook',
          name: 'Signed Webhook',
          config: { url: `http://127.0.0.1:${port}/hook`, secret: secretVal },
        })
        .expect(201);

      await request(server)
        .post(`/api/v1/organizations/${orgId}/integrations`)
        .set('Authorization', `Bearer ${ownerToken}`)
        .send({
          type: 'slack',
          name: 'Ops Slack',
          config: { webhookUrl: `http://127.0.0.1:${port}/slack` },
        })
        .expect(201);

      // Secret must be redacted in list response
      const listRes = await request(server)
        .get(`/api/v1/organizations/${orgId}/integrations`)
        .set('Authorization', `Bearer ${ownerToken}`)
        .expect(200);
      const whItem = listRes.body.data.find((i: { type: string }) => i.type === 'webhook');
      expect(whItem.config.secret).toBe('***');

      // Dispatch notification
      const dispatch1 = await request(server)
        .post(`/api/v1/organizations/${orgId}/integrations/dispatch`)
        .set('Authorization', `Bearer ${ownerToken}`)
        .send({
          event: 'release.approved',
          severity: 'high',
          title: 'Release Approved',
          message: 'Vault v1.0.0 approved',
          deliveryId: 'deliv-1',
        })
        .expect(201);
      expect(dispatch1.body.data.results.every((r: { delivered: boolean }) => r.delivered)).toBe(
        true,
      );

      expect(deliveries).toHaveLength(2);
      const hookDelivery = deliveries.find((d) => d.path === '/hook');
      expect(verifyWebhookSignature(hookDelivery!.body, secretVal, hookDelivery!.sig!)).toBe(true);

      // Duplicate deliveryId is skipped (idempotency)
      const dispatch2 = await request(server)
        .post(`/api/v1/organizations/${orgId}/integrations/dispatch`)
        .set('Authorization', `Bearer ${ownerToken}`)
        .send({
          event: 'release.approved',
          severity: 'high',
          title: 'Release Approved',
          message: 'Vault v1.0.0 approved',
          deliveryId: 'deliv-1',
        })
        .expect(201);
      expect(dispatch2.body.data.results.every((r: { skipped: boolean }) => r.skipped)).toBe(true);
      expect(deliveries).toHaveLength(2);

      // Secret must never appear in audit logs
      const auditRes = await request(server)
        .get(`/api/v1/organizations/${orgId}/audit-logs`)
        .set('Authorization', `Bearer ${ownerToken}`)
        .expect(200);
      expect(JSON.stringify(auditRes.body.data)).not.toContain(secretVal);
    } finally {
      await new Promise<void>((resolve) => receiver.close(() => resolve()));
    }

    // 3. GitHub Workflow YAML must NOT contain || true and must include registerContractSchema fields
    const yamlRes = await request(server)
      .get(`/api/v1/organizations/${orgId}/integrations/github-workflow`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);
    const yaml = yamlRes.body.data.yaml as string;
    expect(yaml).not.toContain('|| true');
    expect(yaml).toContain('chainId');
    expect(yaml).toContain('address');
    expect(yaml).toContain('sourceCode');
    expect(yaml).toContain('version');
  });
});
