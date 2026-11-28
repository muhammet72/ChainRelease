import 'reflect-metadata';
import http from 'node:http';
import { createRequire } from 'node:module';
import type { INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import {
  deliverExternalNotification,
  verifyWebhookSignature,
} from '@chainrelease/blockchain';
import { eq } from 'drizzle-orm';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const cjsRequire = createRequire(import.meta.url);
const { AppModule } = cjsRequire('../dist/app.module.js');
const { ApiExceptionFilter } = cjsRequire('../dist/common/envelope.js');
const { DRIZZLE_DB } = cjsRequire('../dist/database/database.constants.js');
const { securityScans } = cjsRequire('../dist/db/schema.js');
const { resetEnvCache } = cjsRequire('@chainrelease/config');

const SAFE_CONTRACT_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeCounter {
    uint256 public count;
    function increment() external { count += 1; }
}`;

const VULN_CONTRACT_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnerableBank {
    address public owner;
    mapping(address => uint256) public balances;
    constructor() { owner = msg.sender; }
    function withdraw() external {
        require(tx.origin == owner, "not owner");
        uint256 bal = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: bal}("");
        require(ok, "fail");
        balances[msg.sender] = 0;
    }
}`;

describe('Task 12 — Webhooks, Slack, Delivery History, SSRF, Limits & CI/CD Security Gates', () => {
  let app: INestApplication;
  let ownerToken = '';
  let orgId = '';
  let projectId = '';
  let receiver: http.Server;
  let receiverPort = 0;
  let flakyHits = 0;
  const received: Array<{ path: string; body: string; headers: http.IncomingHttpHeaders }> = [];

  beforeAll(async () => {
    receiver = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        received.push({ path: req.url ?? '', body, headers: req.headers });

        if (req.url === '/slow') {
          setTimeout(() => {
            res.writeHead(200);
            res.end('too late');
          }, 1200);
          return;
        }
        if (req.url === '/flaky') {
          flakyHits += 1;
          if (flakyHits < 3) {
            res.writeHead(503);
            res.end('upstream temporarily unavailable');
            return;
          }
          res.writeHead(200);
          res.end('recovered-ok');
          return;
        }
        if (req.url === '/slack-bad') {
          res.writeHead(400);
          res.end('invalid_payload');
          return;
        }
        res.writeHead(200);
        res.end('ok');
      });
    });
    await new Promise<void>((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    receiverPort = (receiver.address() as { port: number }).port;

    process.env.DATABASE_URL = 'memory://';
    process.env.REDIS_URL = '';
    process.env.USE_EXTERNAL_WORKER = 'false';
    process.env.NODE_ENV = 'test';
    resetEnvCache();

    app = await NestFactory.create(AppModule, { logger: false });
    app.setGlobalPrefix('api/v1');
    app.useGlobalFilters(new ApiExceptionFilter());
    await app.init();

    const server = app.getHttpServer();
    const reg = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'ci-owner@chainrelease.dev',
        password: 'StrongPassword123!',
        fullName: 'CI Owner',
        organizationName: 'CI Gate Org',
      })
      .expect(201);
    ownerToken = reg.body.data.accessToken;
    orgId = reg.body.data.organization.id;

    const proj = await request(server)
      .post(`/api/v1/organizations/${orgId}/projects`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ name: 'CI Gate Project', defaultChainId: 31337 })
      .expect(201);
    projectId = proj.body.data.id;
  }, 60_000);

  afterAll(async () => {
    if (app) await app.close();
    if (receiver) await new Promise<void>((resolve) => receiver.close(() => resolve()));
  });

  it('enforces SSRF protection, secret validation/rotation, payload limits, timeouts, retries, Slack error capture, and delivery history', async () => {
    const server = app.getHttpServer();

    // 1. SSRF & invalid destinations rejected
    for (const badUrl of [
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.5/internal',
      'ftp://example.com/hook',
    ]) {
      await request(server)
        .post(`/api/v1/organizations/${orgId}/integrations`)
        .set('Authorization', `Bearer ${ownerToken}`)
        .send({ type: 'webhook', name: 'Bad URL', config: { url: badUrl } })
        .expect(400);
    }

    // 2. Too-short webhook secret rejected
    const shortSecretRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/integrations`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        type: 'webhook',
        name: 'Short Secret Hook',
        config: { url: `http://127.0.0.1:${receiverPort}/hook`, secret: 'short' },
      })
      .expect(400);
    expect(shortSecretRes.body.error.code).toBe('INVALID_WEBHOOK_SECRET');

    // 3. Valid webhook + Slack error endpoint + flaky retry endpoint
    const initialSecret = 'initial_webhook_secret_12345';
    const whRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/integrations`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        type: 'webhook',
        name: 'Primary Webhook',
        config: { url: `http://127.0.0.1:${receiverPort}/hook`, secret: initialSecret },
      })
      .expect(201);
    const whId = whRes.body.data.id as string;
    expect(whRes.body.data.config.secret).toBe('***');

    await request(server)
      .post(`/api/v1/organizations/${orgId}/integrations`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        type: 'slack',
        name: 'Slack Bad Channel',
        config: { webhookUrl: `http://127.0.0.1:${receiverPort}/slack-bad` },
      })
      .expect(201);

    // 4. Rotate secret and verify new HMAC signature on delivery
    const rotatedSecret = 'rotated_webhook_secret_98765';
    const rotRes = await request(server)
      .patch(`/api/v1/organizations/${orgId}/integrations/${whId}/secret`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ secret: rotatedSecret })
      .expect(200);
    expect(rotRes.body.data.config.secret).toBe('***');

    const dispatchRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/integrations/dispatch`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        event: 'scan.completed',
        severity: 'critical',
        title: 'Critical Vulnerability Found',
        message: 'Reentrancy detected in Vault.withdraw()',
        deliveryId: 'task12-deliv-1',
      })
      .expect(201);

    const whResult = dispatchRes.body.data.results.find((r: { type: string }) => r.type === 'webhook');
    const slackResult = dispatchRes.body.data.results.find((r: { type: string }) => r.type === 'slack');
    expect(whResult.delivered).toBe(true);
    expect(whResult.statusCode).toBe(200);
    expect(slackResult.delivered).toBe(false);
    expect(slackResult.statusCode).toBe(400);
    expect(slackResult.attempts).toBe(1); // 4xx not retried
    expect(slackResult.responseSnippet).toBe('invalid_payload');

    // Verify HMAC signature uses rotatedSecret and fails against initialSecret
    const hookReq = received.find((r) => r.path === '/hook')!;
    const sigHeader = String(hookReq.headers['x-chainrelease-signature']);
    expect(verifyWebhookSignature(hookReq.body, rotatedSecret, sigHeader)).toBe(true);
    expect(verifyWebhookSignature(hookReq.body, initialSecret, sigHeader)).toBe(false);
    expect(hookReq.headers['x-chainrelease-timestamp']).toBeTruthy();

    // 5. Direct delivery tests: retry recovery (503 x2 -> 200), timeout, and payload size limit
    const retryRes = await deliverExternalNotification({
      type: 'webhook',
      targetUrl: `http://127.0.0.1:${receiverPort}/flaky`,
      payload: {
        event: 'test.retry',
        organizationId: orgId,
        severity: 'high',
        title: 'Retry Test',
        message: 'Should succeed on attempt 3',
        timestamp: new Date().toISOString(),
      },
      maxAttempts: 3,
      retryDelayMs: 50,
      validationOptions: { nodeEnv: 'test', allowLocalhost: true },
    });
    expect(retryRes.delivered).toBe(true);
    expect(retryRes.attempts).toBe(3);
    expect(retryRes.responseSnippet).toBe('recovered-ok');

    const timeoutRes = await deliverExternalNotification({
      type: 'webhook',
      targetUrl: `http://127.0.0.1:${receiverPort}/slow`,
      payload: {
        event: 'test.timeout',
        organizationId: orgId,
        severity: 'low',
        title: 'Timeout Test',
        message: 'Should abort cleanly',
        timestamp: new Date().toISOString(),
      },
      timeoutMs: 250,
      maxAttempts: 1,
      validationOptions: { nodeEnv: 'test', allowLocalhost: true },
    });
    expect(timeoutRes.delivered).toBe(false);
    expect(timeoutRes.error).toMatch(/timed out/i);

    const oversizedRes = await deliverExternalNotification({
      type: 'webhook',
      targetUrl: `http://127.0.0.1:${receiverPort}/hook`,
      payload: {
        event: 'test.oversize',
        organizationId: orgId,
        severity: 'info',
        title: 'Oversize',
        message: 'A'.repeat(2000),
        timestamp: new Date().toISOString(),
      },
      maxPayloadBytes: 512,
      validationOptions: { nodeEnv: 'test', allowLocalhost: true },
    });
    expect(oversizedRes.delivered).toBe(false);
    expect(oversizedRes.attempts).toBe(0);
    expect(oversizedRes.error).toMatch(/exceeds maximum allowed limit/i);

    // 6. Delivery history endpoint returns both delivered and failed records with zero secrets
    const historyRes = await request(server)
      .get(`/api/v1/organizations/${orgId}/integrations/deliveries`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);
    expect(historyRes.body.data.length).toBeGreaterThanOrEqual(2);
    expect(historyRes.body.data.some((d: { status: string }) => d.status === 'delivered')).toBe(true);
    expect(
      historyRes.body.data.some(
        (d: { status: string; responseSnippet: string }) =>
          d.status === 'failed' && d.responseSnippet === 'invalid_payload',
      ),
    ).toBe(true);
    expect(JSON.stringify(historyRes.body.data)).not.toContain(rotatedSecret);
    expect(JSON.stringify(historyRes.body.data)).not.toContain(initialSecret);
  }, 45_000);

  it('generates fail-closed GitHub Actions YAML and evaluates CI security severity thresholds & failed scans', async () => {
    const server = app.getHttpServer();

    // 1. Check generated GitHub Actions YAML
    const yamlRes = await request(server)
      .get(`/api/v1/organizations/${orgId}/integrations/github-workflow?projectId=${projectId}&failOnSeverity=critical`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);
    const yaml = yamlRes.body.data.yaml as string;
    expect(yaml).not.toContain('|| true');
    expect(yaml).toContain('set -euo pipefail');
    expect(yaml).toContain('integrations/ci-gate');
    expect(yaml).toContain('CHAINRELEASE_FAIL_ON_SEVERITY: "critical"');
    expect(yaml).toContain('chainrelease-scan-report.json');

    // 2. Register & scan SAFE contract -> CI gate passes
    const safeContract = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        projectId,
        chainId: 31337,
        name: 'SafeCounter',
        address: '0x1111111111111111111111111111111111111111',
        version: '1.0.0',
        sourceCode: SAFE_CONTRACT_SRC,
      })
      .expect(201);
    const safeContractId = safeContract.body.data.contract.id as string;

    const safeScan = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts/${safeContractId}/scans`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({})
      .expect(202);
    const safeScanId = safeScan.body.data.id as string;

    for (let i = 0; i < 30; i += 1) {
      const s = await request(server)
        .get(`/api/v1/organizations/${orgId}/scans/${safeScanId}`)
        .set('Authorization', `Bearer ${ownerToken}`)
        .expect(200);
      if (s.body.data.status === 'completed' || s.body.data.status === 'failed') break;
      await new Promise((r) => setTimeout(r, 250));
    }

    const safeGate = await request(server)
      .post(`/api/v1/organizations/${orgId}/integrations/ci-gate`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ scanId: safeScanId, failOnSeverity: 'high' })
      .expect(201);
    expect(safeGate.body.data.passed).toBe(true);
    expect(safeGate.body.data.exitCode).toBe(0);

    // 3. Register & scan VULNERABLE contract -> CI gate FAILS on high/critical
    const vulnContract = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        projectId,
        chainId: 31337,
        name: 'VulnerableBank',
        address: '0x2222222222222222222222222222222222222222',
        version: '1.0.0',
        sourceCode: VULN_CONTRACT_SRC,
      })
      .expect(201);
    const vulnContractId = vulnContract.body.data.contract.id as string;

    const vulnScan = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts/${vulnContractId}/scans`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({})
      .expect(202);
    const vulnScanId = vulnScan.body.data.id as string;

    for (let i = 0; i < 30; i += 1) {
      const s = await request(server)
        .get(`/api/v1/organizations/${orgId}/scans/${vulnScanId}`)
        .set('Authorization', `Bearer ${ownerToken}`)
        .expect(200);
      if (s.body.data.status === 'completed' || s.body.data.status === 'failed') break;
      await new Promise((r) => setTimeout(r, 250));
    }

    const vulnGate = await request(server)
      .post(`/api/v1/organizations/${orgId}/integrations/ci-gate`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ scanId: vulnScanId, failOnSeverity: 'high' })
      .expect(201);
    expect(vulnGate.body.data.passed).toBe(false);
    expect(vulnGate.body.data.exitCode).toBe(1);
    expect(vulnGate.body.data.violations.length).toBeGreaterThan(0);

    // 4. Failed security scan MUST fail CI gate when failOnScanError=true
    const db = app.get(DRIZZLE_DB);
    await db
      .update(securityScans)
      .set({ status: 'failed', errorMessage: 'Slither binary crashed' })
      .where(eq(securityScans.id, safeScanId));

    const failedScanGate = await request(server)
      .post(`/api/v1/organizations/${orgId}/integrations/ci-gate`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ scanId: safeScanId, failOnSeverity: 'critical', failOnScanError: true })
      .expect(201);
    expect(failedScanGate.body.data.passed).toBe(false);
    expect(failedScanGate.body.data.exitCode).toBe(1);
    expect(failedScanGate.body.data.violations[0]).toMatch(/Security scan failed/i);
  }, 60_000);
});
