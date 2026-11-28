import 'reflect-metadata';
import { createRequire } from 'node:module';
import { INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { AppModule } from '../dist/app.module';
import { ApiExceptionFilter } from '../dist/common/envelope';

const cjsRequire = createRequire(import.meta.url);
const { resetEnvCache } = cjsRequire('@chainrelease/config');
const { QueueService } = cjsRequire('../dist/queue/queue.module.js');

const VULNERABLE_SRC = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
contract VulnerableVault {
    address public owner;
    mapping(address => uint256) public balances;
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "Insufficient");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "Fail");
        balances[msg.sender] -= amount;
    }
}`;

describe('QueueService & External Worker Producer Integration', () => {
  let app: INestApplication;
  let ownerToken: string;
  let orgId: string;
  let contractId: string;

  beforeAll(async () => {
    process.env.DATABASE_URL = 'memory://';
    process.env.USE_EXTERNAL_WORKER = 'false';
    resetEnvCache();

    app = await NestFactory.create(AppModule, { logger: ['error'] });
    app.setGlobalPrefix('api/v1');
    app.useGlobalFilters(new ApiExceptionFilter());
    await app.init();

    const server = app.getHttpServer();
    const regRes = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'queue-owner@chainrelease.io',
        password: 'StrongPassword123!',
        fullName: 'Queue Owner',
        organizationName: 'Queue Org',
      })
      .expect(201);
    ownerToken = regRes.body.data.accessToken as string;
    orgId = regRes.body.data.organization.id as string;

    const projRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/projects`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ name: 'Queue Test Project', defaultChainId: 31337 })
      .expect(201);

    const contractRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        projectId: projRes.body.data.id,
        chainId: 31337,
        name: 'VulnerableVault',
        address: '0x1000000000000000000000000000000000000001',
        version: '1.0.0',
        sourceCode: VULNERABLE_SRC,
      })
      .expect(201);
    contractId = contractRes.body.data.contract.id as string;
  }, 60_000);

  afterAll(async () => {
    process.env.USE_EXTERNAL_WORKER = 'false';
    resetEnvCache();
    if (app) {
      await app.close();
    }
  });

  it('completes scan and creates notification in fallback mode, and handles duplicate execution idempotently', async () => {
    const server = app.getHttpServer();
    const scanRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts/${contractId}/scans`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({})
      .expect(202);
    const scanId = scanRes.body.data.id as string;

    let completedScan: { status: string; summary: { critical: number; high: number } } | null = null;
    for (let i = 0; i < 30; i += 1) {
      const poll = await request(server)
        .get(`/api/v1/organizations/${orgId}/scans/${scanId}`)
        .set('Authorization', `Bearer ${ownerToken}`)
        .expect(200);
      if (poll.body.data.status === 'completed') {
        completedScan = poll.body.data;
        break;
      }
      await new Promise((r) => setTimeout(r, 100));
    }

    expect(completedScan?.status).toBe('completed');
    expect((completedScan?.summary.critical ?? 0) + (completedScan?.summary.high ?? 0)).toBeGreaterThan(0);

    const notifsRes = await request(server)
      .get(`/api/v1/organizations/${orgId}/notifications`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);
    const scanNotifs = notifsRes.body.data.filter(
      (n: { resourceType: string; resourceId: string }) =>
        n.resourceType === 'security_scan' && n.resourceId === scanId,
    );
    expect(scanNotifs).toHaveLength(1);

    // Re-running processor for same scanId must be idempotent
    const queueService = app.get(QueueService);
    await queueService.processSecurityScanJob({
      scanId,
      organizationId: orgId,
      contractId,
      contractVersionId: scanRes.body.data.contractVersionId,
    });

    const notifsAfter = await request(server)
      .get(`/api/v1/organizations/${orgId}/notifications`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);
    const scanNotifsAfter = notifsAfter.body.data.filter(
      (n: { resourceType: string; resourceId: string }) =>
        n.resourceType === 'security_scan' && n.resourceId === scanId,
    );
    expect(scanNotifsAfter).toHaveLength(1);
  });

  it('enqueues BullMQ job with retry/backoff/jobId when USE_EXTERNAL_WORKER=true and handles Redis unavailability with 503', async () => {
    const server = app.getHttpServer();
    const queueService = app.get(QueueService) as {
      redisConnected: boolean;
      scanQueue: { add: ReturnType<typeof vi.fn>; close: ReturnType<typeof vi.fn> } | null;
    };

    // 1. Simulate USE_EXTERNAL_WORKER=true with connected BullMQ queue
    process.env.USE_EXTERNAL_WORKER = 'true';
    resetEnvCache();
    const mockAdd = vi.fn().mockResolvedValue({ id: 'scan:mock' });
    queueService.redisConnected = true;
    queueService.scanQueue = { add: mockAdd, close: vi.fn().mockResolvedValue(undefined) };

    const enqueuedRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts/${contractId}/scans`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({})
      .expect(202);

    expect(mockAdd).toHaveBeenCalledTimes(1);
    const [jobName, jobPayload, jobOpts] = mockAdd.mock.calls[0];
    expect(jobName).toBe('run-scan');
    expect(jobPayload.scanId).toBe(enqueuedRes.body.data.id);
    expect(jobOpts.jobId).toBe(`scan:${enqueuedRes.body.data.id}`);
    expect(jobOpts.attempts).toBe(3);
    expect(jobOpts.backoff).toEqual({ type: 'exponential', delay: 1000 });

    // 2. Simulate Redis disconnection -> clean 503 QUEUE_UNAVAILABLE and scan marked failed
    queueService.redisConnected = false;
    queueService.scanQueue = null;

    const failedRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts/${contractId}/scans`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({})
      .expect(503);
    expect(failedRes.body.error.message).toMatch(/Redis.*unavailable/i);

    process.env.USE_EXTERNAL_WORKER = 'false';
    resetEnvCache();
  });
});
