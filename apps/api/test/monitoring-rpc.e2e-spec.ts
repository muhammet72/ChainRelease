import 'reflect-metadata';
import http from 'node:http';
import { createRequire } from 'node:module';
import { INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import {
  OWNERSHIP_TRANSFERRED_EVENT,
  ROLE_GRANTED_EVENT,
  UPGRADED_EVENT,
} from '@chainrelease/blockchain';
import { resetEnvCache } from '@chainrelease/config';
import { eq } from 'drizzle-orm';
import request from 'supertest';
import { encodeEventTopics } from 'viem';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AppModule } from '../dist/app.module';
import { ApiExceptionFilter } from '../dist/common/envelope';

const cjsRequire = createRequire(import.meta.url);
const { AuthService } = cjsRequire('../dist/auth/auth.module.js');
const { chains } = cjsRequire('../dist/db/index.js');

const VAULT_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VaultV1 {
    address public owner;
    constructor() { owner = msg.sender; }
}`;

const padTopic = (addr: string) =>
  `0x${addr.toLowerCase().replace(/^0x/, '').padStart(64, '0')}`;

describe('Real EVM eth_getLogs Event Monitoring', () => {
  let app: INestApplication;
  let ownerToken: string;
  let orgId: string;
  let contractId: string;
  let rpcServer: http.Server;
  let rpcPort: number;
  let currentBlockHex = '0x64'; // block 100
  let failNextGetLogs = false;
  let getLogsCallCount = 0;
  let servedLogs: Array<Record<string, unknown>> = [];

  beforeAll(async () => {
    process.env.DATABASE_URL = 'memory://';
    process.env.USE_EXTERNAL_WORKER = 'false';
    resetEnvCache();

    rpcServer = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const parsed = JSON.parse(body || '{}') as { id?: number; method?: string };
        if (parsed.method === 'eth_getLogs') {
          getLogsCallCount += 1;
          if (failNextGetLogs) {
            failNextGetLogs = false;
            res.writeHead(429, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: { code: 429, message: 'Rate limited' } }));
            return;
          }
        }
        const result =
          parsed.method === 'eth_blockNumber'
            ? currentBlockHex
            : parsed.method === 'eth_getLogs'
              ? servedLogs
              : null;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: parsed.id ?? 1, result }));
      });
    });
    await new Promise<void>((resolve) => rpcServer.listen(0, '127.0.0.1', resolve));
    rpcPort = (rpcServer.address() as { port: number }).port;

    app = await NestFactory.create(AppModule, { logger: ['error'] });
    app.setGlobalPrefix('api/v1');
    app.useGlobalFilters(new ApiExceptionFilter());
    await app.init();

    const db = (app.get(AuthService) as { db: { update: Function } }).db;
    await db
      .update(chains)
      .set({ rpcUrl: `http://127.0.0.1:${rpcPort}` })
      .where(eq(chains.chainId, 31337));

    const server = app.getHttpServer();
    const regRes = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'mon-owner@chainrelease.io',
        password: 'StrongPassword123!',
        fullName: 'Monitoring Owner',
        organizationName: 'Monitoring Org',
      })
      .expect(201);
    ownerToken = regRes.body.data.accessToken as string;
    orgId = regRes.body.data.organization.id as string;

    const projRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/projects`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ name: 'Monitoring Project', defaultChainId: 31337 })
      .expect(201);

    const contractRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        projectId: projRes.body.data.id,
        chainId: 31337,
        name: 'VaultV1',
        address: '0x4000000000000000000000000000000000000001',
        version: '1.0.0',
        sourceCode: VAULT_SRC,
      })
      .expect(201);
    contractId = contractRes.body.data.contract.id as string;
  }, 60_000);

  afterAll(async () => {
    if (app) await app.close();
    if (rpcServer) await new Promise<void>((resolve) => rpcServer.close(() => resolve()));
  });

  it('reads eth_getLogs, filters by enabled rules, retries on 429, deduplicates, advances lastCheckedBlock, and creates notifications', async () => {
    const server = app.getHttpServer();

    const upgradedTopic0 = encodeEventTopics({ abi: [UPGRADED_EVENT], eventName: 'Upgraded' })[0];
    const ownerTopic0 = encodeEventTopics({
      abi: [OWNERSHIP_TRANSFERRED_EVENT],
      eventName: 'OwnershipTransferred',
    })[0];
    const roleTopic0 = encodeEventTopics({ abi: [ROLE_GRANTED_EVENT], eventName: 'RoleGranted' })[0];

    // Create rule ONLY for proxy_upgrade and ownership_transfer (role_change is NOT enabled!)
    const proxyRuleRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/monitoring/rules`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ contractId, ruleType: 'proxy_upgrade', name: 'Proxy Upgrade Rule' })
      .expect(201);
    const proxyRuleId = proxyRuleRes.body.data.id as string;

    await request(server)
      .post(`/api/v1/organizations/${orgId}/monitoring/rules`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ contractId, ruleType: 'ownership_transfer', name: 'Owner Transfer Rule' })
      .expect(201);

    servedLogs = [
      {
        address: '0x4000000000000000000000000000000000000001',
        topics: [upgradedTopic0, padTopic('0x5000000000000000000000000000000000000099')],
        data: '0x',
        blockNumber: '0x60',
        transactionHash: '0x' + '11'.repeat(32),
        transactionIndex: '0x0',
        blockHash: '0x' + 'aa'.repeat(32),
        logIndex: '0x0',
        removed: false,
      },
      {
        address: '0x4000000000000000000000000000000000000001',
        topics: [
          ownerTopic0,
          padTopic('0x1000000000000000000000000000000000000001'),
          padTopic('0x2000000000000000000000000000000000000002'),
        ],
        data: '0x',
        blockNumber: '0x61',
        transactionHash: '0x' + '22'.repeat(32),
        transactionIndex: '0x0',
        blockHash: '0x' + 'bb'.repeat(32),
        logIndex: '0x1',
        removed: false,
      },
      {
        // role_change log should be filtered out because no role_change rule is enabled
        address: '0x4000000000000000000000000000000000000001',
        topics: [
          roleTopic0,
          '0x' + 'ff'.repeat(32),
          padTopic('0x3000000000000000000000000000000000000003'),
          padTopic('0x1000000000000000000000000000000000000001'),
        ],
        data: '0x',
        blockNumber: '0x62',
        transactionHash: '0x' + '33'.repeat(32),
        transactionIndex: '0x0',
        blockHash: '0x' + 'cc'.repeat(32),
        logIndex: '0x2',
        removed: false,
      },
    ];

    // Trigger transient 429 on first eth_getLogs call -> retry succeeds, and maxBlockRange=50 chunks blocks
    failNextGetLogs = true;
    const poll1 = await request(server)
      .post(`/api/v1/organizations/${orgId}/monitoring/poll`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ contractId, maxBlockRange: 50 })
      .expect(201);

    expect(getLogsCallCount).toBeGreaterThanOrEqual(3); // 1 failed 429 + chunked retries
    expect(poll1.body.data.events).toHaveLength(2);
    expect(poll1.body.data.events.map((e: { eventType: string }) => e.eventType)).toEqual([
      'proxy_upgrade',
      'ownership_transfer',
    ]);

    // Check notifications created for critical/high events
    const notifsRes = await request(server)
      .get(`/api/v1/organizations/${orgId}/notifications`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);
    expect(notifsRes.body.data.some((n: { severity: string }) => n.severity === 'critical')).toBe(
      true,
    );

    // Check lastCheckedBlock advanced to 100 (0x64)
    const rulesRes = await request(server)
      .get(`/api/v1/organizations/${orgId}/monitoring/rules`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);
    expect(rulesRes.body.data[0].lastCheckedBlock).toBe(100);

    // Re-poll same logs -> deduplicated!
    const poll2 = await request(server)
      .post(`/api/v1/organizations/${orgId}/monitoring/poll`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ contractId })
      .expect(201);
    expect(poll2.body.data.events).toHaveLength(0);
    expect(poll2.body.data.deduplicated).toBe(true);

    // Disable proxy_upgrade rule and serve a new proxy_upgrade event -> ignored!
    await request(server)
      .patch(`/api/v1/organizations/${orgId}/monitoring/rules/${proxyRuleId}`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ isEnabled: false })
      .expect(200);

    currentBlockHex = '0x6e'; // block 110
    servedLogs = [
      {
        address: '0x4000000000000000000000000000000000000001',
        topics: [upgradedTopic0, padTopic('0x6000000000000000000000000000000000000077')],
        data: '0x',
        blockNumber: '0x6a',
        transactionHash: '0x' + '44'.repeat(32),
        transactionIndex: '0x0',
        blockHash: '0x' + 'dd'.repeat(32),
        logIndex: '0x0',
        removed: false,
      },
    ];

    const poll3 = await request(server)
      .post(`/api/v1/organizations/${orgId}/monitoring/poll`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ contractId })
      .expect(201);
    expect(poll3.body.data.events).toHaveLength(0);
  });
});
