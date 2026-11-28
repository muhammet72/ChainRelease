import 'reflect-metadata';
import http from 'node:http';
import { INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { compileSolidityContract, UPGRADED_EVENT } from '@chainrelease/blockchain';
import { encodeEventTopics, encodeAbiParameters } from 'viem';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AppModule } from '../dist/app.module';
import { ApiExceptionFilter } from '../dist/common/envelope';
import { resetEnvCache } from '@chainrelease/config';
import { eq } from 'drizzle-orm';

const VAULT_V1_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VaultV1 {
    address public owner;
    uint256 public totalDeposits;
    mapping(address => uint256) public balances;
    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }
    constructor() { owner = msg.sender; }
    function deposit() external payable {
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }
    function upgradeTo(address newImplementation) external onlyOwner {}
}`;

const VAULT_V2_SAFE_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VaultV1 {
    address public owner;
    uint256 public totalDeposits;
    mapping(address => uint256) public balances;
    uint256 public withdrawalFeeBps;
    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }
    constructor() { owner = msg.sender; }
    function deposit() external payable {
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }
    function setFee(uint256 fee) external onlyOwner { withdrawalFeeBps = fee; }
    function upgradeTo(address newImplementation) external onlyOwner {}
}`;

const VAULT_V2_COLLISION_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VaultV1 {
    uint256 public withdrawalFeeBps;
    address public owner;
    uint256 public totalDeposits;
    mapping(address => uint256) public balances;
    function setFee(uint256 fee) external { withdrawalFeeBps = fee; }
}`;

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
    function emergencyWithdraw(address payable to) external {
        require(tx.origin == owner, "Origin");
        (bool ok, ) = to.call{value: address(this).balance}("");
        require(ok);
    }
}`;

describe('ChainRelease End-to-End API & Worker Integration', () => {
  let app: INestApplication;

  beforeAll(async () => {
    process.env.DATABASE_URL = 'memory://';
    process.env.USE_EXTERNAL_WORKER = 'false';
    resetEnvCache();

    app = await NestFactory.create(AppModule, { logger: ['error'] });
    app.setGlobalPrefix('api/v1');
    app.useGlobalFilters(new ApiExceptionFilter());
    await app.init();
  });

  afterAll(async () => {
    if (app) {
      await app.close();
    }
  });

  it('executes complete lifecycle: Auth/RBAC -> Project -> Contract/Verify -> Async Scan -> Release Diff/Approve -> On-Chain -> Monitor/Notify -> API Key', async () => {
    const server = app.getHttpServer();

    // 1. Register Owner, Reviewer, and Outsider
    const ownerRes = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'owner@defiprotocol.io',
        password: 'StrongPassword123!',
        fullName: 'Alice Owner',
        organizationName: 'Aegis DeFi',
      })
      .expect(201);

    const ownerToken = ownerRes.body.data.accessToken as string;
    const ownerRefresh = ownerRes.body.data.refreshToken as string;
    const orgId = ownerRes.body.data.organization.id as string;

    const reviewerRes = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'reviewer@defiprotocol.io',
        password: 'StrongPassword123!',
        fullName: 'Bob Reviewer',
        organizationName: 'Reviewer Private Org',
      })
      .expect(201);
    const reviewerToken = reviewerRes.body.data.accessToken as string;

    // Organization isolation check: reviewer is not in Aegis DeFi yet -> 403
    await request(server)
      .get(`/api/v1/organizations/${orgId}`)
      .set('Authorization', `Bearer ${reviewerToken}`)
      .expect(403);

    // Refresh token rotation check
    const refreshRes = await request(server)
      .post('/api/v1/auth/refresh')
      .send({ refreshToken: ownerRefresh })
      .expect(201);
    expect(refreshRes.body.data.accessToken).toBeTruthy();

    // Add reviewer with 'reviewer' role
    await request(server)
      .post(`/api/v1/organizations/${orgId}/members`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ email: 'reviewer@defiprotocol.io', role: 'reviewer' })
      .expect(201);

    // 2. Create Project
    const projRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/projects`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        name: 'Core Treasury Vault',
        description: 'Multi-asset protocol treasury vault',
        defaultChainId: 31337,
      })
      .expect(201);
    const projectId = projRes.body.data.id as string;
    expect(projRes.body.data.onchainProjectId).toMatch(/^0x[a-f0-9]{64}$/);

    // 3. Register VaultV1 contract + verify runtime bytecode
    const compiledV1 = compileSolidityContract(VAULT_V1_SRC, 'VaultV1');
    const vaultAddress = '0x1000000000000000000000000000000000000001';
    const implV1Address = '0x2000000000000000000000000000000000000001';

    const regVaultRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        projectId,
        chainId: 31337,
        name: 'VaultV1',
        address: vaultAddress,
        version: '1.0.0',
        sourceCode: VAULT_V1_SRC,
        proxyAddress: vaultAddress,
        implementationAddress: implV1Address,
        deployedRuntimeBytecode: compiledV1.runtimeBytecode,
      })
      .expect(201);

    const vaultContractId = regVaultRes.body.data.contract.id as string;
    const vaultV1Id = regVaultRes.body.data.version.id as string;
    expect(regVaultRes.body.data.contract.isProxy).toBe(true);
    expect(regVaultRes.body.data.contract.verificationStatus).toBe('verified');

    // Verify endpoint check
    const verifyRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts/${vaultContractId}/verify`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ deployedBytecode: compiledV1.runtimeBytecode })
      .expect(201);
    expect(verifyRes.body.data.status).toBe('verified');

    // 4. Register VulnerableVault & execute async Security Analysis
    const vulnAddress = '0x1000000000000000000000000000000000000099';
    const regVulnRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        projectId,
        chainId: 31337,
        name: 'VulnerableVault',
        address: vulnAddress,
        version: '1.0.0',
        sourceCode: VULNERABLE_SRC,
      })
      .expect(201);
    const vulnContractId = regVulnRes.body.data.contract.id as string;

    const scanTriggerRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts/${vulnContractId}/scans`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({})
      .expect(202);
    const scanId = scanTriggerRes.body.data.id as string;
    expect(scanTriggerRes.body.data.status).toBe('queued');

    // Poll until async worker finishes the security analysis scan
    let scanResultRes = await request(server)
      .get(`/api/v1/organizations/${orgId}/scans/${scanId}`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);

    for (let attempt = 0; attempt < 40 && scanResultRes.body.data.status !== 'completed'; attempt += 1) {
      await new Promise((r) => setTimeout(r, 150));
      scanResultRes = await request(server)
        .get(`/api/v1/organizations/${orgId}/scans/${scanId}`)
        .set('Authorization', `Bearer ${ownerToken}`)
        .expect(200);
    }
    expect(scanResultRes.body.data.status).toBe('completed');
    expect(scanResultRes.body.data.verifiedFindings.length).toBeGreaterThan(0);
    expect(scanResultRes.body.data.heuristicFindings.length).toBeGreaterThan(0);
    expect(scanResultRes.body.data.disclaimer).toContain('Zero findings does not guarantee');

    // 5. Add VaultV2Compatible (1.1.0) and VaultV2Collision (2.0.0)
    const implV2Safe = '0x2000000000000000000000000000000000000002';
    const verSafeRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts/${vaultContractId}/versions`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        version: '1.1.0',
        sourceCode: VAULT_V2_SAFE_SRC,
        gitCommitHash: 'a1b2c3d4',
        implementationAddress: implV2Safe,
      })
      .expect(201);
    const vaultV2SafeId = verSafeRes.body.data.id as string;

    const verCollisionRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts/${vaultContractId}/versions`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        version: '2.0.0',
        sourceCode: VAULT_V2_COLLISION_SRC,
        gitCommitHash: 'badc0de',
        implementationAddress: '0x2000000000000000000000000000000000000003',
      })
      .expect(201);
    const vaultV2CollisionId = verCollisionRes.body.data.id as string;

    // 6. Create Release 1.0.0 -> 1.1.0 (safe) -> 2.0.0 (dangerous storage collision)
    const relV1Res = await request(server)
      .post(`/api/v1/organizations/${orgId}/releases`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        contractId: vaultContractId,
        contractVersionId: vaultV1Id,
        version: '1.0.0',
      })
      .expect(201);
    const relV1Id = relV1Res.body.data.id as string;

    const relV2SafeRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/releases`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        contractId: vaultContractId,
        contractVersionId: vaultV2SafeId,
        previousReleaseId: relV1Id,
        version: '1.1.0',
      })
      .expect(201);
    const relV2SafeId = relV2SafeRes.body.data.id as string;
    expect(relV2SafeRes.body.data.riskClassification).not.toBe('potentially_dangerous');

    const relV2CollisionRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/releases`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        contractId: vaultContractId,
        contractVersionId: vaultV2CollisionId,
        previousReleaseId: relV1Id,
        version: '2.0.0',
      })
      .expect(201);
    expect(relV2CollisionRes.body.data.riskClassification).toBe('potentially_dangerous');

    // 7. Submit & Approve Release 1.1.0 + Register On-Chain
    await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relV2SafeId}/submit`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(201);

    const approveRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relV2SafeId}/approve`)
      .set('Authorization', `Bearer ${reviewerToken}`)
      .send({ decision: 'approved', comment: 'Storage layout append verified' })
      .expect(201);
    expect(approveRes.body.data.status).toBe('approved');

    const regOnchainRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relV2SafeId}/register-onchain`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ simulateLocalIfUnavailable: true })
      .expect(201);
    expect(regOnchainRes.body.data.release.status).toBe('registered_onchain');

    const verifyOnchainRes = await request(server)
      .get(`/api/v1/organizations/${orgId}/releases/${relV2SafeId}/verify-onchain`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);
    expect(verifyOnchainRes.body.data.verified).toBe(false);
    expect(verifyOnchainRes.body.data.isSimulated).toBe(true);
    expect(verifyOnchainRes.body.data.simulatedRecordPresent).toBe(true);
    expect(verifyOnchainRes.body.data.verificationStatus).toBe('SIMULATED_LOCAL');

    // 8. Monitoring: Real eth_getLogs against local JSON-RPC server (Approved vs Unapproved Proxy Upgrade + Deduplication)
    const upgradedTopic0 = encodeEventTopics({ abi: [UPGRADED_EVENT], eventName: 'Upgraded' })[0];
    const padAddrTopic = (addr: string) => `0x${addr.toLowerCase().replace(/^0x/, '').padStart(64, '0')}`;
    const logsToServe = [
      {
        address: '0x2000000000000000000000000000000000000001',
        topics: [upgradedTopic0, padAddrTopic(implV2Safe)],
        data: encodeAbiParameters([], []),
        blockNumber: '0x4b0',
        transactionHash: '0x' + 'aa'.repeat(32),
        transactionIndex: '0x0',
        blockHash: '0x' + '11'.repeat(32),
        logIndex: '0x0',
        removed: false,
      },
      {
        address: '0x2000000000000000000000000000000000000001',
        topics: [upgradedTopic0, padAddrTopic('0x9999000000000000000000000000000000000088')],
        data: encodeAbiParameters([], []),
        blockNumber: '0x4b5',
        transactionHash: '0x' + 'bb'.repeat(32),
        transactionIndex: '0x0',
        blockHash: '0x' + '22'.repeat(32),
        logIndex: '0x1',
        removed: false,
      },
    ];

    const rpcServer = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const parsed = JSON.parse(body || '{}') as { id?: number; method?: string };
        const result =
          parsed.method === 'eth_blockNumber'
            ? '0x4b5'
            : parsed.method === 'eth_getLogs'
              ? logsToServe
              : null;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: parsed.id ?? 1, result }));
      });
    });
    await new Promise<void>((resolve) => rpcServer.listen(0, '127.0.0.1', resolve));
    const rpcPort = (rpcServer.address() as { port: number }).port;

    const { createRequire } = await import('node:module');
    const cjsReq = createRequire(import.meta.url);
    const { AuthService } = cjsReq('../dist/auth/auth.module.js');
    const { chains } = cjsReq('../dist/db/index.js');
    const db = (app.get(AuthService) as { db: { update: Function } }).db;
    await db
      .update(chains)
      .set({ rpcUrl: `http://127.0.0.1:${rpcPort}` })
      .where(eq(chains.chainId, 31337));

    try {
      await request(server)
        .post(`/api/v1/organizations/${orgId}/monitoring/rules`)
        .set('Authorization', `Bearer ${ownerToken}`)
        .send({
          contractId: vaultContractId,
          ruleType: 'proxy_upgrade',
          name: 'Vault Proxy Upgrade Watch',
        })
        .expect(201);

      const firstPoll = await request(server)
        .post(`/api/v1/organizations/${orgId}/monitoring/poll`)
        .set('Authorization', `Bearer ${ownerToken}`)
        .send({ contractId: vaultContractId })
        .expect(201);

      expect(firstPoll.body.data.events).toHaveLength(2);
      expect(firstPoll.body.data.events[0].isExpectedChange).toBe(true);
      expect(firstPoll.body.data.events[1].isExpectedChange).toBe(false);
      expect(firstPoll.body.data.events[1].severity).toBe('critical');

      // Duplicate event protection check on re-poll
      const dupPoll = await request(server)
        .post(`/api/v1/organizations/${orgId}/monitoring/poll`)
        .set('Authorization', `Bearer ${ownerToken}`)
        .send({ contractId: vaultContractId })
        .expect(201);
      expect(dupPoll.body.data.deduplicated).toBe(true);
    } finally {
      await new Promise<void>((resolve) => rpcServer.close(() => resolve()));
    }

    // Notifications check
    const notifsRes = await request(server)
      .get(`/api/v1/organizations/${orgId}/notifications`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);
    expect(notifsRes.body.data.some((n: { severity: string }) => n.severity === 'critical')).toBe(
      true,
    );

    // 9. API Key creation, X-API-Key authentication, rotation & audit logs
    const apiKeyRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/api-keys`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ name: 'GitHub Actions CI' })
      .expect(201);
    const keyId = apiKeyRes.body.data.id as string;
    const rawApiKey = apiKeyRes.body.data.secretKey as string;
    expect(rawApiKey.startsWith('cr_live_')).toBe(true);

    // Use X-API-Key to list projects
    await request(server)
      .get(`/api/v1/organizations/${orgId}/projects`)
      .set('X-API-Key', rawApiKey)
      .expect(200);

    // Rotate API Key
    const rotatedRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/api-keys/${keyId}/rotate`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(201);
    const rotatedKey = rotatedRes.body.data.secretKey as string;

    // Old key fails, new key works
    await request(server)
      .get(`/api/v1/organizations/${orgId}/projects`)
      .set('X-API-Key', rawApiKey)
      .expect(401);
    await request(server)
      .get(`/api/v1/organizations/${orgId}/projects`)
      .set('X-API-Key', rotatedKey)
      .expect(200);

    // Overview KPIs & Audit Logs
    const overviewRes = await request(server)
      .get(`/api/v1/organizations/${orgId}`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);
    expect(overviewRes.body.data.kpis.activeProjects).toBe(1);
    expect(overviewRes.body.data.kpis.monitoredContracts).toBe(2);
    expect(overviewRes.body.data.kpis.onchainReleases).toBe(1);

    const auditRes = await request(server)
      .get(`/api/v1/organizations/${orgId}/audit-logs`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);
    expect(auditRes.body.data.length).toBeGreaterThanOrEqual(8);
  }, 90_000);
});
