import 'reflect-metadata';
import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { createRequire } from 'node:module';
import type { INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import {
  checkRegistrySignerAuthorization,
  registerReleaseOnRegistry,
} from '@chainrelease/blockchain';
import { eq } from 'drizzle-orm';
import request from 'supertest';
import {
  createPublicClient,
  createWalletClient,
  encodeAbiParameters,
  http as viemHttp,
  type Address,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { foundry } from 'viem/chains';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const cjsRequire = createRequire(import.meta.url);
const { AppModule } = cjsRequire('../dist/app.module.js');
const { ApiExceptionFilter } = cjsRequire('../dist/common/envelope.js');
const { DRIZZLE_DB } = cjsRequire('../dist/database/database.constants.js');
const { chains, releases } = cjsRequire('../dist/db/schema.js');
const { resetEnvCache } = cjsRequire('@chainrelease/config');

// Standard Anvil dev accounts #0 (admin/signer) and #1 (unauthorized outsider)
const ANVIL_ADMIN_KEY =
  '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80' as Hex;
const ANVIL_OUTSIDER_KEY =
  '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d' as Hex;

const CONTRACT_V1_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract GovernanceVault {
    address public owner;
    uint256 public cap;
    constructor() { owner = msg.sender; cap = 100; }
}`;

async function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => resolve(typeof addr === 'object' && addr ? addr.port : 18548));
    });
    srv.on('error', reject);
  });
}

async function waitForRpc(rpcUrl: string, timeoutMs = 15_000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(rpcUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
      });
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Anvil RPC did not become ready at ${rpcUrl}`);
}

describe('Task 10 — Release Governance, Manifest Integrity & Real On-Chain Attestation (Anvil EVM)', () => {
  let anvilProc: ChildProcess | null = null;
  let rpcUrl = '';
  let registryAddress: Address;
  let app: INestApplication;
  let ownerToken = '';
  let devToken = '';
  let rev1Token = '';
  let rev2Token = '';
  let orgId = '';
  let projectOnchainId = '';
  let contractId = '';
  let contractOnchainId = '';
  let v1Id = '';

  beforeAll(async () => {
    // 1. Start real local Anvil EVM chain
    const port = await getFreePort();
    rpcUrl = `http://127.0.0.1:${port}`;
    anvilProc = spawn('anvil', ['--port', String(port), '--chain-id', '31337', '--silent'], {
      stdio: 'ignore',
    });
    await waitForRpc(rpcUrl);

    // 2. Deploy real ReleaseRegistry.sol from Hardhat compiled artifact
    const artifactPath = path.resolve(
      process.cwd(),
      '../../contracts/artifacts/contracts/ReleaseRegistry.sol/ReleaseRegistry.json',
    );
    const artifact = JSON.parse(fs.readFileSync(artifactPath, 'utf8')) as {
      bytecode: Hex;
    };
    const adminAccount = privateKeyToAccount(ANVIL_ADMIN_KEY);
    const walletClient = createWalletClient({
      account: adminAccount,
      chain: foundry,
      transport: viemHttp(rpcUrl),
    });
    const publicClient = createPublicClient({
      chain: foundry,
      transport: viemHttp(rpcUrl),
    });

    const constructorArgs = encodeAbiParameters([{ type: 'address' }], [adminAccount.address]);
    const deployTx = await walletClient.sendTransaction({
      data: `${artifact.bytecode}${constructorArgs.slice(2)}` as Hex,
      chain: foundry,
    });
    const deployReceipt = await publicClient.waitForTransactionReceipt({ hash: deployTx });
    registryAddress = deployReceipt.contractAddress!;

    // 3. Boot NestJS API against PGlite with live Anvil RPC & deployed ReleaseRegistry
    process.env.DATABASE_URL = 'memory://';
    process.env.REDIS_URL = '';
    process.env.USE_EXTERNAL_WORKER = 'false';
    process.env.NODE_ENV = 'test';
    process.env.DEFAULT_RPC_URL = rpcUrl;
    process.env.RELEASE_REGISTRY_ADDRESS = registryAddress;
    process.env.REGISTRY_SIGNER_PRIVATE_KEY = ANVIL_ADMIN_KEY;
    process.env.JWT_ACCESS_SECRET = 'test-access-secret-1234567890';
    process.env.JWT_REFRESH_SECRET = 'test-refresh-secret-1234567890';
    resetEnvCache();

    app = await NestFactory.create(AppModule, { logger: false });
    app.setGlobalPrefix('api/v1');
    app.useGlobalFilters(new ApiExceptionFilter());
    await app.init();

    // Point seeded local chain 31337 at the live Anvil RPC & deployed ReleaseRegistry
    const db = app.get(DRIZZLE_DB);
    await db
      .update(chains)
      .set({ rpcUrl, registryAddress })
      .where(eq(chains.chainId, 31337));

    const server = app.getHttpServer();
    const regUser = async (email: string, fullName: string, orgName: string) => {
      const res = await request(server)
        .post('/api/v1/auth/register')
        .send({ email, password: 'StrongPassword123!', fullName, organizationName: orgName })
        .expect(201);
      return res.body.data;
    };

    const owner = await regUser('gov-owner@chainrelease.dev', 'Gov Owner', 'Gov Org');
    ownerToken = owner.accessToken;
    orgId = owner.organization.id;

    const dev = await regUser('gov-dev@chainrelease.dev', 'Gov Dev', 'Gov Dev Org');
    devToken = dev.accessToken;
    const rev1 = await regUser('gov-rev1@chainrelease.dev', 'Gov Rev1', 'Gov Rev1 Org');
    rev1Token = rev1.accessToken;
    const rev2 = await regUser('gov-rev2@chainrelease.dev', 'Gov Rev2', 'Gov Rev2 Org');
    rev2Token = rev2.accessToken;

    for (const [email, role] of [
      ['gov-dev@chainrelease.dev', 'developer'],
      ['gov-rev1@chainrelease.dev', 'reviewer'],
      ['gov-rev2@chainrelease.dev', 'reviewer'],
    ] as const) {
      await request(server)
        .post(`/api/v1/organizations/${orgId}/members`)
        .set('Authorization', `Bearer ${ownerToken}`)
        .send({ email, role })
        .expect(201);
    }

    const projRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/projects`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ name: 'Onchain Governance Project', defaultChainId: 31337 })
      .expect(201);
    projectOnchainId = projRes.body.data.onchainProjectId;

    const contractRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        projectId: projRes.body.data.id,
        chainId: 31337,
        name: 'GovernanceVault',
        address: '0x2222222222222222222222222222222222222222',
        version: '1.0.0',
        sourceCode: CONTRACT_V1_SRC,
        compilerVersion: '0.8.24',
      })
      .expect(201);
    contractId = contractRes.body.data.contract.id;
    contractOnchainId = contractRes.body.data.contract.onchainContractId;
    v1Id = contractRes.body.data.version.id;
  }, 60_000);

  afterAll(async () => {
    process.env.NODE_ENV = 'test';
    process.env.RELEASE_REGISTRY_ADDRESS = '';
    process.env.REGISTRY_SIGNER_PRIVATE_KEY = '';
    resetEnvCache();
    if (app) await app.close();
    if (anvilProc) {
      anvilProc.kill('SIGKILL');
      anvilProc = null;
    }
  });

  it('enforces approval security, detects manifest tampering, submits real EVM attestation & revocation, verifies receipts/events, and preserves history', async () => {
    const server = app.getHttpServer();

    // 1. Create release (draft) requiring 2 approvals (separation of duties)
    const relRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/releases`)
      .set('Authorization', `Bearer ${devToken}`)
      .send({ contractId, contractVersionId: v1Id, version: '1.0.0', requiredApprovals: 2 })
      .expect(201);
    const relId = relRes.body.data.id as string;

    // Draft approval must be rejected
    await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relId}/approve`)
      .set('Authorization', `Bearer ${rev1Token}`)
      .send({ decision: 'approved' })
      .expect(400);

    // Submit -> pending_approval
    await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relId}/submit`)
      .set('Authorization', `Bearer ${devToken}`)
      .expect(201);

    // Self-approval & unauthorized developer approval rejected
    await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relId}/approve`)
      .set('Authorization', `Bearer ${devToken}`)
      .send({ decision: 'approved' })
      .expect(403);

    // Two distinct authorized reviewers approve (separation of duties)
    await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relId}/approve`)
      .set('Authorization', `Bearer ${rev1Token}`)
      .send({ decision: 'approved', comment: 'Reviewer 1 OK' })
      .expect(201);

    const approvedRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relId}/approve`)
      .set('Authorization', `Bearer ${rev2Token}`)
      .send({ decision: 'approved', comment: 'Reviewer 2 OK' })
      .expect(201);
    expect(approvedRes.body.data.status).toBe('approved');
    expect(approvedRes.body.data.manifest.approvals).toHaveLength(2);

    // 2. Production simulation must be explicitly forbidden
    process.env.NODE_ENV = 'production';
    resetEnvCache();
    const prodSimRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relId}/register-onchain`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ simulateLocalIfUnavailable: true })
      .expect(400);
    expect(prodSimRes.body.error.code).toBe('SIMULATION_FORBIDDEN_IN_PRODUCTION');
    process.env.NODE_ENV = 'test';
    resetEnvCache();

    // 3. Real on-chain attestation via live Anvil ReleaseRegistry
    const attestRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relId}/register-onchain`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ rpcUrl, registryAddress })
      .expect(201);

    expect(attestRes.body.data.mode).toBe('live_rpc');
    expect(attestRes.body.data.isSimulated).toBe(false);
    expect(attestRes.body.data.eventVerified).toBe(true);
    expect(attestRes.body.data.blockNumber).toBeGreaterThan(0);
    expect(attestRes.body.data.txHash).toMatch(/^0x[a-f0-9]{64}$/);
    expect(attestRes.body.data.attestationStatus).toBe('VERIFIED_ONCHAIN');

    // Verify on-chain via live RPC
    const verify1 = await request(server)
      .get(`/api/v1/organizations/${orgId}/releases/${relId}/verify-onchain`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);
    expect(verify1.body.data.verified).toBe(true);
    expect(verify1.body.data.revoked).toBe(false);
    expect(verify1.body.data.source).toBe('live_rpc');
    expect(verify1.body.data.isSimulated).toBe(false);

    // 4. Invalid signer permissions on-chain check & revert
    const outsiderAccount = privateKeyToAccount(ANVIL_OUTSIDER_KEY);
    const signerCheck = await checkRegistrySignerAuthorization({
      rpcUrl,
      registryAddress,
      projectId: projectOnchainId as `0x${string}`,
      signerAddress: outsiderAccount.address,
    });
    expect(signerCheck.projectRegistered).toBe(true);
    expect(signerCheck.authorized).toBe(false);

    await expect(
      registerReleaseOnRegistry({
        rpcUrl,
        registryAddress,
        signerPrivateKey: ANVIL_OUTSIDER_KEY,
        projectId: projectOnchainId as `0x${string}`,
        contractId: contractOnchainId as `0x${string}`,
        version: '9.9.9',
        manifestHash: attestRes.body.data.release.manifestHash,
        bytecodeHash: attestRes.body.data.release.manifestHash,
        storageLayoutHash: attestRes.body.data.release.manifestHash,
        contractAddress: '0x2222222222222222222222222222222222222222',
        implementationAddress: '0x2222222222222222222222222222222222222222',
        chainId: 31337,
      }),
    ).rejects.toThrow();

    // 5. Real on-chain revocation + ReleaseRevoked event verification
    const revokeRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${relId}/revoke-onchain`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ reason: 'Critical post-release issue', rpcUrl, registryAddress })
      .expect(201);

    expect(revokeRes.body.data.eventVerified).toBe(true);
    expect(revokeRes.body.data.blockNumber).toBeGreaterThan(0);
    expect(revokeRes.body.data.release.status).toBe('revoked');

    const verifyAfterRevoke = await request(server)
      .get(`/api/v1/organizations/${orgId}/releases/${relId}/verify-onchain`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);
    expect(verifyAfterRevoke.body.data.verified).toBe(false);
    expect(verifyAfterRevoke.body.data.revoked).toBe(true);

    // 6. Release history preserved (revoked release + approvals intact)
    const histRes = await request(server)
      .get(`/api/v1/organizations/${orgId}/releases/${relId}/history`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);
    expect(histRes.body.data.total).toBe(1);
    expect(histRes.body.data.releases[0].status).toBe('revoked');
    expect(histRes.body.data.releases[0].approvals).toHaveLength(2);

    // 7. Manifest hash tampering detection on a second release
    const rel2Res = await request(server)
      .post(`/api/v1/organizations/${orgId}/releases`)
      .set('Authorization', `Bearer ${devToken}`)
      .send({ contractId, contractVersionId: v1Id, version: '1.0.1', requiredApprovals: 1 })
      .expect(201);
    const rel2Id = rel2Res.body.data.id as string;

    await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${rel2Id}/submit`)
      .set('Authorization', `Bearer ${devToken}`)
      .expect(201);

    // Tamper with stored manifest in DB without updating manifestHash
    const db = app.get(DRIZZLE_DB);
    const tamperedManifest = {
      ...(rel2Res.body.data.manifest as Record<string, unknown>),
      version: '9.9.9-tampered',
    };
    await db
      .update(releases)
      .set({ manifest: tamperedManifest })
      .where(eq(releases.id, rel2Id));

    const tamperApprove = await request(server)
      .post(`/api/v1/organizations/${orgId}/releases/${rel2Id}/approve`)
      .set('Authorization', `Bearer ${rev1Token}`)
      .send({ decision: 'approved' })
      .expect(400);
    expect(tamperApprove.body.error.code).toBe('MANIFEST_HASH_MISMATCH');
  }, 90_000);
});
