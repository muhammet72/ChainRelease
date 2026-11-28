import 'reflect-metadata';
import { spawn, type ChildProcess } from 'node:child_process';
import net from 'node:net';
import { createRequire } from 'node:module';
import type { INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { compileSolidityWithManager } from '@chainrelease/blockchain';
import { eq } from 'drizzle-orm';
import request from 'supertest';
import {
  createPublicClient,
  createWalletClient,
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
const { chains, contracts } = cjsRequire('../dist/db/schema.js');
const { resetEnvCache } = cjsRequire('@chainrelease/config');

const ANVIL_DEV_KEY =
  '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80' as Hex;

const PROXY_MONITOR_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract LiveMonitoredProxy {
    bytes32 private constant _IMPL_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    event Upgraded(address indexed implementation);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    constructor(address initialImpl) {
        assembly { sstore(_IMPL_SLOT, initialImpl) }
    }
    function upgradeWithEvent(address newImpl) external {
        assembly { sstore(_IMPL_SLOT, newImpl) }
        emit Upgraded(newImpl);
    }
    function silentSlotUpgrade(address newImpl) external {
        assembly { sstore(_IMPL_SLOT, newImpl) }
    }
    function transferOwnership(address newOwner) external {
        emit OwnershipTransferred(msg.sender, newOwner);
    }
}`;

async function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => resolve(typeof addr === 'object' && addr ? addr.port : 18550));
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

describe('Task 11 — Multi-Chain Real Anvil Monitoring, Proxy Slot Detection, RPC Recovery & History', () => {
  let anvil1: ChildProcess | null = null;
  let anvil2: ChildProcess | null = null;
  let rpcUrl1 = '';
  let rpcUrl2 = '';
  let app: INestApplication;
  let ownerToken = '';
  let orgId = '';
  let contract1Id = '';
  let contract2Id = '';
  let proxyAddr1: Address;
  let proxyAddr2: Address;
  let proxyAbi: Array<Record<string, unknown>> = [];
  const account = privateKeyToAccount(ANVIL_DEV_KEY);

  beforeAll(async () => {
    const [port1, port2] = await Promise.all([getFreePort(), getFreePort()]);
    rpcUrl1 = `http://127.0.0.1:${port1}`;
    rpcUrl2 = `http://127.0.0.1:${port2}`;

    anvil1 = spawn('anvil', ['--port', String(port1), '--chain-id', '31337', '--silent'], {
      stdio: 'ignore',
    });
    anvil2 = spawn('anvil', ['--port', String(port2), '--chain-id', '31338', '--silent'], {
      stdio: 'ignore',
    });
    await Promise.all([waitForRpc(rpcUrl1), waitForRpc(rpcUrl2)]);

    const compiled = await compileSolidityWithManager({
      sourceCode: PROXY_MONITOR_SRC,
      targetContractName: 'LiveMonitoredProxy',
      compilerVersion: '0.8.24',
    });
    proxyAbi = compiled.abi;

    const initialImpl = '0x1111111111111111111111111111111111111111';
    const ctorHex = initialImpl.slice(2).padStart(64, '0');
    const deployData = `${compiled.creationBytecode}${ctorHex}` as Hex;

    const deployTo = async (url: string, chainId: number): Promise<Address> => {
      const chainDef = { ...foundry, id: chainId };
      const wc = createWalletClient({ account, chain: chainDef, transport: viemHttp(url) });
      const pc = createPublicClient({ chain: chainDef, transport: viemHttp(url) });
      const h = await wc.sendTransaction({ data: deployData, chain: chainDef });
      const r = await pc.waitForTransactionReceipt({ hash: h });
      return r.contractAddress!;
    };

    proxyAddr1 = await deployTo(rpcUrl1, 31337);
    proxyAddr2 = await deployTo(rpcUrl2, 31338);

    process.env.DATABASE_URL = 'memory://';
    process.env.REDIS_URL = '';
    process.env.USE_EXTERNAL_WORKER = 'false';
    process.env.NODE_ENV = 'test';
    resetEnvCache();

    app = await NestFactory.create(AppModule, { logger: false });
    app.setGlobalPrefix('api/v1');
    app.useGlobalFilters(new ApiExceptionFilter());
    await app.init();

    const db = app.get(DRIZZLE_DB);
    await db.update(chains).set({ rpcUrl: rpcUrl1 }).where(eq(chains.chainId, 31337));
    await db.insert(chains).values({
      chainId: 31338,
      name: 'Anvil Secondary Chain',
      shortName: 'anvil2',
      rpcUrl: rpcUrl2,
      isTestnet: true,
      isActive: true,
    });

    const server = app.getHttpServer();
    const reg = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'multi-mon@chainrelease.dev',
        password: 'StrongPassword123!',
        fullName: 'Multi Monitor',
        organizationName: 'Multi Mon Org',
      })
      .expect(201);
    ownerToken = reg.body.data.accessToken;
    orgId = reg.body.data.organization.id;

    const proj = await request(server)
      .post(`/api/v1/organizations/${orgId}/projects`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ name: 'Multi-Chain Vaults', defaultChainId: 31337 })
      .expect(201);

    const c1 = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        projectId: proj.body.data.id,
        chainId: 31337,
        name: 'LiveMonitoredProxy',
        address: proxyAddr1,
        version: '1.0.0',
        sourceCode: PROXY_MONITOR_SRC,
      })
      .expect(201);
    contract1Id = c1.body.data.contract.id;

    // Mark contract 1 as proxy with initial implementation for slot-change detection
    await db
      .update(contracts)
      .set({ isProxy: true, implementationAddress: initialImpl })
      .where(eq(contracts.id, contract1Id));

    const c2 = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        projectId: proj.body.data.id,
        chainId: 31338,
        name: 'LiveMonitoredProxy',
        address: proxyAddr2,
        version: '1.0.0',
        sourceCode: PROXY_MONITOR_SRC,
      })
      .expect(201);
    contract2Id = c2.body.data.contract.id;
  }, 60_000);

  afterAll(async () => {
    if (app) await app.close();
    if (anvil1) anvil1.kill('SIGKILL');
    if (anvil2) anvil2.kill('SIGKILL');
  });

  it('monitors multiple contracts across two live EVM chains, detects silent proxy slot changes, recovers from RPC outages, deduplicates, and serves history/alerts', async () => {
    const server = app.getHttpServer();
    const db = app.get(DRIZZLE_DB);

    // Create monitoring rules on both chains
    await request(server)
      .post(`/api/v1/organizations/${orgId}/monitoring/rules`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ contractId: contract1Id, ruleType: 'proxy_upgrade', name: 'Chain 1 Proxy Rule' })
      .expect(201);

    await request(server)
      .post(`/api/v1/organizations/${orgId}/monitoring/rules`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ contractId: contract2Id, ruleType: 'ownership_transfer', name: 'Chain 2 Owner Rule' })
      .expect(201);

    // Emit real transactions on Chain 1 (Upgraded) and Chain 2 (OwnershipTransferred)
    const chain1Def = { ...foundry, id: 31337 };
    const chain2Def = { ...foundry, id: 31338 };
    const wc1 = createWalletClient({ account, chain: chain1Def, transport: viemHttp(rpcUrl1) });
    const pc1 = createPublicClient({ chain: chain1Def, transport: viemHttp(rpcUrl1) });
    const wc2 = createWalletClient({ account, chain: chain2Def, transport: viemHttp(rpcUrl2) });
    const pc2 = createPublicClient({ chain: chain2Def, transport: viemHttp(rpcUrl2) });

    const implV2 = '0x2222222222222222222222222222222222222222' as Address;
    const tx1 = await wc1.writeContract({
      address: proxyAddr1,
      abi: proxyAbi,
      functionName: 'upgradeWithEvent',
      args: [implV2],
      chain: chain1Def,
    });
    await pc1.waitForTransactionReceipt({ hash: tx1 });

    const tx2 = await wc2.writeContract({
      address: proxyAddr2,
      abi: proxyAbi,
      functionName: 'transferOwnership',
      args: ['0x3333333333333333333333333333333333333333'],
      chain: chain2Def,
    });
    await pc2.waitForTransactionReceipt({ hash: tx2 });

    // Poll across BOTH chains simultaneously
    const poll1 = await request(server)
      .post(`/api/v1/organizations/${orgId}/monitoring/poll`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({})
      .expect(201);

    expect(poll1.body.data.polledContracts).toBe(2);
    expect(poll1.body.data.events).toHaveLength(2);
    expect(poll1.body.data.events.some((e: { txHash: string; chainId: number }) => e.txHash === tx1 && e.chainId === 31337)).toBe(true);
    expect(poll1.body.data.events.some((e: { txHash: string; chainId: number }) => e.txHash === tx2 && e.chainId === 31338)).toBe(true);

    // Re-poll -> deduplicated, zero new events
    const pollDup = await request(server)
      .post(`/api/v1/organizations/${orgId}/monitoring/poll`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({})
      .expect(201);
    expect(pollDup.body.data.events).toHaveLength(0);
    expect(pollDup.body.data.deduplicated).toBe(true);

    // Trigger silent proxy implementation slot upgrade (NO Upgraded event emitted!)
    const implV3 = '0x4444444444444444444444444444444444444444' as Address;
    const txSilent = await wc1.writeContract({
      address: proxyAddr1,
      abi: proxyAbi,
      functionName: 'silentSlotUpgrade',
      args: [implV3],
      chain: chain1Def,
    });
    await pc1.waitForTransactionReceipt({ hash: txSilent });

    const pollSlot = await request(server)
      .post(`/api/v1/organizations/${orgId}/monitoring/poll`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ contractId: contract1Id })
      .expect(201);
    expect(
      pollSlot.body.data.events.some(
        (e: { eventType: string; title: string }) =>
          e.eventType === 'proxy_upgrade' && /slot changed/i.test(e.title),
      ),
    ).toBe(true);

    // Simulate RPC interruption on Chain 1 -> lastCheckedBlock preserved, lastError recorded
    const histBeforeOutage = await request(server)
      .get(`/api/v1/organizations/${orgId}/monitoring/history`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);
    const blockBeforeOutage = histBeforeOutage.body.data.rules.find(
      (r: { contractId: string }) => r.contractId === contract1Id,
    ).lastCheckedBlock;

    await db
      .update(chains)
      .set({ rpcUrl: 'http://127.0.0.1:1' })
      .where(eq(chains.chainId, 31337));

    const pollOutage = await request(server)
      .post(`/api/v1/organizations/${orgId}/monitoring/poll`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ contractId: contract1Id })
      .expect(201);
    expect(pollOutage.body.data.pollResults[0].rpcReachable).toBe(false);

    const histDuringOutage = await request(server)
      .get(`/api/v1/organizations/${orgId}/monitoring/history`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);
    const ruleDuringOutage = histDuringOutage.body.data.rules.find(
      (r: { contractId: string }) => r.contractId === contract1Id,
    );
    expect(ruleDuringOutage.lastCheckedBlock).toBe(blockBeforeOutage);
    expect(ruleDuringOutage.consecutiveFailures).toBe(1);
    expect(ruleDuringOutage.lastError).toBeTruthy();

    // Restore RPC & emit a new upgrade -> recovers cleanly from lastCheckedBlock
    await db.update(chains).set({ rpcUrl: rpcUrl1 }).where(eq(chains.chainId, 31337));
    const implV4 = '0x9999999999999999999999999999999999999999' as Address;
    const txRecover = await wc1.writeContract({
      address: proxyAddr1,
      abi: proxyAbi,
      functionName: 'upgradeWithEvent',
      args: [implV4],
      chain: chain1Def,
    });
    await pc1.waitForTransactionReceipt({ hash: txRecover });

    const pollRecover = await request(server)
      .post(`/api/v1/organizations/${orgId}/monitoring/poll`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ contractId: contract1Id })
      .expect(201);
    expect(pollRecover.body.data.pollResults[0].rpcReachable).toBe(true);
    expect(pollRecover.body.data.events.some((e: { txHash: string }) => e.txHash === txRecover)).toBe(true);

    // Check alerts & history endpoints
    const alertsRes = await request(server)
      .get(`/api/v1/organizations/${orgId}/monitoring/alerts`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);
    expect(alertsRes.body.data.length).toBeGreaterThanOrEqual(3);

    const histAfterRecover = await request(server)
      .get(`/api/v1/organizations/${orgId}/monitoring/history`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(200);
    const ruleRecovered = histAfterRecover.body.data.rules.find(
      (r: { contractId: string }) => r.contractId === contract1Id,
    );
    expect(ruleRecovered.consecutiveFailures).toBe(0);
    expect(ruleRecovered.lastError).toBeNull();
    expect(ruleRecovered.lastBlockHash).toMatch(/^0x[a-f0-9]{64}$/);
  }, 90_000);
});
