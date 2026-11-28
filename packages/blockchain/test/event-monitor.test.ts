import { spawn, type ChildProcess } from 'node:child_process';
import net from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  createPublicClient,
  createWalletClient,
  http as viemHttp,
  keccak256,
  toBytes,
  type Address,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { foundry } from 'viem/chains';
import { compileSolidityWithManager, fetchContractMonitoringLogs } from '../src/index';

const ANVIL_DEV_KEY =
  '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80' as Hex;

const MONITORED_VAULT_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract MonitoredVault {
    event Upgraded(address indexed implementation);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event RoleGranted(bytes32 indexed role, address indexed account, address indexed sender);
    event RoleRevoked(bytes32 indexed role, address indexed account, address indexed sender);
    event VaultPaused(address indexed pauser, uint256 reasonCode);

    function emitUpgrade(address impl) external {
        emit Upgraded(impl);
    }
    function emitOwnerTransfer(address prevOwner, address newOwner) external {
        emit OwnershipTransferred(prevOwner, newOwner);
    }
    function emitRoleGrant(bytes32 role, address account) external {
        emit RoleGranted(role, account, msg.sender);
    }
    function emitRoleRevoke(bytes32 role, address account) external {
        emit RoleRevoked(role, account, msg.sender);
    }
    function emitPause(uint256 reasonCode) external {
        emit VaultPaused(msg.sender, reasonCode);
    }
}`;

async function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => resolve(typeof addr === 'object' && addr ? addr.port : 18549));
    });
    srv.on('error', reject);
  });
}

async function rpcCall<T = unknown>(rpcUrl: string, method: string, params: unknown[] = []): Promise<T> {
  const res = await fetch(rpcUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  const json = (await res.json()) as { result: T; error?: { message: string } };
  if (json.error) throw new Error(json.error.message);
  return json.result;
}

async function waitForRpc(rpcUrl: string, timeoutMs = 15_000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      await rpcCall(rpcUrl, 'eth_chainId');
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 150));
    }
  }
  throw new Error(`Anvil RPC did not become ready at ${rpcUrl}`);
}

describe('Task 11 — Real EVM eth_getLogs Monitoring (Events, Confirmations, Reorgs, Custom Signatures)', () => {
  let anvilProc: ChildProcess | null = null;
  let rpcUrl = '';
  let vaultAddr: Address;
  let vaultAbi: Array<Record<string, unknown>> = [];
  const account = privateKeyToAccount(ANVIL_DEV_KEY);

  beforeAll(async () => {
    const port = await getFreePort();
    rpcUrl = `http://127.0.0.1:${port}`;
    anvilProc = spawn('anvil', ['--port', String(port), '--chain-id', '31337', '--silent'], {
      stdio: 'ignore',
    });
    await waitForRpc(rpcUrl);

    const compiled = await compileSolidityWithManager({
      sourceCode: MONITORED_VAULT_SRC,
      targetContractName: 'MonitoredVault',
      compilerVersion: '0.8.24',
    });
    vaultAbi = compiled.abi;

    const walletClient = createWalletClient({
      account,
      chain: foundry,
      transport: viemHttp(rpcUrl),
    });
    const publicClient = createPublicClient({
      chain: foundry,
      transport: viemHttp(rpcUrl),
    });

    const deployTx = await walletClient.sendTransaction({
      data: compiled.creationBytecode as Hex,
      chain: foundry,
    });
    const receipt = await publicClient.waitForTransactionReceipt({ hash: deployTx });
    vaultAddr = receipt.contractAddress!;
  }, 60_000);

  afterAll(() => {
    if (anvilProc) {
      anvilProc.kill('SIGKILL');
      anvilProc = null;
    }
  });

  it('decodes Upgraded, OwnershipTransferred, RoleGranted, RoleRevoked, and custom event signatures via live eth_getLogs', async () => {
    const walletClient = createWalletClient({
      account,
      chain: foundry,
      transport: viemHttp(rpcUrl),
    });
    const publicClient = createPublicClient({
      chain: foundry,
      transport: viemHttp(rpcUrl),
    });

    const roleHex = keccak256(toBytes('MINTER_ROLE'));
    const newImpl = '0x5555555555555555555555555555555555555555' as Address;
    const newOwner = '0x6666666666666666666666666666666666666666' as Address;

    const txs = [
      await walletClient.writeContract({ address: vaultAddr, abi: vaultAbi, functionName: 'emitUpgrade', args: [newImpl], chain: foundry }),
      await walletClient.writeContract({ address: vaultAddr, abi: vaultAbi, functionName: 'emitOwnerTransfer', args: [account.address, newOwner], chain: foundry }),
      await walletClient.writeContract({ address: vaultAddr, abi: vaultAbi, functionName: 'emitRoleGrant', args: [roleHex, newOwner], chain: foundry }),
      await walletClient.writeContract({ address: vaultAddr, abi: vaultAbi, functionName: 'emitRoleRevoke', args: [roleHex, newOwner], chain: foundry }),
      await walletClient.writeContract({ address: vaultAddr, abi: vaultAbi, functionName: 'emitPause', args: [42n], chain: foundry }),
    ];
    for (const h of txs) {
      await publicClient.waitForTransactionReceipt({ hash: h });
    }

    const res = await fetchContractMonitoringLogs({
      rpcUrl,
      contractAddress: vaultAddr,
      lastCheckedBlock: 0,
      customEventSignatures: ['event VaultPaused(address indexed pauser, uint256 reasonCode)'],
    });

    const names = res.events.map((e) => e.eventName);
    expect(names).toEqual([
      'Upgraded',
      'OwnershipTransferred',
      'RoleGranted',
      'RoleRevoked',
      'VaultPaused',
    ]);
    expect(res.events[0].newImplementation?.toLowerCase()).toBe(newImpl.toLowerCase());
    expect(res.events[1].newOwner?.toLowerCase()).toBe(newOwner.toLowerCase());
    expect(res.events[2].roleHex).toBe(roleHex);
    expect(res.events[4].ruleType).toBe('contract_event');
    expect(res.events[4].customArgs?.reasonCode).toBe('42');
    expect(res.toBlockHash).toMatch(/^0x[a-f0-9]{64}$/);
  }, 30_000);

  it('enforces block confirmations and detects chain reorganizations via block hash mismatch', async () => {
    const walletClient = createWalletClient({
      account,
      chain: foundry,
      transport: viemHttp(rpcUrl),
    });
    const publicClient = createPublicClient({
      chain: foundry,
      transport: viemHttp(rpcUrl),
    });

    // Baseline poll
    const baseline = await fetchContractMonitoringLogs({
      rpcUrl,
      contractAddress: vaultAddr,
      lastCheckedBlock: 0,
    });
    const baseBlock = baseline.toBlock;

    // Take Anvil EVM snapshot before mining a new event (for reorg simulation)
    const snapshotId = await rpcCall<string>(rpcUrl, 'evm_snapshot');

    const implA = '0x7777777777777777777777777777777777777777' as Address;
    const txA = await walletClient.writeContract({
      address: vaultAddr,
      abi: vaultAbi,
      functionName: 'emitUpgrade',
      args: [implA],
      chain: foundry,
    });
    const rcptA = await publicClient.waitForTransactionReceipt({ hash: txA });

    // With confirmations=2, the brand-new block should NOT be included yet
    const unconfirmed = await fetchContractMonitoringLogs({
      rpcUrl,
      contractAddress: vaultAddr,
      lastCheckedBlock: baseBlock,
      reorgLookbackBlocks: 0,
      confirmations: 2,
    });
    expect(unconfirmed.events.some((e) => e.txHash === txA)).toBe(false);

    // Mine 2 confirmation blocks -> now txA is confirmed!
    await rpcCall(rpcUrl, 'evm_mine');
    await rpcCall(rpcUrl, 'evm_mine');

    const confirmed = await fetchContractMonitoringLogs({
      rpcUrl,
      contractAddress: vaultAddr,
      lastCheckedBlock: baseBlock,
      reorgLookbackBlocks: 0,
      confirmations: 2,
    });
    expect(confirmed.events.some((e) => e.txHash === txA)).toBe(true);
    expect(confirmed.toBlock).toBeGreaterThanOrEqual(Number(rcptA.blockNumber));
    const oldBlockHash = confirmed.toBlockHash!;

    // Trigger REAL chain reorg: revert to snapshot and mine a DIFFERENT upgrade tx at the same height!
    await rpcCall(rpcUrl, 'evm_revert', [snapshotId]);
    const implB = '0x8888888888888888888888888888888888888888' as Address;
    const txB = await walletClient.writeContract({
      address: vaultAddr,
      abi: vaultAbi,
      functionName: 'emitUpgrade',
      args: [implB],
      chain: foundry,
    });
    await publicClient.waitForTransactionReceipt({ hash: txB });
    await rpcCall(rpcUrl, 'evm_mine');
    await rpcCall(rpcUrl, 'evm_mine');

    // Poll passing the previous (orphaned) block hash -> MUST detect reorg and pick up implB!
    const afterReorg = await fetchContractMonitoringLogs({
      rpcUrl,
      contractAddress: vaultAddr,
      lastCheckedBlock: confirmed.toBlock,
      lastCheckedBlockHash: oldBlockHash,
      confirmations: 0,
    });
    expect(afterReorg.reorgDetected).toBe(true);
    expect(
      afterReorg.events.some(
        (e) => e.txHash === txB && e.newImplementation?.toLowerCase() === implB.toLowerCase(),
      ),
    ).toBe(true);
    expect(afterReorg.events.some((e) => e.txHash === txA)).toBe(false);
  }, 30_000);
});
