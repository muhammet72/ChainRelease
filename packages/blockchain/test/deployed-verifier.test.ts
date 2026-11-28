import { spawn, type ChildProcess } from 'node:child_process';
import http from 'node:http';
import net from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  createPublicClient,
  createWalletClient,
  encodeAbiParameters,
  http as viemHttp,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { foundry } from 'viem/chains';
import {
  compileSolidityWithManager,
  queryExplorerVerification,
  querySourcifyVerification,
  verifyDeployedContract,
  verifyRuntimeWithImmutables,
} from '../src/index';

const IMMUTABLE_VAULT_SRC = `// SPDX-License-Identifier: MIT
pragma solidity >=0.8.19 <0.9.0;
contract ImmutableVault {
    address public immutable guardian;
    uint256 public immutable cap;
    uint256 public total;
    constructor(address _guardian, uint256 _cap) {
        guardian = _guardian;
        cap = _cap;
    }
    function checkCap(uint256 x) external view returns (bool) {
        return x <= cap && msg.sender != guardian && total <= cap;
    }
}`;

const LINKED_LIB_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
library CalcLib {
    function add(uint256 a, uint256 b) external pure returns (uint256) {
        return a + b;
    }
}
contract LinkedConsumer {
    function sum(uint256 a, uint256 b) external pure returns (uint256) {
        return CalcLib.add(a, b);
    }
}`;

// Standard Anvil test account #0 private key (publicly known dev key, never used in production)
const ANVIL_DEV_KEY =
  '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80' as Hex;

async function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => resolve(typeof addr === 'object' && addr ? addr.port : 18545));
    });
    srv.on('error', reject);
  });
}

async function waitForRpc(rpcUrl: string, timeoutMs = 15_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(rpcUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
      });
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`Anvil RPC did not become ready at ${rpcUrl}`);
}

describe('Task 08 — Real Deployed Contract Verification (Anvil EVM, Immutables, Constructor Args, Linked Libraries, Explorers)', () => {
  let anvilProc: ChildProcess | null = null;
  let rpcUrl = '';
  let vaultAddress = '';
  let vaultTxHash = '';
  let vaultConstructorArgsHex = '';
  let libAddress = '';
  let consumerAddress = '';

  beforeAll(async () => {
    const port = await getFreePort();
    rpcUrl = `http://127.0.0.1:${port}`;
    const anvilBin = process.env.ANVIL_BIN || 'anvil';

    anvilProc = spawn(anvilBin, ['--host', '127.0.0.1', '--port', String(port), '--chain-id', '31337'], {
      stdio: 'ignore',
    });
    await waitForRpc(rpcUrl);

    const account = privateKeyToAccount(ANVIL_DEV_KEY);
    const publicClient = createPublicClient({ chain: foundry, transport: viemHttp(rpcUrl) });
    const walletClient = createWalletClient({
      account,
      chain: foundry,
      transport: viemHttp(rpcUrl),
    });

    // 1. Compile and deploy ImmutableVault with real constructor arguments
    const compiledVault = await compileSolidityWithManager({
      sourceCode: IMMUTABLE_VAULT_SRC,
      targetContractName: 'ImmutableVault',
      compilerVersion: '0.8.24',
      compilerConfig: { optimizer: { enabled: true, runs: 200 } },
    });

    const guardian = '0x1111111111111111111111111111111111111111' as const;
    const cap = 5000n;
    vaultConstructorArgsHex = encodeAbiParameters(
      [{ type: 'address' }, { type: 'uint256' }],
      [guardian, cap],
    );

    const deployData = `${compiledVault.creationBytecode}${vaultConstructorArgsHex.slice(2)}` as Hex;
    vaultTxHash = await walletClient.sendTransaction({
      account,
      chain: foundry,
      data: deployData,
    });
    const receipt = await publicClient.waitForTransactionReceipt({ hash: vaultTxHash as Hex });
    vaultAddress = receipt.contractAddress!;

    // 2. Compile & deploy CalcLib, then link & deploy LinkedConsumer
    const compiledLib = await compileSolidityWithManager({
      sourceCode: LINKED_LIB_SRC,
      targetContractName: 'CalcLib',
      compilerVersion: '0.8.24',
    });
    const libTx = await walletClient.sendTransaction({
      account,
      chain: foundry,
      data: compiledLib.creationBytecode as Hex,
    });
    const libReceipt = await publicClient.waitForTransactionReceipt({ hash: libTx });
    libAddress = libReceipt.contractAddress!;

    const compiledConsumer = await compileSolidityWithManager({
      sourceCode: LINKED_LIB_SRC,
      targetContractName: 'LinkedConsumer',
      compilerVersion: '0.8.24',
      compilerConfig: {
        libraries: {
          'Contract.sol': { CalcLib: libAddress },
        },
      },
    });
    const consTx = await walletClient.sendTransaction({
      account,
      chain: foundry,
      data: compiledConsumer.creationBytecode as Hex,
    });
    const consReceipt = await publicClient.waitForTransactionReceipt({ hash: consTx });
    consumerAddress = consReceipt.contractAddress!;
  }, 60_000);

  afterAll(() => {
    if (anvilProc) {
      anvilProc.kill('SIGKILL');
      anvilProc = null;
    }
  });

  it('verifies a real deployed contract with immutable variables and constructor arguments reproducibly via live RPC', async () => {
    const r1 = await verifyDeployedContract({
      address: vaultAddress,
      expectedChainId: 31337,
      rpcUrl,
      deploymentTxHash: vaultTxHash,
      constructorArgsHex: vaultConstructorArgsHex,
      sourceCode: IMMUTABLE_VAULT_SRC,
      targetContractName: 'ImmutableVault',
      compilerVersion: '0.8.24',
      compilerConfig: { optimizer: { enabled: true, runs: 200 } },
    });
    const r2 = await verifyDeployedContract({
      address: vaultAddress,
      expectedChainId: 31337,
      rpcUrl,
      deploymentTxHash: vaultTxHash,
      constructorArgsHex: vaultConstructorArgsHex,
      sourceCode: IMMUTABLE_VAULT_SRC,
      targetContractName: 'ImmutableVault',
      compilerVersion: '0.8.24',
      compilerConfig: { optimizer: { enabled: true, runs: 200 } },
    });

    expect(r1.status).toBe('verified');
    expect(r1.chainIdActual).toBe(31337);
    expect(r1.chainIdMatched).toBe(true);
    expect(r1.runtimeCheck?.immutableMatch).toBe(true);
    expect(Object.keys(r1.runtimeCheck?.extractedImmutables ?? {}).length).toBeGreaterThanOrEqual(2);
    expect(r1.creationCheck.checked).toBe(true);
    expect(r1.creationCheck.creationMatch).toBe(true);
    expect(r1.creationCheck.constructorArgsMatch).toBe(true);
    expect(r1.verificationEvidenceHash).toBe(r2.verificationEvidenceHash); // Reproducible
  }, 45_000);

  it('rejects incorrect source, wrong compiler version, wrong optimizer settings, different constructor args, and reports partial metadata match separately', async () => {
    // 1. Incorrect source
    const wrongSource = await verifyDeployedContract({
      address: vaultAddress,
      expectedChainId: 31337,
      rpcUrl,
      sourceCode: IMMUTABLE_VAULT_SRC.replace('total <= cap', 'total < cap'),
      targetContractName: 'ImmutableVault',
      compilerVersion: '0.8.24',
    });
    expect(wrongSource.status).toBe('mismatch');
    expect(wrongSource.mismatches.length).toBeGreaterThan(0);

    // 2. Wrong compiler version (0.8.19 pre-PUSH0 vs deployed 0.8.24 -> full opcode mismatch; 0.8.20 -> metadata-only partial_match, never verified)
    const wrongCompilerOpcode = await verifyDeployedContract({
      address: vaultAddress,
      expectedChainId: 31337,
      rpcUrl,
      sourceCode: IMMUTABLE_VAULT_SRC,
      targetContractName: 'ImmutableVault',
      compilerVersion: '0.8.19',
    });
    expect(wrongCompilerOpcode.status).toBe('mismatch');
    expect(wrongCompilerOpcode.runtimeCheck?.executableMatch).toBe(false);

    const wrongCompilerMeta = await verifyDeployedContract({
      address: vaultAddress,
      expectedChainId: 31337,
      rpcUrl,
      sourceCode: IMMUTABLE_VAULT_SRC,
      targetContractName: 'ImmutableVault',
      compilerVersion: '0.8.20',
    });
    expect(wrongCompilerMeta.status).not.toBe('verified');
    expect(wrongCompilerMeta.runtimeCheck?.exactMatch).toBe(false);
    expect(wrongCompilerMeta.mismatches.length).toBeGreaterThan(0);

    // 3. Wrong optimizer settings (disabled vs enabled 200)
    const wrongOpt = await verifyDeployedContract({
      address: vaultAddress,
      expectedChainId: 31337,
      rpcUrl,
      sourceCode: IMMUTABLE_VAULT_SRC,
      targetContractName: 'ImmutableVault',
      compilerVersion: '0.8.24',
      compilerConfig: { optimizer: { enabled: false, runs: 200 } },
    });
    expect(wrongOpt.status).toBe('mismatch');

    // 4. Different constructor arguments
    const wrongArgs = encodeAbiParameters(
      [{ type: 'address' }, { type: 'uint256' }],
      ['0x2222222222222222222222222222222222222222', 9999n],
    );
    const badArgsRes = await verifyDeployedContract({
      address: vaultAddress,
      expectedChainId: 31337,
      rpcUrl,
      deploymentTxHash: vaultTxHash,
      constructorArgsHex: wrongArgs,
      sourceCode: IMMUTABLE_VAULT_SRC,
      targetContractName: 'ImmutableVault',
      compilerVersion: '0.8.24',
    });
    expect(badArgsRes.status).toBe('mismatch');
    expect(badArgsRes.creationCheck.constructorArgsMatch).toBe(false);
    expect(badArgsRes.mismatches.some((m) => /Constructor arguments mismatch/i.test(m))).toBe(true);

    // 5. Partial metadata match (comment change alters CBOR metadata hash only -> must NOT be 'verified')
    const partialRes = await verifyDeployedContract({
      address: vaultAddress,
      expectedChainId: 31337,
      rpcUrl,
      sourceCode: `${IMMUTABLE_VAULT_SRC}\n// different comment changes IPFS metadata hash`,
      targetContractName: 'ImmutableVault',
      compilerVersion: '0.8.24',
    });
    expect(partialRes.status).toBe('partial_match');
    expect(partialRes.runtimeCheck?.executableMatch).toBe(true);
    expect(partialRes.runtimeCheck?.metadataMatched).toBe(false);
  }, 90_000);

  it('verifies linked libraries accurately and detects wrong/missing library addresses and inconsistent immutables', async () => {
    // Correct linked library address -> verified
    const okLib = await verifyDeployedContract({
      address: consumerAddress,
      expectedChainId: 31337,
      rpcUrl,
      sourceCode: LINKED_LIB_SRC,
      targetContractName: 'LinkedConsumer',
      compilerVersion: '0.8.24',
      compilerConfig: { libraries: { 'Contract.sol': { CalcLib: libAddress } } },
    });
    expect(okLib.status).toBe('verified');

    // Wrong library address -> mismatch
    const wrongLib = await verifyDeployedContract({
      address: consumerAddress,
      expectedChainId: 31337,
      rpcUrl,
      sourceCode: LINKED_LIB_SRC,
      targetContractName: 'LinkedConsumer',
      compilerVersion: '0.8.24',
      compilerConfig: {
        libraries: { 'Contract.sol': { CalcLib: '0x9999999999999999999999999999999999999999' } },
      },
    });
    expect(wrongLib.status).toBe('mismatch');

    // Inconsistent immutable value across two offsets of the same AST ID -> mismatch
    const inconsistent = verifyRuntimeWithImmutables({
      compiledRuntimeBytecode: '0x600000000000000000',
      deployedRuntimeBytecode: '0x601111000022220000',
      immutableReferences: {
        '42': [
          { start: 1, length: 2 },
          { start: 5, length: 2 },
        ],
      },
    });
    expect(inconsistent.status).toBe('mismatch');
    expect(inconsistent.immutableMatch).toBe(false);
    expect(inconsistent.mismatches.some((m) => /Inconsistent deployed immutable/i.test(m))).toBe(true);
  }, 45_000);

  it('handles wrong chain ID, invalid/empty contract address, RPC failure, and explorer/Sourcify failures cleanly', async () => {
    // Wrong chain ID
    const wrongChain = await verifyDeployedContract({
      address: vaultAddress,
      expectedChainId: 1, // Mainnet expected vs Anvil 31337
      rpcUrl,
      sourceCode: IMMUTABLE_VAULT_SRC,
      targetContractName: 'ImmutableVault',
      compilerVersion: '0.8.24',
    });
    expect(wrongChain.status).toBe('failed');
    expect(wrongChain.chainIdMatched).toBe(false);
    expect(wrongChain.mismatches.some((m) => /Chain ID mismatch/i.test(m))).toBe(true);

    // Invalid address
    const badAddr = await verifyDeployedContract({
      address: '0xnotanaddress',
      expectedChainId: 31337,
    });
    expect(badAddr.status).toBe('failed');

    // Missing deployed bytecode (unused EOA address)
    const emptyAddr = await verifyDeployedContract({
      address: '0x000000000000000000000000000000000000dEaD',
      expectedChainId: 31337,
      rpcUrl,
      sourceCode: IMMUTABLE_VAULT_SRC,
      targetContractName: 'ImmutableVault',
      compilerVersion: '0.8.24',
    });
    expect(emptyAddr.status).toBe('unverified');

    // RPC failure
    const deadRpc = await verifyDeployedContract({
      address: vaultAddress,
      expectedChainId: 31337,
      rpcUrl: 'http://127.0.0.1:1',
      sourceCode: IMMUTABLE_VAULT_SRC,
      targetContractName: 'ImmutableVault',
      compilerVersion: '0.8.24',
    });
    expect(deadRpc.status).toBe('failed');
    expect(deadRpc.rpcReachable).toBe(false);

    // Explorer API success & failure handling via local HTTP server
    let mode: 'verified' | 'error' = 'verified';
    const explorerSrv = http.createServer((_req, res) => {
      if (mode === 'error') {
        res.writeHead(500);
        res.end('Internal Error');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          status: '1',
          message: 'OK',
          result: [
            {
              SourceCode: 'contract X {}',
              ContractName: 'ImmutableVault',
              CompilerVersion: 'v0.8.24+commit.e11b9ed9',
              OptimizationUsed: '1',
              Runs: '200',
            },
          ],
        }),
      );
    });
    await new Promise<void>((r) => explorerSrv.listen(0, '127.0.0.1', r));
    const expPort = (explorerSrv.address() as { port: number }).port;
    const expUrl = `http://127.0.0.1:${expPort}/api`;

    try {
      const expOk = await queryExplorerVerification(expUrl, vaultAddress);
      expect(expOk.status).toBe('verified');
      expect(expOk.contractName).toBe('ImmutableVault');

      mode = 'error';
      const expFail = await queryExplorerVerification(expUrl, vaultAddress);
      expect(expFail.status).toBe('error');

      // Sourcify error handling
      const srcFail = await querySourcifyVerification(31337, vaultAddress, async () => {
        throw new Error('Network down');
      });
      expect(srcFail.status).toBe('error');
    } finally {
      await new Promise<void>((r) => explorerSrv.close(() => r()));
    }
  }, 45_000);
});
