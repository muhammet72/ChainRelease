import { describe, expect, it } from 'vitest';
import {
  analyzeSoliditySecurity,
  buildReleaseManifest,
  compileSolidityContract,
  generateReleaseComparison,
  stripCborMetadata,
  verifyRuntimeBytecodeMatch,
} from '../src';

const VAULT_V1 = `// SPDX-License-Identifier: MIT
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
}`;

const VAULT_V2_SAFE = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VaultV2Compatible {
    address public owner;
    uint256 public totalDeposits;
    mapping(address => uint256) public balances;
    uint256 public withdrawalFeeBps;
    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }
    constructor() { owner = msg.sender; }
    function setWithdrawalFeeBps(uint256 feeBps) external onlyOwner {
        withdrawalFeeBps = feeBps;
    }
}`;

const VAULT_V2_COLLISION = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VaultV2Collision {
    uint256 public withdrawalFeeBps;
    address public owner;
    uint256 public totalDeposits;
    mapping(address => uint256) public balances;
    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }
    function setWithdrawalFeeBps(uint256 feeBps) external onlyOwner {
        withdrawalFeeBps = feeBps;
    }
}`;

const VULNERABLE_VAULT = `// SPDX-License-Identifier: MIT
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
        require(tx.origin == owner, "Bad origin");
        (bool ok, ) = to.call{value: address(this).balance}("");
        require(ok);
    }
}`;

describe('@chainrelease/blockchain', () => {
  it('compiles Solidity contracts and verifies exact & CBOR-stripped bytecode', () => {
    const compiled = compileSolidityContract(VAULT_V1, 'VaultV1');
    expect(compiled.contractName).toBe('VaultV1');
    expect(compiled.storageLayout.storage).toHaveLength(3);
    expect(compiled.runtimeBytecode.startsWith('0x')).toBe(true);
    expect(stripCborMetadata(compiled.runtimeBytecode).length).toBeLessThanOrEqual(
      compiled.runtimeBytecode.length,
    );

    const exact = verifyRuntimeBytecodeMatch(compiled.runtimeBytecode, compiled.runtimeBytecode);
    expect(exact.status).toBe('verified');
    expect(exact.exactMatch).toBe(true);
  });

  it('distinguishes safe append storage upgrades from critical storage slot collisions', () => {
    const v1 = compileSolidityContract(VAULT_V1, 'VaultV1');
    const v2Safe = compileSolidityContract(VAULT_V2_SAFE, 'VaultV2Compatible');
    const v2Collision = compileSolidityContract(VAULT_V2_COLLISION, 'VaultV2Collision');

    const safeReport = generateReleaseComparison(
      {
        version: '1.0.0',
        sourceCodeHash: v1.sourceCodeHash,
        runtimeBytecode: v1.runtimeBytecode,
        runtimeBytecodeHash: v1.runtimeBytecodeHash,
        executableBytecodeHash: v1.executableBytecodeHash,
        storageLayout: v1.storageLayout,
        storageLayoutHash: v1.storageLayoutHash,
        privilegedRoles: v1.privilegedRoles,
        compilerVersion: v1.compilerVersion,
        compilerSettings: v1.compilerSettings,
        gitCommitHash: null,
      },
      {
        version: '1.1.0',
        sourceCodeHash: v2Safe.sourceCodeHash,
        runtimeBytecode: v2Safe.runtimeBytecode,
        runtimeBytecodeHash: v2Safe.runtimeBytecodeHash,
        executableBytecodeHash: v2Safe.executableBytecodeHash,
        storageLayout: v2Safe.storageLayout,
        storageLayoutHash: v2Safe.storageLayoutHash,
        privilegedRoles: v2Safe.privilegedRoles,
        compilerVersion: v2Safe.compilerVersion,
        compilerSettings: v2Safe.compilerSettings,
        gitCommitHash: 'abc123',
      },
    );

    expect(safeReport.overallRisk).not.toBe('potentially_dangerous');
    expect(safeReport.storageChanges.every((c) => c.classification === 'expected')).toBe(true);

    const collisionReport = generateReleaseComparison(
      {
        version: '1.0.0',
        sourceCodeHash: v1.sourceCodeHash,
        runtimeBytecode: v1.runtimeBytecode,
        runtimeBytecodeHash: v1.runtimeBytecodeHash,
        executableBytecodeHash: v1.executableBytecodeHash,
        storageLayout: v1.storageLayout,
        storageLayoutHash: v1.storageLayoutHash,
        privilegedRoles: v1.privilegedRoles,
        compilerVersion: v1.compilerVersion,
        compilerSettings: v1.compilerSettings,
        gitCommitHash: null,
      },
      {
        version: '2.0.0',
        sourceCodeHash: v2Collision.sourceCodeHash,
        runtimeBytecode: v2Collision.runtimeBytecode,
        runtimeBytecodeHash: v2Collision.runtimeBytecodeHash,
        executableBytecodeHash: v2Collision.executableBytecodeHash,
        storageLayout: v2Collision.storageLayout,
        storageLayoutHash: v2Collision.storageLayoutHash,
        privilegedRoles: v2Collision.privilegedRoles,
        compilerVersion: v2Collision.compilerVersion,
        compilerSettings: v2Collision.compilerSettings,
        gitCommitHash: 'def456',
      },
    );

    expect(collisionReport.overallRisk).toBe('potentially_dangerous');
    expect(
      collisionReport.storageChanges.some((c) => c.classification === 'potentially_dangerous'),
    ).toBe(true);
  });

  it('analyzes Solidity security distinguishing verified findings from heuristic warnings', async () => {
    const analysis = await analyzeSoliditySecurity({
      sourceCode: VULNERABLE_VAULT,
      contractName: 'VulnerableVault',
    });

    expect(analysis.findings.some((f) => f.verificationTier === 'verified')).toBe(true);
    expect(analysis.findings.some((f) => f.verificationTier === 'heuristic')).toBe(true);
    expect(analysis.findings.some((f) => f.findingCode === 'CR-VERIFIED-REENTRANCY')).toBe(true);
    expect(analysis.findings.some((f) => f.findingCode === 'CR-HEUR-TX-ORIGIN')).toBe(true);
    expect(analysis.disclaimer).toContain('cannot prove the absence');
  });

  it('builds canonical deterministic manifest hashes', () => {
    const v1 = compileSolidityContract(VAULT_V1, 'VaultV1');
    const { manifestHash } = buildReleaseManifest({
      projectId: 'proj-1',
      onchainProjectId: '0x' + '11'.repeat(32),
      contractId: 'contract-1',
      contractName: 'VaultV1',
      contractAddress: '0x1111111111111111111111111111111111111111',
      chainId: 31337,
      version: '1.0.0',
      snapshot: {
        version: '1.0.0',
        sourceCodeHash: v1.sourceCodeHash,
        runtimeBytecode: v1.runtimeBytecode,
        runtimeBytecodeHash: v1.runtimeBytecodeHash,
        executableBytecodeHash: v1.executableBytecodeHash,
        storageLayout: v1.storageLayout,
        storageLayoutHash: v1.storageLayoutHash,
        privilegedRoles: v1.privilegedRoles,
        compilerVersion: v1.compilerVersion,
        compilerSettings: v1.compilerSettings,
        gitCommitHash: 'deadbeef',
      },
      proxyAddress: null,
      implementationAddress: null,
    });

    expect(manifestHash).toMatch(/^0x[a-f0-9]{64}$/);
  });
});
