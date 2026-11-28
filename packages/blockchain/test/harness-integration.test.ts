import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  analyzeSoliditySecurity,
  deduplicateSecurityFindings,
  parseSlitherJsonOutput,
  runFoundryTestHarness,
  runHardhatTestHarness,
  runIsolatedCommand,
  tryRunSlither,
} from '../src/index';

describe('Task 06 — Slither, Foundry & Hardhat Harness Integration & Execution Isolation', () => {
  it('executes real Hardhat unit/integration/fuzz tests on contracts/ and captures logs and exit status', async () => {
    const contractsDir = path.resolve(__dirname, '../../../contracts');
    const res = await runHardhatTestHarness({
      projectDir: contractsDir,
      limits: { timeoutMs: 60_000, memoryLimitMb: 1024, cpuLimitSeconds: 60 },
    });

    expect(res.tool).toBe('hardhat');
    expect(res.status).toBe('passed');
    expect(res.exitCode).toBe(0);
    expect(res.timedOut).toBe(false);
    expect(res.passedTests).toBe(9);
    expect(res.failedTests).toBe(0);
    expect(res.stdout).toContain('ReleaseRegistry');
    expect(res.stdout).toContain('9 passing');
  }, 90_000);

  it('rejects invalid projects, missing binaries, and path traversal without ever reporting success', async () => {
    const missingFoundryToml = await runFoundryTestHarness({
      files: { 'src/A.sol': 'pragma solidity 0.8.24; contract A {}' },
    });
    expect(missingFoundryToml.status).toBe('invalid_project');

    const traversalFiles = await runFoundryTestHarness({
      files: { '../../etc/passwd': 'evil' },
    });
    expect(traversalFiles.status).toBe('invalid_project');
    expect(traversalFiles.error).toMatch(/traversal/i);

    const missingHardhatConfig = await runHardhatTestHarness({
      files: { 'contracts/A.sol': 'pragma solidity 0.8.24; contract A {}' },
    });
    expect(missingHardhatConfig.status).toBe('invalid_project');

    const missingForgeBin = await runFoundryTestHarness({
      files: {
        'foundry.toml': '[profile.default]\nsrc = "src"\n',
        'src/A.sol': 'pragma solidity 0.8.24; contract A {}',
      },
      foundryBin: 'nonexistent-forge-binary-xyz',
    });
    expect(missingForgeBin.status).toBe('not_installed');
    expect(missingForgeBin.status).not.toBe('passed');
  });

  it('enforces execution timeout, process-group kill, and sanitized environment isolation', async () => {
    const timedOut = await runIsolatedCommand({
      bin: process.execPath,
      args: ['-e', 'setTimeout(() => {}, 10000)'],
      cwd: process.cwd(),
      limits: { timeoutMs: 250, cpuLimitSeconds: 5 },
    });
    expect(timedOut.timedOut).toBe(true);
    expect(timedOut.error).toMatch(/timed out/i);

    // Verify host secrets are NOT leaked into isolated subprocess environment
    process.env.JWT_ACCESS_SECRET = 'super_secret_should_not_leak';
    const envCheck = await runIsolatedCommand({
      bin: process.execPath,
      args: ['-e', 'process.stdout.write(process.env.JWT_ACCESS_SECRET || "REDACTED")'],
      cwd: process.cwd(),
      limits: { timeoutMs: 5000 },
    });
    expect(envCheck.exitCode).toBe(0);
    expect(envCheck.stdout).toBe('REDACTED');
  }, 15_000);

  it('normalizes Slither findings with original detector provenance, deduplicates against solc-ast, rejects Vyper, and enforces requireSlither', async () => {
    const fakeSlitherJson = JSON.stringify({
      success: true,
      results: {
        detectors: [
          {
            check: 'reentrancy-eth',
            impact: 'High',
            confidence: 'Medium',
            description: 'Reentrancy in Vault.withdraw(uint256)',
            elements: [
              {
                name: 'withdraw',
                source_mapping: { filename_short: 'Vault.sol', lines: [10, 11, 12], starting_column: 5 },
              },
            ],
          },
        ],
      },
    });

    const slitherFindings = parseSlitherJsonOutput(fakeSlitherJson, 'Vault', '0.8.24');
    expect(slitherFindings).toHaveLength(1);
    expect(slitherFindings[0].originalTool).toBe('slither');
    expect(slitherFindings[0].originalDetector).toBe('reentrancy-eth');
    expect(slitherFindings[0].analysisMethod).toBe('slither');

    const vulnSrc = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract Vault {
    mapping(address => uint256) public balances;
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "low");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "fail");
        balances[msg.sender] -= amount;
    }
}`;
    const astRes = await analyzeSoliditySecurity({
      sourceCode: vulnSrc,
      contractName: 'Vault',
      compilerVersion: '0.8.24',
    });

    const combined = [...astRes.findings, ...slitherFindings];
    const deduped = deduplicateSecurityFindings(combined);
    const reentFindings = deduped.filter(
      (f) => f.ruleId === 'CR-VERIFIED-REENTRANCY' || f.ruleId === 'SLITHER-REENTRANCY-ETH',
    );
    expect(reentFindings).toHaveLength(1);
    expect(reentFindings[0].corroboratedBy).toEqual(
      expect.arrayContaining(['CR-VERIFIED-REENTRANCY', 'SLITHER-REENTRANCY-ETH']),
    );

    // Vyper must be explicitly rejected, never misrepresented as Solidity
    const vyperRes = await tryRunSlither('# @version ^0.3.7\nowner: public(address)\n', 'slither', 'VyperVault', '0.3.7', {
      entryFileName: 'Vault.vy',
    });
    expect(vyperRes.status).toBe('failed');
    expect(vyperRes.error).toMatch(/Vyper/i);

    // requireSlither=true must fail explicitly when Slither binary is unavailable
    await expect(
      analyzeSoliditySecurity({
        sourceCode: vulnSrc,
        contractName: 'Vault',
        compilerVersion: '0.8.24',
        slitherBin: 'nonexistent-slither-bin-xyz',
        requireSlither: true,
      }),
    ).rejects.toThrow(/Required Slither analysis failed/);
  }, 30_000);

  it('executes REAL Slither CLI and REAL Foundry (unit, fuzz, invariant, gas report, and failing exit code) when installed on PATH', async () => {
    const slitherBin = process.env.SLITHER_BIN || 'slither';
    const foundryBin = process.env.FOUNDRY_BIN || 'forge';

    // 1. Real Slither execution on a vulnerable Solidity contract + deduplication against solc-ast
    const vulnSrc = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract RealSlitherVault {
    mapping(address => uint256) public balances;
    function deposit() external payable { balances[msg.sender] += msg.value; }
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "low");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "fail");
        balances[msg.sender] -= amount;
    }
}`;
    const slitherRun = await analyzeSoliditySecurity({
      sourceCode: vulnSrc,
      contractName: 'RealSlitherVault',
      compilerVersion: '0.8.24',
      slitherBin,
      requireSlither: true,
      slitherLimits: { timeoutMs: 60_000, cpuLimitSeconds: 60 },
    });
    expect(slitherRun.slitherStatus).toBe('executed');
    expect(slitherRun.toolsUsed).toContain('slither');
    const reent = slitherRun.findings.find((f) => f.ruleId === 'CR-VERIFIED-REENTRANCY');
    expect(reent).toBeDefined();
    expect(reent?.corroboratedBy?.some((id) => id.startsWith('SLITHER-REENTRANCY'))).toBe(true);

    // 2. Real Foundry execution: unit + fuzz + invariant + gas report
    const foundryFiles: Record<string, string> = {
      'foundry.toml': `[profile.default]
src = "src"
test = "test"
solc_version = "0.8.24"
`,
      'src/Counter.sol': `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract Counter {
    uint256 public count;
    function increment(uint256 by) external {
        require(by < 1e18, "too large");
        count += by;
    }
}`,
      'test/Counter.t.sol': `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
import "../src/Counter.sol";
contract CounterTest {
    Counter counter;
    function setUp() public { counter = new Counter(); }
    function test_UnitIncrement() public {
        counter.increment(5);
        require(counter.count() == 5, "unit failed");
    }
    function testFuzz_Increment(uint32 x) public {
        counter.increment(x);
        require(counter.count() == x, "fuzz failed");
    }
    function invariant_CountNeverNegative() public view {
        require(counter.count() >= 0, "inv failed");
    }
}`,
    };

    const forgePass = await runFoundryTestHarness({
      files: foundryFiles,
      foundryBin,
      fuzzRuns: 32,
      gasReport: true,
      limits: { timeoutMs: 60_000, cpuLimitSeconds: 60 },
    });
    expect(forgePass.status).toBe('passed');
    expect(forgePass.exitCode).toBe(0);
    expect(forgePass.passedTests).toBeGreaterThanOrEqual(3);
    expect(forgePass.failedTests).toBe(0);
    expect(forgePass.gasReport).toBeTruthy();

    // 3. Real Foundry failing test must NEVER be reported as passed
    const failingFoundryFiles: Record<string, string> = {
      ...foundryFiles,
      'test/Counter.t.sol': `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract FailingTest {
    function test_AlwaysFails() public pure {
        revert("intentional failure");
    }
}`,
    };
    const forgeFail = await runFoundryTestHarness({
      files: failingFoundryFiles,
      foundryBin,
      limits: { timeoutMs: 60_000, cpuLimitSeconds: 60 },
    });
    expect(forgeFail.status).toBe('failed');
    expect(forgeFail.exitCode).not.toBe(0);
    expect(forgeFail.failedTests).toBeGreaterThanOrEqual(1);
  }, 120_000);
});
