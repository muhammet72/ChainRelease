import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import {
  CompilerDownloadError,
  CompilerExecutionError,
  CompilerIntegrityError,
  CompilerManager,
  CompilerSecurityError,
  IncompatiblePragmaError,
  UnsupportedCompilerVersionError,
  extractSolidityPragmas,
  getCompilerCatalogue,
  getCompilerRelease,
  getKnownCompilerBugs,
  listSupportedCompilerVersions,
  planCompilationUnits,
  resolveCompilerVersionForSources,
  satisfiesSolidityPragma,
  validateCompilerDownloadUrl,
} from '../src/index';

const SOLIDITY_04_SRC = `pragma solidity 0.4.26;
contract LegacyVault04 {
    address public owner;
    uint256 public balance;
    function LegacyVault04() public { owner = msg.sender; }
    function deposit(uint256 v) public { balance += v; }
}`;

const SOLIDITY_04_EARLY_SRC = `pragma solidity 0.4.11;
contract LegacyVault0411 {
    uint256 public value;
    function set(uint256 v) public { value = v; }
}`;

const SOLIDITY_05_SRC = `pragma solidity ^0.5.0;
contract Vault05 {
    address public owner;
    uint256 public total;
    constructor() public { owner = msg.sender; }
    function deposit(uint256 amount) external { total += amount; }
}`;

const SOLIDITY_06_SRC = `// SPDX-License-Identifier: MIT
pragma solidity >=0.6.0 <=0.6.12;
contract Vault06 {
    uint256 public total;
    function deposit(uint256 amount) external { total += amount; }
}`;

const SOLIDITY_07_SRC = `// SPDX-License-Identifier: MIT
pragma solidity ~0.7.6;
contract Vault07 {
    uint256 public total;
    function deposit(uint256 amount) external { total += amount; }
}`;

const SOLIDITY_08_SRC = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Vault08 {
    uint256 public total;
    function deposit(uint256 amount) external { total += amount; }
}`;

const SOLIDITY_08_LIB_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
library MathLib {
    function add(uint256 a, uint256 b) external pure returns (uint256) {
        return a + b;
    }
}
contract UsesLib {
    function sum(uint256 a, uint256 b) external pure returns (uint256) {
        return MathLib.add(a, b);
    }
}`;

describe('Solidity Compiler Manager — Catalogue, Pragma Resolution, Integrity & Multi-Version Execution', () => {
  const tempCacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'chainrelease-solc-test-'));
  const sharedCacheDir = path.join(os.homedir(), '.cache', 'chainrelease', 'solc');
  const manager = new CompilerManager({ cacheDir: sharedCacheDir, timeoutMs: 45_000 });

  afterAll(() => {
    fs.rmSync(tempCacheDir, { recursive: true, force: true });
  });

  it('maintains a verified official release catalogue from 0.4.0 through latest stable with patch releases and bug data', () => {
    const catalogue = getCompilerCatalogue();
    const versions = listSupportedCompilerVersions();

    expect(catalogue.minSupportedVersion).toBe('0.4.0');
    expect(versions.length).toBeGreaterThanOrEqual(100);
    expect(versions).toContain('0.4.0');
    expect(versions).toContain('0.4.26');
    expect(versions).toContain('0.5.0');
    expect(versions).toContain('0.5.17');
    expect(versions).toContain('0.6.0');
    expect(versions).toContain('0.6.12');
    expect(versions).toContain('0.7.0');
    expect(versions).toContain('0.7.6');
    expect(versions).toContain('0.8.0');
    expect(versions).toContain('0.8.24');
    expect(versions).toContain(catalogue.latestRelease);

    const rel04 = getCompilerRelease('0.4.26');
    expect(rel04?.sha256).toMatch(/^0x[a-f0-9]{64}$/);
    expect(rel04?.keccak256).toMatch(/^0x[a-f0-9]{64}$/);
    expect(rel04?.commit).toMatch(/^commit\.[a-f0-9]+$/);

    // Known bugs database populated for historical releases
    const bugs04 = getKnownCompilerBugs('0.4.26');
    expect(bugs04.length).toBeGreaterThan(0);
    expect(bugs04[0].name).toBeTruthy();
  });

  it('parses exact, caret, tilde, range, hyphen, and wildcard Solidity pragmas while ignoring comments/strings', () => {
    const src = `
      // pragma solidity 0.4.0;
      /* pragma solidity 0.5.0; */
      pragma solidity >=0.6.0 <0.8.0;
      contract C { string constant s = "pragma solidity 0.4.26;"; }
    `;
    const pragmas = extractSolidityPragmas(src, 'C.sol');
    expect(pragmas).toHaveLength(1);
    expect(pragmas[0].constraint).toBe('>=0.6.0 <0.8.0');

    expect(satisfiesSolidityPragma('0.7.6', '>=0.6.0 <0.8.0')).toBe(true);
    expect(satisfiesSolidityPragma('0.8.0', '>=0.6.0 <0.8.0')).toBe(false);
    expect(satisfiesSolidityPragma('0.4.26', '^0.4.24')).toBe(true);
    expect(satisfiesSolidityPragma('0.5.0', '^0.4.24')).toBe(false);
    expect(satisfiesSolidityPragma('0.6.12', '0.6.0 - 0.6.12')).toBe(true);
    expect(satisfiesSolidityPragma('0.6.13', '0.6.0 - 0.6.12')).toBe(false);
    expect(satisfiesSolidityPragma('0.8.24', '0.8.x')).toBe(true);
  });

  it('detects incompatible pragmas and refuses to silently compile legacy contracts with a newer compiler', () => {
    expect(() =>
      resolveCompilerVersionForSources(
        { 'Legacy.sol': SOLIDITY_04_SRC },
        { explicitVersion: '0.8.24' },
      ),
    ).toThrow(IncompatiblePragmaError);

    expect(() =>
      resolveCompilerVersionForSources({
        'A.sol': SOLIDITY_05_SRC,
        'B.sol': SOLIDITY_08_SRC,
      }),
    ).toThrow(IncompatiblePragmaError);

    expect(() =>
      resolveCompilerVersionForSources(
        { 'Old.sol': 'pragma solidity 0.3.6; contract X {}' },
        { explicitVersion: '0.3.6' },
      ),
    ).toThrow(UnsupportedCompilerVersionError);
  });

  it('blocks arbitrary compiler download URLs, download failures, and invalid/tampered binaries', async () => {
    expect(() =>
      validateCompilerDownloadUrl('https://evil.example.com/soljson-v0.8.24+commit.e11b9ed9.js'),
    ).toThrow(CompilerSecurityError);
    expect(() =>
      validateCompilerDownloadUrl('http://binaries.soliditylang.org/bin/soljson-v0.8.24+commit.e11b9ed9.js'),
    ).toThrow(CompilerSecurityError);

    const failingManager = new CompilerManager({
      cacheDir: tempCacheDir,
      forceRemoteForBundled: true,
      fetchFn: async () => new Response('Not Found', { status: 404 }),
    });
    await expect(failingManager.ensureCompilerBinary('0.8.24')).rejects.toThrow(
      CompilerDownloadError,
    );

    const tamperedManager = new CompilerManager({
      cacheDir: tempCacheDir,
      forceRemoteForBundled: true,
      fetchFn: async () => new Response('malicious-js-payload'.repeat(200), { status: 200 }),
    });
    await expect(tamperedManager.ensureCompilerBinary('0.8.24')).rejects.toThrow(
      CompilerIntegrityError,
    );

    // Ensure tampered binary was NOT cached to disk
    const rel = getCompilerRelease('0.8.24')!;
    expect(fs.existsSync(path.join(tempCacheDir, rel.path))).toBe(false);

    // Also reject tampered file already sitting in cache
    const poisonedPath = path.join(tempCacheDir, rel.path);
    fs.mkdirSync(tempCacheDir, { recursive: true });
    fs.writeFileSync(poisonedPath, 'corrupted-cache-contents'.repeat(100));
    await expect(tamperedManager.ensureCompilerBinary('0.8.24')).rejects.toThrow(
      CompilerIntegrityError,
    );
    fs.unlinkSync(poisonedPath);
  });

  it('compiles real Solidity 0.4.x, 0.5.x, 0.6.x, 0.7.x, and 0.8.x contracts in isolated processes with full outputs', async () => {
    const cases = [
      { label: '0.4.11', src: SOLIDITY_04_EARLY_SRC, expectedPrefix: '0.4.11' },
      { label: '0.4.26', src: SOLIDITY_04_SRC, expectedPrefix: '0.4.26' },
      { label: '0.5.17 (range ^0.5.0)', src: SOLIDITY_05_SRC, expectedPrefix: '0.5.17' },
      { label: '0.6.12 (range >=0.6.0 <=0.6.12)', src: SOLIDITY_06_SRC, expectedPrefix: '0.6.12' },
      { label: '0.7.6 (range ~0.7.6)', src: SOLIDITY_07_SRC, expectedPrefix: '0.7.6' },
      { label: '0.8.24 (exact)', src: SOLIDITY_08_SRC, explicit: '0.8.24', expectedPrefix: '0.8.24' },
    ];

    for (const c of cases) {
      const compiled = await manager.compile({
        sourceCode: c.src,
        compilerVersion: c.explicit,
      });

      expect(compiled.compilerVersion).toContain(c.expectedPrefix);
      expect(compiled.compilerIntegrity.verified).toBe(true);
      expect(compiled.compilerIntegrity.sha256).toMatch(/^0x[a-f0-9]{64}$/);
      expect(compiled.compilerCommit).toMatch(/^commit\.[a-f0-9]+$/);
      expect(compiled.abi.length).toBeGreaterThan(0);
      expect(compiled.creationBytecode.length).toBeGreaterThan(10);
      expect(compiled.runtimeBytecode.length).toBeGreaterThan(10);
      expect(compiled.ast).not.toBeNull();
      expect(compiled.sourceMappings.runtimeSourceMap).not.toBeNull();
      expect(Array.isArray(compiled.knownCompilerBugs)).toBe(true);
      expect(compiled.detectedPragmas.length).toBe(1);
    }
  }, 120_000);

  it('supports full compiler configuration (optimizer, viaIR, evmVersion, metadata, libraries, remappings) and rejects unsupported viaIR', async () => {
    const compiled = await manager.compile({
      sourceCode: SOLIDITY_08_LIB_SRC,
      targetContractName: 'UsesLib',
      compilerVersion: '0.8.24',
      compilerConfig: {
        optimizer: { enabled: true, runs: 500 },
        viaIR: true,
        evmVersion: 'paris',
        metadata: { bytecodeHash: 'ipfs', useLiteralContent: true },
        libraries: {
          'Contract.sol': {
            MathLib: '0x1111111111111111111111111111111111111111',
          },
        },
        remappings: ['@custom/=contracts/'],
      },
    });

    expect(compiled.contractName).toBe('UsesLib');
    expect(compiled.compilerSettings.viaIR).toBe(true);
    expect(compiled.compilerSettings.evmVersion).toBe('paris');
    expect(compiled.compilerSettings.optimizer).toEqual({ enabled: true, runs: 500 });
    expect(compiled.compilerSettings.remappings).toEqual(['@custom/=contracts/']);
    expect(compiled.metadata).not.toBeNull();
    expect(compiled.creationBytecode).not.toContain('__$'); // Library linked cleanly

    await expect(
      manager.compile({
        sourceCode: SOLIDITY_07_SRC,
        compilerVersion: '0.7.6',
        compilerConfig: { viaIR: true },
      }),
    ).rejects.toThrow(UnsupportedCompilerVersionError);
  }, 60_000);

  it('supports multiple compilation units with different compiler versions when permitted', async () => {
    const plans = planCompilationUnits(
      {
        'Legacy05.sol': SOLIDITY_05_SRC,
        'Modern08.sol': SOLIDITY_08_SRC,
      },
      { allowMultipleCompilationUnits: true },
    );
    expect(plans).toHaveLength(2);

    const projectResult = await manager.compileProject(
      {
        'Legacy05.sol': SOLIDITY_05_SRC,
        'Modern08.sol': SOLIDITY_08_SRC,
      },
      { allowMultipleCompilationUnits: true },
    );
    expect(projectResult.units).toHaveLength(2);
    const versions = projectResult.units.map((u) => u.compilerVersion);
    expect(versions).toContain('0.5.17');
    expect(versions.some((v) => v.startsWith('0.8.'))).toBe(true);
  }, 90_000);

  it('enforces execution timeout isolation on runaway compilation', async () => {
    await expect(
      manager.compile({
        sourceCode: SOLIDITY_08_SRC,
        compilerVersion: '0.8.24',
        timeoutMs: 1,
      }),
    ).rejects.toThrow(CompilerExecutionError);
  }, 15_000);
});
