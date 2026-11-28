import fs from 'node:fs';
import path from 'node:path';
import {
  CompilerManager,
  getCompilerCatalogue,
  listSupportedCompilerVersions,
} from '../dist/index.js';

function sampleSourceForVersion(version) {
  const [maj, min] = version.split('.').map(Number);
  if (maj === 0 && min === 4) {
    return `pragma solidity ${version};
contract MatrixSample {
    uint256 public value;
    function setValue(uint256 v) public { value = v; }
}`;
  }
  if (maj === 0 && min === 5) {
    return `pragma solidity ${version};
contract MatrixSample {
    uint256 public value;
    function setValue(uint256 v) external { value = v; }
}`;
  }
  return `// SPDX-License-Identifier: MIT
pragma solidity ${version};
contract MatrixSample {
    uint256 public value;
    function setValue(uint256 v) external { value = v; }
}`;
}

const DEFAULT_MATRIX_VERSIONS = [
  '0.4.0',
  '0.4.11',
  '0.4.18',
  '0.4.24',
  '0.4.26',
  '0.5.0',
  '0.5.12',
  '0.5.17',
  '0.6.0',
  '0.6.8',
  '0.6.12',
  '0.7.0',
  '0.7.4',
  '0.7.6',
  '0.8.0',
  '0.8.13',
  '0.8.19',
  '0.8.24',
  '0.8.28',
  '0.8.30',
];

async function main() {
  const catalogue = getCompilerCatalogue();
  const allVersions = listSupportedCompilerVersions();
  const runAll = process.argv.includes('--all');
  const latest = catalogue.latestRelease;

  const targetVersions = runAll
    ? allVersions
    : Array.from(new Set([...DEFAULT_MATRIX_VERSIONS, latest])).filter((v) =>
        allVersions.includes(v),
      );

  const manager = new CompilerManager({ timeoutMs: 45_000, memoryLimitMb: 512 });
  const results = [];

  for (const version of targetVersions) {
    const start = Date.now();
    try {
      const compiled = await manager.compile({
        sourceCode: sampleSourceForVersion(version),
        targetContractName: 'MatrixSample',
        compilerVersion: version,
      });
      const elapsedMs = Date.now() - start;
      results.push({
        version,
        status: 'PASS',
        commit: compiled.compilerCommit,
        sha256: compiled.compilerIntegrity.sha256,
        source: compiled.compilerIntegrity.source,
        abiCount: compiled.abi.length,
        hasAst: Boolean(compiled.ast),
        hasStorageLayout: (compiled.storageLayout?.storage?.length ?? 0) > 0,
        hasMetadata: Boolean(compiled.metadata),
        hasSourceMap: Boolean(compiled.sourceMappings.runtimeSourceMap),
        knownBugs: compiled.knownCompilerBugs.length,
        elapsedMs,
        error: null,
      });
      console.log(
        `[PASS] solc ${version} (${compiled.compilerCommit}, ${compiled.compilerIntegrity.source}, ${elapsedMs}ms, bugs=${compiled.knownCompilerBugs.length})`,
      );
    } catch (err) {
      const elapsedMs = Date.now() - start;
      const msg = err instanceof Error ? err.message : String(err);
      results.push({
        version,
        status: 'FAIL',
        commit: catalogue.releases[version]?.commit ?? 'unknown',
        sha256: catalogue.releases[version]?.sha256 ?? 'unknown',
        source: 'error',
        abiCount: 0,
        hasAst: false,
        hasStorageLayout: false,
        hasMetadata: false,
        hasSourceMap: false,
        knownBugs: 0,
        elapsedMs,
        error: msg,
      });
      console.error(`[FAIL] solc ${version} (${elapsedMs}ms): ${msg}`);
    }
  }

  const passed = results.filter((r) => r.status === 'PASS');
  const failed = results.filter((r) => r.status === 'FAIL');
  const testedSet = new Set(results.map((r) => r.version));
  const untestedVersions = allVersions.filter((v) => !testedSet.has(v));

  const lines = [
    '# ChainRelease — Solidity Compiler Compatibility Matrix',
    '',
    `> **Executed At**: ${new Date().toISOString()}`,
    `> **Official Catalogue Source**: \`${catalogue.source}\``,
    `> **Supported Stable Range**: \`${catalogue.minSupportedVersion}\` through \`${catalogue.latestRelease}\` (**${allVersions.length}** official stable releases)`,
    `> **Executed in This Run**: **${results.length}** versions (**${passed.length} PASS**, **${failed.length} FAIL**) | **Catalogued (Not Executed in This Run)**: **${untestedVersions.length}** versions`,
    '',
    '## 1. Executed Compiler Releases (Real Isolated Compilation Evidence)',
    '',
    '| Version | Status | Commit | Binary Source | ABI | AST | Storage Layout | Metadata | Source Map | Known Bugs | Duration | Error |',
    '| :--- | :-: | :--- | :--- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :--- |',
    ...results.map(
      (r) =>
        `| \`${r.version}\` | **${r.status}** | \`${r.commit}\` | \`${r.source}\` | ${r.abiCount} | ${r.hasAst ? 'Yes' : 'No'} | ${r.hasStorageLayout ? 'Yes' : 'N/A (<0.5.13)'} | ${r.hasMetadata ? 'Yes' : 'N/A (<0.4.7)'} | ${r.hasSourceMap ? 'Yes' : 'No'} | ${r.knownBugs} | ${r.elapsedMs}ms | ${r.error ? r.error.replace(/\|/g, '/') : '—'} |`,
    ),
    '',
    '## 2. Official Catalogued Releases Not Executed in This Run',
    '',
    `The following **${untestedVersions.length}** official stable releases are present in the verified SHA-256/Keccak-256 catalogue (\`packages/blockchain/src/compiler-catalogue-data.json\`) and supported by \`CompilerManager\`, but were **not** executed in this matrix run (run \`node packages/blockchain/scripts/run-compatibility-matrix.mjs --all\` to test every single release):`,
    '',
    untestedVersions.map((v) => `\`${v}\``).join(', '),
    '',
  ];

  const outPath = path.resolve(process.cwd(), 'docs/SOLIDITY-COMPATIBILITY-MATRIX.md');
  fs.writeFileSync(outPath, lines.join('\n'), 'utf8');
  console.log(`\nWrote ${outPath} (${passed.length}/${results.length} PASS, ${failed.length} FAIL)`);

  if (failed.length > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
