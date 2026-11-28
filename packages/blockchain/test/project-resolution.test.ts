import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import {
  IncompatibleDependencyError,
  MissingDependencyError,
  ProjectResourceLimitError,
  ProjectSecurityError,
  ZipSecurityError,
  compileSolidityProjectPackage,
  createZipBuffer,
  extractZipBufferSafely,
  loadProjectFromDirectory,
  resolveSolidityProject,
} from '../src/index';

const FOUNDRY_PROJECT_FILES: Record<string, string> = {
  'foundry.toml': `
[profile.default]
src = "src"
libs = ["lib"]
solc_version = "0.8.24"
optimizer = true
optimizer_runs = 300
evm_version = "paris"
remappings = [
  "@oz4/=lib/openzeppelin-contracts/contracts/",
  "@ifaces/=interfaces/"
]
`,
  'remappings.txt': `@libs/=libraries/\n`,
  'lib/openzeppelin-contracts/package.json': JSON.stringify({
    name: '@openzeppelin/contracts',
    version: '4.9.6',
  }),
  'lib/openzeppelin-contracts/contracts/access/OwnableV4.sol': `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
abstract contract OwnableV4 {
    address private _owner;
    constructor() { _owner = msg.sender; }
    modifier onlyOwner() { require(msg.sender == _owner, "OwnableV4: not owner"); _; }
    function owner() public view returns (address) { return _owner; }
}`,
  'interfaces/ITreasury.sol': `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface ITreasury {
    function totalDeposited() external view returns (uint256);
    function deposit(uint256 amount) external;
}`,
  'libraries/FeeMath.sol': `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
library FeeMath {
    function applyFee(uint256 amount, uint256 bps) internal pure returns (uint256) {
        return amount - ((amount * bps) / 10000);
    }
}`,
  'libraries/ExternalCalc.sol': `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
library ExternalCalc {
    function addBonus(uint256 a, uint256 b) external pure returns (uint256) {
        return a + b;
    }
}`,
  'src/BaseTreasury.sol': `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "@oz4/access/OwnableV4.sol";
import "@ifaces/ITreasury.sol";
abstract contract BaseTreasury is OwnableV4, ITreasury {
    uint256 internal _total;
    function totalDeposited() external view override returns (uint256) {
        return _total;
    }
}`,
  'src/TreasuryVault.sol': `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "./BaseTreasury.sol";
import "@libs/FeeMath.sol";
import "@libs/ExternalCalc.sol";
contract TreasuryVault is BaseTreasury {
    using FeeMath for uint256;
    uint256 public feeBps = 50;
    function deposit(uint256 amount) external override onlyOwner {
        uint256 net = amount.applyFee(feeBps);
        _total = ExternalCalc.addBonus(_total, net);
    }
}`,
};

const HARDHAT_PROJECT_FILES: Record<string, string> = {
  'package.json': JSON.stringify({
    name: 'hardhat-treasury-demo',
    dependencies: {
      '@openzeppelin/contracts': '^5.1.0',
    },
  }),
  'package-lock.json': JSON.stringify({
    name: 'hardhat-treasury-demo',
    lockfileVersion: 3,
    packages: {
      'node_modules/@openzeppelin/contracts': { version: '5.6.1' },
    },
  }),
  'hardhat.config.ts': `
export default {
  solidity: {
    version: "0.8.24",
    settings: {
      optimizer: { enabled: true, runs: 250 },
      evmVersion: "paris"
    }
  },
  paths: { sources: "./contracts" }
};
`,
  'shared-interfaces/IVault.sol': `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
interface IVault {
    function deposit(uint256 amount) external;
}`,
  'contracts/HardhatVault.sol': `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import "@openzeppelin/contracts/access/Ownable.sol";
import "../shared-interfaces/IVault.sol";
contract HardhatVault is Ownable, IVault {
    uint256 public total;
    constructor() Ownable(msg.sender) {}
    function deposit(uint256 amount) external override onlyOwner {
        total += amount;
    }
}`,
};

describe('Task 03 — Multi-File Project Import, Dependency Resolution, Safe ZIP & Reproducible Build Manifests', () => {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'chainrelease-proj-test-'));

  afterAll(() => {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  });

  it('compiles a real Foundry project with remappings, interfaces, local & linked libraries, inheritance, and bundled OpenZeppelin v4.9.6', async () => {
    const res = await compileSolidityProjectPackage({
      files: FOUNDRY_PROJECT_FILES,
      entryFile: 'src/TreasuryVault.sol',
      targetContractName: 'TreasuryVault',
      compilerConfig: {
        libraries: {
          'libraries/ExternalCalc.sol': {
            ExternalCalc: '0x2222222222222222222222222222222222222222',
          },
        },
      },
    });

    expect(res.graph.metadata.layout).toBe('foundry');
    expect(res.graph.metadata.sourceDirectories).toEqual(['interfaces', 'libraries', 'src']);
    expect(res.compiled.contractName).toBe('TreasuryVault');
    expect(res.compiled.compilerVersion).toContain('0.8.24');
    expect(res.compiled.creationBytecode).not.toContain('__$'); // External library linked
    expect(res.compiled.asts && Object.keys(res.compiled.asts).length).toBeGreaterThanOrEqual(5);

    // Bundled OZ 4.9.6 dependency recorded with exact version & file hashes
    const ozDep = res.buildManifest.dependencies.find((d) => d.name === 'openzeppelin-contracts');
    expect(ozDep).toBeDefined();
    expect(ozDep?.version).toBe('4.9.6');
    expect(ozDep?.source).toBe('project_lib');
    expect(ozDep?.files[0].sha256).toMatch(/^0x[a-f0-9]{64}$/);

    // Reproducible build manifest preserves remappings, linked libraries, settings, and deterministic hash
    expect(res.buildManifest.remappings).toContain('@oz4/=lib/openzeppelin-contracts/contracts/');
    expect(res.buildManifest.linkedLibraries['libraries/ExternalCalc.sol']?.ExternalCalc).toBe(
      '0x2222222222222222222222222222222222222222',
    );
    expect(res.buildManifest.buildManifestHash).toMatch(/^0x[a-f0-9]{64}$/);
  }, 60_000);

  it('compiles a real Hardhat project with multiple source directories, package-lock.json tracking, and host OpenZeppelin v5.1.0', async () => {
    const res = await compileSolidityProjectPackage({
      files: HARDHAT_PROJECT_FILES,
      entryFile: 'contracts/HardhatVault.sol',
      targetContractName: 'HardhatVault',
    });

    expect(res.graph.metadata.layout).toBe('hardhat');
    expect(res.graph.metadata.sourceDirectories).toEqual(['contracts', 'shared-interfaces']);
    expect(res.compiled.contractName).toBe('HardhatVault');
    expect(res.buildManifest.lockfiles).toHaveLength(1);
    expect(res.buildManifest.lockfiles[0].path).toBe('package-lock.json');

    const ozDep = res.buildManifest.dependencies.find((d) => d.name === '@openzeppelin/contracts');
    expect(ozDep?.source).toBe('host_openzeppelin');
    expect(ozDep?.lockfileVersion).toBe('5.6.1');
    expect(ozDep?.files.length).toBeGreaterThanOrEqual(2); // Ownable.sol + Context.sol
  }, 60_000);

  it('imports a real project from a safe ZIP archive and disk directory with identical reproducible build manifest hashes', async () => {
    const wrappedZip = createZipBuffer(
      Object.fromEntries(
        Object.entries(HARDHAT_PROJECT_FILES).map(([k, v]) => [`my-hardhat-repo-main/${k}`, v]),
      ),
    );

    const zipRes = await compileSolidityProjectPackage({
      zipBuffer: wrappedZip,
      entryFile: 'contracts/HardhatVault.sol',
      targetContractName: 'HardhatVault',
    });

    const projDir = path.join(tempRoot, 'hardhat-disk');
    for (const [relPath, content] of Object.entries(HARDHAT_PROJECT_FILES)) {
      const dest = path.join(projDir, relPath);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, content, 'utf8');
    }

    const dirRes = await compileSolidityProjectPackage({
      directoryPath: projDir,
      entryFile: 'contracts/HardhatVault.sol',
      targetContractName: 'HardhatVault',
    });

    expect(zipRes.buildManifest.buildManifestHash).toBe(dirRes.buildManifest.buildManifestHash);
    expect(zipRes.compiled.runtimeBytecodeHash).toBe(dirRes.compiled.runtimeBytecodeHash);
  }, 60_000);

  it('blocks malicious ZIP archives (Zip Slip, absolute paths, symlinks, ZIP bombs, excessive entry counts)', () => {
    const zipSlip = createZipBuffer({ '../../etc/passwd': 'root:x:0:0' });
    expect(() => extractZipBufferSafely(zipSlip)).toThrow(ZipSecurityError);

    const absZip = createZipBuffer({ '/etc/shadow': 'secret' });
    expect(() => extractZipBufferSafely(absZip)).toThrow(ZipSecurityError);

    const winAbsZip = createZipBuffer({ 'C:\\Windows\\win.ini': 'secret' });
    expect(() => extractZipBufferSafely(winAbsZip)).toThrow(ZipSecurityError);

    const symlinkZip = createZipBuffer(
      { 'contracts/Link.sol': '/etc/passwd' },
      { unixModeOverrides: { 'contracts/Link.sol': 0o120777 } },
    );
    expect(() => extractZipBufferSafely(symlinkZip)).toThrow(ZipSecurityError);

    // Highly compressible payload triggering ZIP bomb ratio guard
    const bombZip = createZipBuffer({ 'contracts/Bomb.sol': 'A'.repeat(200_000) });
    expect(() =>
      extractZipBufferSafely(bombZip, { maxCompressionRatio: 20 }),
    ).toThrow(ZipSecurityError);

    const tooManyFilesZip = createZipBuffer({
      'a.sol': '1',
      'b.sol': '2',
      'c.sol': '3',
    });
    expect(() => extractZipBufferSafely(tooManyFilesZip, { maxFiles: 2 })).toThrow(
      ZipSecurityError,
    );
  });

  it('rejects missing dependencies, incompatible OpenZeppelin versions, escaping relative imports, and resource limit violations', () => {
    // Missing dependency
    expect(() =>
      resolveSolidityProject({
        'src/A.sol': 'pragma solidity ^0.8.24; import "@missing/pkg/Foo.sol"; contract A {}',
      }),
    ).toThrow(MissingDependencyError);

    // Incompatible declared OpenZeppelin version when not bundled
    expect(() =>
      resolveSolidityProject({
        'package.json': JSON.stringify({
          dependencies: { '@openzeppelin/contracts': '^4.9.0' },
        }),
        'src/A.sol':
          'pragma solidity ^0.8.24; import "@openzeppelin/contracts/access/Ownable.sol"; contract A {}',
      }),
    ).toThrow(IncompatibleDependencyError);

    // Relative import escaping project root
    expect(() =>
      resolveSolidityProject({
        'src/A.sol': 'pragma solidity ^0.8.24; import "../../../etc/passwd"; contract A {}',
      }),
    ).toThrow(ProjectSecurityError);

    // Absolute import path
    expect(() =>
      resolveSolidityProject({
        'src/A.sol': 'pragma solidity ^0.8.24; import "/etc/passwd"; contract A {}',
      }),
    ).toThrow(ProjectSecurityError);

    // Resource limits
    expect(() =>
      resolveSolidityProject(HARDHAT_PROJECT_FILES, {
        limits: { maxTotalBytes: 50 },
      }),
    ).toThrow(ProjectResourceLimitError);

    expect(() =>
      resolveSolidityProject(HARDHAT_PROJECT_FILES, {
        limits: { maxDependencyFiles: 1 },
      }),
    ).toThrow(ProjectResourceLimitError);

    // Symlink inside disk directory rejected
    const symDir = path.join(tempRoot, 'symlink-proj');
    fs.mkdirSync(symDir, { recursive: true });
    fs.writeFileSync(path.join(symDir, 'Real.sol'), 'pragma solidity ^0.8.24; contract Real {}');
    fs.symlinkSync(path.join(symDir, 'Real.sol'), path.join(symDir, 'Link.sol'));
    expect(() => loadProjectFromDirectory(symDir)).toThrow(ProjectSecurityError);
  });
});
