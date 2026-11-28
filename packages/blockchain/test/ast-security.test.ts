import { describe, expect, it } from 'vitest';
import {
  analyzeSoliditySecurity,
  compileSolidityContract,
  parseSlitherJsonOutput,
  tryRunSlither,
} from '../src';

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
    function crossFnWithdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "Insufficient");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "Fail");
        _debit(msg.sender, amount);
    }
    function _debit(address user, uint256 amount) internal {
        balances[user] -= amount;
    }
    function proxyExec(address target, bytes calldata data) external {
        (bool ok, ) = target.delegatecall(data);
        require(ok, "Delegatecall failed");
    }
}`;

const SAFE_VAULT_CEI_AND_LOCAL_VAR = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeVault {
    address public owner;
    mapping(address => uint256) public balances;
    bool private locked;
    modifier nonReentrant() {
        require(!locked, "Reentrant");
        locked = true;
        _;
        locked = false;
    }
    constructor() { owner = msg.sender; }
    // Safe CEI + local variable assignment after external call (must NOT trigger false-positive reentrancy)
    function withdrawSafe(uint256 amount) external {
        require(balances[msg.sender] >= amount, "Insufficient");
        balances[msg.sender] -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "Fail");
        uint256 localReceipt = amount * 2;
        require(localReceipt >= amount, "Math");
    }
    // Protected by nonReentrant modifier
    function withdrawGuarded(uint256 amount) external nonReentrant {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "Fail");
        balances[msg.sender] -= amount;
    }
    // Comment mentioning selfdestruct(payable(owner)) must NOT trigger AST selfdestruct
    function note() external pure returns (string memory) {
        return "selfdestruct(owner) is only in a string";
    }
}`;

const SELFDESTRUCT_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract Killable {
    address payable public owner;
    constructor() { owner = payable(msg.sender); }
    function kill() external {
        require(msg.sender == owner, "Not owner");
        selfdestruct(owner);
    }
}`;

const UNPROTECTED_INIT_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract BadUpgradeable {
    address public owner;
    function initialize(address _owner) external {
        owner = _owner;
    }
}`;

const PROTECTED_INIT_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract GoodUpgradeable {
    address public owner;
    bool private initialized;
    modifier initializer() {
        require(!initialized, "Already initialized");
        initialized = true;
        _;
    }
    function initialize(address _owner) external initializer {
        owner = _owner;
    }
}`;

const OZ_IMPORT_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
import "@openzeppelin/contracts/access/Ownable.sol";
contract OwnedVault is Ownable {
    uint256 public value;
    constructor() Ownable(msg.sender) {}
    function setValue(uint256 v) external onlyOwner {
        value = v;
    }
}`;

const MULTIFILE_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
import "./Helpers.sol";
contract MainWithHelper {
    function doubleIt(uint256 x) external pure returns (uint256) {
        return Helpers.dbl(x);
    }
}`;

const HELPERS_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
library Helpers {
    function dbl(uint256 x) internal pure returns (uint256) {
        return x * 2;
    }
}`;

describe('AST-Based Solidity Security Analysis & Multi-File Compiler', () => {
  it('detects direct reentrancy, cross-function internal reentrancy, and delegatecall via AST on VulnerableVault', async () => {
    const res = await analyzeSoliditySecurity({
      sourceCode: VULNERABLE_VAULT,
      contractName: 'VulnerableVault',
    });

    const reentrancyFindings = res.findings.filter((f) => f.findingCode === 'CR-VERIFIED-REENTRANCY');
    expect(reentrancyFindings.map((f) => f.affectedFunction)).toEqual(
      expect.arrayContaining(['withdraw', 'crossFnWithdraw']),
    );
    expect(reentrancyFindings.every((f) => f.verificationTier === 'verified' && f.analysisTool === 'solc-ast')).toBe(
      true,
    );

    const delegatecallFinding = res.findings.find(
      (f) => f.findingCode === 'CR-VERIFIED-DELEGATECALL',
    );
    expect(delegatecallFinding).toBeDefined();
    expect(delegatecallFinding?.affectedFunction).toBe('proxyExec');
    expect(delegatecallFinding?.verificationTier).toBe('verified');
  });

  it('produces zero false-positives for CEI, local variable writes after .call, nonReentrant, and strings/comments', async () => {
    const res = await analyzeSoliditySecurity({
      sourceCode: SAFE_VAULT_CEI_AND_LOCAL_VAR,
      contractName: 'SafeVault',
    });

    expect(res.findings.some((f) => f.findingCode === 'CR-VERIFIED-REENTRANCY')).toBe(false);
    expect(res.findings.some((f) => f.findingCode === 'CR-VERIFIED-SELFDESTRUCT')).toBe(false);
    expect(res.findings.some((f) => f.findingCode === 'CR-VERIFIED-UNPROTECTED-INIT')).toBe(false);
  });

  it('detects real selfdestruct via AST', async () => {
    const res = await analyzeSoliditySecurity({
      sourceCode: SELFDESTRUCT_SRC,
      contractName: 'Killable',
    });

    const sd = res.findings.find((f) => f.findingCode === 'CR-VERIFIED-SELFDESTRUCT');
    expect(sd).toBeDefined();
    expect(sd?.affectedFunction).toBe('kill');
    expect(sd?.verificationTier).toBe('verified');
  });

  it('distinguishes unprotected initialize() from initializer-guarded initialize()', async () => {
    const badRes = await analyzeSoliditySecurity({
      sourceCode: UNPROTECTED_INIT_SRC,
      contractName: 'BadUpgradeable',
    });
    expect(badRes.findings.some((f) => f.findingCode === 'CR-VERIFIED-UNPROTECTED-INIT')).toBe(true);

    const goodRes = await analyzeSoliditySecurity({
      sourceCode: PROTECTED_INIT_SRC,
      contractName: 'GoodUpgradeable',
    });
    expect(goodRes.findings.some((f) => f.findingCode === 'CR-VERIFIED-UNPROTECTED-INIT')).toBe(
      false,
    );
  });

  it('compiles OpenZeppelin imports and multi-file additionalSources while blocking path traversal', () => {
    const ozCompiled = compileSolidityContract(OZ_IMPORT_SRC, 'OwnedVault', '0.8.24');
    expect(ozCompiled.contractName).toBe('OwnedVault');
    expect(ozCompiled.ast).toBeTruthy();

    const multiCompiled = compileSolidityContract(MULTIFILE_SRC, 'MainWithHelper', '0.8.24', {
      additionalSources: { './Helpers.sol': HELPERS_SRC },
    });
    expect(multiCompiled.contractName).toBe('MainWithHelper');
    expect(Object.keys(multiCompiled.asts ?? {})).toContain('Helpers.sol');

    const traversalSrc = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
import "@openzeppelin/contracts/../../etc/passwd";
contract Bad {}`;
    expect(() => compileSolidityContract(traversalSrc, 'Bad', '0.8.24')).toThrow();
  });

  it('enforces compilerVersion selection instead of silently ignoring it', () => {
    expect(() => compileSolidityContract(SAFE_VAULT_CEI_AND_LOCAL_VAR, 'SafeVault', '0.8.20')).toThrow(
      /does not match installed solc/,
    );
  });

  it('parses Slither JSON output into verified findings and reports not_installed cleanly when binary is missing', async () => {
    const sampleSlitherJson = JSON.stringify({
      results: {
        detectors: [
          {
            check: 'reentrancy-eth',
            impact: 'High',
            confidence: 'Medium',
            description: 'Reentrancy in VulnerableVault.withdraw(uint256)',
            elements: [{ name: 'withdraw', source_mapping: { lines: [6, 7, 8, 9, 10] } }],
          },
        ],
      },
    });

    const parsed = parseSlitherJsonOutput(sampleSlitherJson, 'VulnerableVault');
    expect(parsed).toHaveLength(1);
    expect(parsed[0].findingCode).toBe('SLITHER-REENTRANCY-ETH');
    expect(parsed[0].verificationTier).toBe('verified');
    expect(parsed[0].analysisTool).toBe('slither');
    expect(parsed[0].lineStart).toBe(6);

    const missingBin = await tryRunSlither(
      SAFE_VAULT_CEI_AND_LOCAL_VAR,
      'nonexistent-slither-binary-xyz',
      'SafeVault',
    );
    expect(missingBin.status).toBe('not_installed');
    expect(missingBin.findings).toEqual([]);

    const analysisWithoutSlither = await analyzeSoliditySecurity({
      sourceCode: SAFE_VAULT_CEI_AND_LOCAL_VAR,
      contractName: 'SafeVault',
      slitherBin: 'nonexistent-slither-binary-xyz',
    });
    expect(analysisWithoutSlither.slitherStatus).toBe('not_installed');
    expect(analysisWithoutSlither.toolsUsed).not.toContain('slither');
  });
});
