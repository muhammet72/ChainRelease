import { describe, expect, it } from 'vitest';
import {
  SECURITY_RULE_CATALOG,
  analyzeSoliditySecurity,
  compileSolidityWithManager,
  type ResolvedDependencyRecord,
} from '../src/index';

interface RuleCorpusCase {
  ruleId: string;
  version?: string;
  vulnerableSrc: string;
  vulnerableContract: string;
  safeSrc: string;
  safeContract: string;
  vulnerableDeps?: ResolvedDependencyRecord[];
  safeDeps?: ResolvedDependencyRecord[];
}

const RULE_CORPUS: RuleCorpusCase[] = [
  // === CATEGORY A: ACCESS CONTROL ===
  {
    ruleId: 'CR-AC-MISSING-GUARD',
    vulnerableContract: 'VulnAC',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnAC {
    address public treasury;
    function updateTreasury(address next) external {
        treasury = next;
    }
}`,
    safeContract: 'SafeAC',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeAC {
    address public owner;
    address public treasury;
    constructor() { owner = msg.sender; }
    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }
    function updateTreasury(address next) external onlyOwner {
        treasury = next;
    }
}`,
  },
  {
    ruleId: 'CR-AC-TX-ORIGIN',
    vulnerableContract: 'VulnTxOrigin',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnTxOrigin {
    address public owner;
    constructor() { owner = msg.sender; }
    function sweep() external {
        require(tx.origin == owner, "no");
    }
}`,
    safeContract: 'SafeMsgSender',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeMsgSender {
    address public owner;
    constructor() { owner = msg.sender; }
    function sweep() external {
        require(msg.sender == owner, "no");
    }
}`,
  },
  {
    ruleId: 'CR-AC-ROLE-ADMIN',
    vulnerableContract: 'VulnRoleAdmin',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnRoleAdmin {
    mapping(address => bool) public admins;
    function grantRole(address user) external {
        admins[user] = true;
    }
}`,
    safeContract: 'SafeRoleAdmin',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeRoleAdmin {
    address public owner;
    mapping(address => bool) public admins;
    constructor() { owner = msg.sender; }
    function grantRole(address user) external {
        require(msg.sender == owner, "not owner");
        admins[user] = true;
    }
}`,
  },
  {
    ruleId: 'CR-AC-OWNERSHIP-SINGLE-STEP',
    vulnerableContract: 'VulnOwn',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnOwn {
    address public owner;
    constructor() { owner = msg.sender; }
    function transferOwnership(address next) external {
        require(msg.sender == owner, "no");
        owner = next;
    }
}`,
    safeContract: 'SafeOwn2Step',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeOwn2Step {
    address public owner;
    address public pendingOwner;
    constructor() { owner = msg.sender; }
    function transferOwnership(address next) external {
        require(msg.sender == owner, "no");
        require(next != address(0), "zero");
        pendingOwner = next;
    }
    function acceptOwnership() external {
        require(msg.sender == pendingOwner, "no");
        owner = pendingOwner;
    }
}`,
  },

  // === CATEGORY B: REENTRANCY (Read-Only) ===
  {
    ruleId: 'CR-REENT-READ-ONLY',
    vulnerableContract: 'VulnReadOnlyReent',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnReadOnlyReent {
    uint256 public totalDeposits;
    uint256 public totalShares;
    function withdraw(uint256 amount) external {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "fail");
        totalDeposits -= amount;
    }
    function getPrice() external view returns (uint256) {
        return totalDeposits;
    }
}`,
    safeContract: 'SafeReadOnly',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeReadOnly {
    uint256 public totalDeposits;
    function deposit(uint256 amount) external {
        totalDeposits += amount;
    }
    function getPrice() external view returns (uint256) {
        return totalDeposits;
    }
}`,
  },

  // === CATEGORY C: ARITHMETIC ===
  {
    ruleId: 'CR-ARITH-LEGACY-OVERFLOW',
    version: '0.6.12',
    vulnerableContract: 'VulnLegacyMath',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.6.12;
contract VulnLegacyMath {
    uint256 public total;
    function add(uint256 x) external {
        total = total + x;
    }
}`,
    safeContract: 'SafeLegacyMath',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.6.12;
library SafeMath {
    function add(uint256 a, uint256 b) internal pure returns (uint256) {
        uint256 c = a + b;
        require(c >= a, "overflow");
        return c;
    }
}
contract SafeLegacyMath {
    using SafeMath for uint256;
    uint256 public total;
    function add(uint256 x) external {
        total = total.add(x);
    }
}`,
  },
  {
    ruleId: 'CR-ARITH-UNSAFE-UNCHECKED',
    vulnerableContract: 'VulnUnchecked',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnUnchecked {
    uint256 public total;
    function sub(uint256 x) external {
        unchecked {
            total = total - x;
        }
    }
}`,
    safeContract: 'SafeChecked',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeChecked {
    uint256 public total;
    function sub(uint256 x) external {
        total = total - x;
    }
}`,
  },
  {
    ruleId: 'CR-ARITH-DIV-BEFORE-MUL',
    vulnerableContract: 'VulnPrecision',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnPrecision {
    function calc(uint256 a, uint256 b, uint256 c) external pure returns (uint256) {
        require(b > 0, "zero");
        return (a / b) * c;
    }
}`,
    safeContract: 'SafePrecision',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafePrecision {
    function calc(uint256 a, uint256 b, uint256 c) external pure returns (uint256) {
        require(b > 0, "zero");
        return (a * c) / b;
    }
}`,
  },
  {
    ruleId: 'CR-ARITH-DIV-ZERO',
    vulnerableContract: 'VulnDivZero',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnDivZero {
    function split(uint256 amount, uint256 parts) external pure returns (uint256) {
        return amount / parts;
    }
}`,
    safeContract: 'SafeDivZero',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeDivZero {
    function split(uint256 amount, uint256 parts) external pure returns (uint256) {
        require(parts > 0, "zero");
        return amount / parts;
    }
}`,
  },
  {
    ruleId: 'CR-ARITH-ROUNDING',
    vulnerableContract: 'VulnRound',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnRound {
    function convertToShares(uint256 assets, uint256 rate) external pure returns (uint256) {
        require(rate > 0, "zero");
        return assets / rate;
    }
}`,
    safeContract: 'SafeRound',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeRound {
    function convertToShares(uint256 assets, uint256 rate) external pure returns (uint256) {
        require(rate > 0, "zero");
        uint256 shares = assets / rate;
        require(shares > 0, "zero shares");
        return shares;
    }
}`,
  },

  // === CATEGORY D: EXTERNAL INTERACTIONS ===
  {
    ruleId: 'CR-EXT-UNCHECKED-RETURN',
    vulnerableContract: 'VulnUncheckedCall',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnUncheckedCall {
    function ping(address payable to) external {
        to.send(1);
    }
}`,
    safeContract: 'SafeCheckedCall',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeCheckedCall {
    function ping() external {
        (bool ok, ) = msg.sender.call{value: 0}("");
        require(ok, "fail");
    }
}`,
  },
  {
    ruleId: 'CR-EXT-UNTRUSTED-CALL',
    vulnerableContract: 'VulnUntrusted',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnUntrusted {
    function forward(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok, "fail");
    }
}`,
    safeContract: 'SafeTrusted',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeTrusted {
    address public owner;
    constructor() { owner = msg.sender; }
    function forward(address target, bytes calldata data) external {
        require(msg.sender == owner, "no");
        (bool ok, ) = target.call(data);
        require(ok, "fail");
    }
}`,
  },
  {
    ruleId: 'CR-EXT-UNSAFE-LOWLEVEL',
    vulnerableContract: 'VulnTransfer',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnTransfer {
    function pay(address payable to) external payable {
        to.transfer(msg.value);
    }
}`,
    safeContract: 'SafeCallPay',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeCallPay {
    function pay() external payable {
        (bool ok, ) = msg.sender.call{value: msg.value}("");
        require(ok, "fail");
    }
}`,
  },

  // === CATEGORY E: SIGNATURE SECURITY ===
  {
    ruleId: 'CR-SIG-REPLAY',
    vulnerableContract: 'VulnSig',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnSig {
    address public signer;
    constructor(address s) { signer = s; }
    function claim(bytes32 digest, uint8 v, bytes32 r, bytes32 s) external view returns (bool) {
        address rec = ecrecover(digest, v, r, s);
        return rec == signer;
    }
}`,
    safeContract: 'SafeSig',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeSig {
    address public signer;
    mapping(bytes32 => bool) public used;
    bytes32 public immutable DOMAIN_SEPARATOR;
    constructor(address s) {
        signer = s;
        DOMAIN_SEPARATOR = keccak256(abi.encode(block.chainid, address(this)));
    }
    function claim(bytes32 digest, uint8 v, bytes32 r, bytes32 s) external {
        require(uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0, "malleable");
        require(!used[digest], "replayed");
        used[digest] = true;
        address rec = ecrecover(digest, v, r, s);
        require(rec != address(0) && rec == signer, "bad sig");
    }
}`,
  },
  {
    ruleId: 'CR-SIG-ECRECOVER-ZERO',
    vulnerableContract: 'VulnSigZero',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnSigZero {
    address public signer;
    function verify(bytes32 h, uint8 v, bytes32 r, bytes32 s) external view returns (bool) {
        return ecrecover(h, v, r, s) == signer;
    }
}`,
    safeContract: 'SafeSigZero',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeSigZero {
    address public signer;
    function verify(bytes32 h, uint8 v, bytes32 r, bytes32 s) external view returns (bool) {
        address rec = ecrecover(h, v, r, s);
        require(rec != address(0), "zero");
        return rec == signer;
    }
}`,
  },

  // === CATEGORY F: DENIAL OF SERVICE ===
  {
    ruleId: 'CR-DOS-UNBOUNDED-LOOP',
    vulnerableContract: 'VulnLoop',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnLoop {
    address[] public users;
    uint256 public count;
    function sumAll() external {
        for (uint256 i = 0; i < users.length; i++) {
            count += 1;
        }
    }
}`,
    safeContract: 'SafeBoundedLoop',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeBoundedLoop {
    uint256 public count;
    function sumBatch(uint256 limit) external {
        require(limit <= 50, "cap");
        for (uint256 i = 0; i < limit; i++) {
            count += 1;
        }
    }
}`,
  },
  {
    ruleId: 'CR-DOS-EXTERNAL-CALL-LOOP',
    vulnerableContract: 'VulnCallLoop',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnCallLoop {
    function payoutAll(address payable[] calldata recipients) external payable {
        for (uint256 i = 0; i < recipients.length; i++) {
            (bool ok, ) = recipients[i].call{value: 1}("");
            require(ok, "fail");
        }
    }
}`,
    safeContract: 'SafePullPayout',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafePullPayout {
    mapping(address => uint256) public owed;
    function credit(address[] calldata recipients) external {
        for (uint256 i = 0; i < recipients.length; i++) {
            owed[recipients[i]] += 1;
        }
    }
}`,
  },
  {
    ruleId: 'CR-DOS-PUSH-WITHDRAWAL',
    vulnerableContract: 'VulnAuction',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnAuction {
    address payable public highestBidder;
    uint256 public highestBid;
    function bid() external payable {
        require(msg.value > highestBid, "low");
        if (highestBidder != address(0)) {
            highestBidder.transfer(highestBid);
        }
        highestBidder = payable(msg.sender);
        highestBid = msg.value;
    }
}`,
    safeContract: 'SafeAuction',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeAuction {
    address public highestBidder;
    uint256 public highestBid;
    mapping(address => uint256) public pendingReturns;
    function bid() external payable {
        require(msg.value > highestBid, "low");
        if (highestBidder != address(0)) {
            pendingReturns[highestBidder] += highestBid;
        }
        highestBidder = msg.sender;
        highestBid = msg.value;
    }
}`,
  },

  // === CATEGORY G: OTHER SECURITY AREAS ===
  {
    ruleId: 'CR-MISC-WEAK-RANDOMNESS',
    vulnerableContract: 'VulnRand',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnRand {
    function draw() external view returns (uint256) {
        return uint256(keccak256(abi.encodePacked(block.timestamp, msg.sender))) % 100;
    }
}`,
    safeContract: 'SafeRand',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeRand {
    function hashSeed(bytes32 vrfSeed, uint256 salt) external pure returns (uint256) {
        return uint256(keccak256(abi.encode(vrfSeed, salt))) % 100;
    }
}`,
  },
  {
    ruleId: 'CR-MISC-TIMESTAMP-DEP',
    vulnerableContract: 'VulnTime',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnTime {
    uint256 public deadline;
    function execute() external view returns (bool) {
        require(block.timestamp >= deadline, "early");
        return true;
    }
}`,
    safeContract: 'SafeBlockNum',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeBlockNum {
    uint256 public targetBlock;
    function execute() external view returns (bool) {
        require(block.number >= targetBlock, "early");
        return true;
    }
}`,
  },
  {
    ruleId: 'CR-MISC-SPOT-ORACLE',
    vulnerableContract: 'VulnOracle',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
interface IPair { function getReserves() external view returns (uint112, uint112, uint32); }
contract VulnOracle {
    function spotPrice(IPair pair) external view returns (uint256) {
        (uint112 r0, uint112 r1, ) = pair.getReserves();
        return uint256(r0) * 1e18 / uint256(r1);
    }
}`,
    safeContract: 'SafeOracle',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
interface IFeed { function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80); }
contract SafeOracle {
    function safePrice(IFeed feed) external view returns (int256) {
        (, int256 answer, , , ) = feed.latestRoundData();
        return answer;
    }
}`,
  },
  {
    ruleId: 'CR-MISC-FLASHLOAN-BALANCE',
    vulnerableContract: 'VulnFlash',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnFlash {
    function mintShares(uint256 amount) external view returns (uint256) {
        return amount + address(this).balance;
    }
}`,
    safeContract: 'SafeFlash',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeFlash {
    uint256 public trackedAssets;
    function mintShares(uint256 amount) external view returns (uint256) {
        return amount + trackedAssets;
    }
}`,
  },
  {
    ruleId: 'CR-MISC-UNSAFE-ERC20',
    vulnerableContract: 'VulnERC20',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
interface IERC20 { function transfer(address to, uint256 amount) external returns (bool); }
contract VulnERC20 {
    function sendTokens(IERC20 token, address to, uint256 amt) external {
        token.transfer(to, amt);
    }
}`,
    safeContract: 'SafeERC20Caller',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
interface IERC20 { function transfer(address to, uint256 amount) external returns (bool); }
contract SafeERC20Caller {
    function sendTokens(IERC20 token, address to, uint256 amt) external {
        bool ok = token.transfer(to, amt);
        require(ok, "erc20 fail");
    }
}`,
  },
  {
    ruleId: 'CR-MISC-STORAGE-COLLISION',
    vulnerableContract: 'VulnUpgradeable',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnUpgradeable {
    address public owner;
    uint256 public value;
    bool private _init;
    modifier initializer() { require(!_init, "init"); _init = true; _; }
    function initialize(address o) external initializer { owner = o; }
}`,
    safeContract: 'SafeUpgradeable',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeUpgradeable {
    address public owner;
    uint256 public value;
    bool private _init;
    uint256[50] private __gap;
    modifier initializer() { require(!_init, "init"); _init = true; _; }
    function initialize(address o) external initializer { owner = o; }
}`,
  },
  {
    ruleId: 'CR-MISC-DANGEROUS-FALLBACK',
    vulnerableContract: 'VulnFallback',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VulnFallback {
    address public owner;
    fallback() external payable {
        owner = msg.sender;
    }
}`,
    safeContract: 'SafeFallback',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeFallback {
    receive() external payable {
        revert("No ETH");
    }
}`,
  },
  {
    ruleId: 'CR-MISC-DEPENDENCY-SECURITY',
    vulnerableContract: 'DepContract',
    vulnerableSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract DepContract { uint256 public x; }`,
    safeContract: 'DepContract',
    safeSrc: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract DepContract { uint256 public x; }`,
    vulnerableDeps: [
      {
        name: '@openzeppelin/contracts',
        version: '4.5.0',
        lockfileVersion: '4.5.0',
        source: 'project_node_modules',
        files: [],
        aggregateHash: '0x1111',
      },
    ],
    safeDeps: [
      {
        name: '@openzeppelin/contracts',
        version: '5.6.1',
        lockfileVersion: '5.6.1',
        source: 'host_openzeppelin',
        files: [],
        aggregateHash: '0x2222',
      },
    ],
  },
];

describe('Task 05 — Complete Security Detection Rule Engine (Categories A–G, Positive/Negative & FP/FN Corpus)', () => {
  it('registers complete rule metadata for all general-purpose security categories A–G', () => {
    const categories = new Set(SECURITY_RULE_CATALOG.map((r) => r.category));
    expect(categories).toEqual(
      new Set([
        'access-control',
        'reentrancy',
        'arithmetic',
        'external-interactions',
        'signature-security',
        'denial-of-service',
        'other-security',
      ]),
    );
    expect(SECURITY_RULE_CATALOG.length).toBeGreaterThanOrEqual(30);
    const ids = SECURITY_RULE_CATALOG.map((r) => r.ruleId);
    expect(new Set(ids).size).toBe(ids.length); // All rule IDs unique
  });

  it('passes positive and negative corpus tests across all Categories A–G with 0 false negatives and 0 false positives on target rules', async () => {
    let truePositives = 0;
    let falseNegatives = 0;
    let trueNegatives = 0;
    let falsePositives = 0;

    for (const tc of RULE_CORPUS) {
      const version = tc.version ?? '0.8.24';
      const vulnCompiled =
        version !== '0.8.24'
          ? await compileSolidityWithManager({
              sourceCode: tc.vulnerableSrc,
              targetContractName: tc.vulnerableContract,
              compilerVersion: version,
            })
          : undefined;
      const vulnRes = await analyzeSoliditySecurity({
        sourceCode: tc.vulnerableSrc,
        contractName: tc.vulnerableContract,
        compilerVersion: version,
        compiled: vulnCompiled,
        dependencies: tc.vulnerableDeps,
      });

      const posHit = vulnRes.findings.find((f) => f.ruleId === tc.ruleId);
      if (posHit) {
        truePositives += 1;
        expect(posHit.evidence.length).toBeGreaterThan(0);
        expect(posHit.remediation.length).toBeGreaterThan(0);
        expect(posHit.line).toBeGreaterThan(0);
      } else {
        falseNegatives += 1;
      }
      expect(posHit, `Expected positive detection for ${tc.ruleId}`).toBeDefined();

      const safeCompiled =
        version !== '0.8.24'
          ? await compileSolidityWithManager({
              sourceCode: tc.safeSrc,
              targetContractName: tc.safeContract,
              compilerVersion: version,
            })
          : undefined;
      const safeRes = await analyzeSoliditySecurity({
        sourceCode: tc.safeSrc,
        contractName: tc.safeContract,
        compilerVersion: version,
        compiled: safeCompiled,
        dependencies: tc.safeDeps,
      });

      const negHit = safeRes.findings.find((f) => f.ruleId === tc.ruleId);
      if (!negHit) {
        trueNegatives += 1;
      } else {
        falsePositives += 1;
      }
      expect(negHit, `Unexpected false positive for ${tc.ruleId} on safe contract`).toBeUndefined();
    }

    expect(truePositives).toBe(RULE_CORPUS.length);
    expect(trueNegatives).toBe(RULE_CORPUS.length);
    expect(falseNegatives).toBe(0);
    expect(falsePositives).toBe(0);
  }, 120_000);

  it('detects CR-SIG-NO-DOMAIN-SEP, CR-SIG-MALLEABILITY, and CR-MISC-COMPILER-BUG on affected versions and passes negative checks', async () => {
    // 0.8.13 has known high-severity compiler bugs; 0.8.39 has 0 known bugs
    const src13 = `// SPDX-License-Identifier: MIT\npragma solidity 0.8.13;\ncontract V13 { uint256 public a; }`;
    const c13 = await compileSolidityWithManager({
      sourceCode: src13,
      targetContractName: 'V13',
      compilerVersion: '0.8.13',
    });
    const res13 = await analyzeSoliditySecurity({
      sourceCode: src13,
      contractName: 'V13',
      compilerVersion: '0.8.13',
      compiled: c13,
    });
    expect(res13.findings.some((f) => f.ruleId === 'CR-MISC-COMPILER-BUG')).toBe(true);

    const src39 = `// SPDX-License-Identifier: MIT\npragma solidity 0.8.39;\ncontract V39 { uint256 public a; }`;
    const c39 = await compileSolidityWithManager({
      sourceCode: src39,
      targetContractName: 'V39',
      compilerVersion: '0.8.39',
    });
    const res39 = await analyzeSoliditySecurity({
      sourceCode: src39,
      contractName: 'V39',
      compilerVersion: '0.8.39',
      compiled: c39,
    });
    expect(res39.findings.some((f) => f.ruleId === 'CR-MISC-COMPILER-BUG')).toBe(false);

    // Signature domain separator & malleability positive + negative
    const sigCase = RULE_CORPUS.find((c) => c.ruleId === 'CR-SIG-REPLAY')!;
    const vulnSigRes = await analyzeSoliditySecurity({
      sourceCode: sigCase.vulnerableSrc,
      contractName: sigCase.vulnerableContract,
      compilerVersion: '0.8.24',
    });
    expect(vulnSigRes.findings.some((f) => f.ruleId === 'CR-SIG-NO-DOMAIN-SEP')).toBe(true);
    expect(vulnSigRes.findings.some((f) => f.ruleId === 'CR-SIG-MALLEABILITY')).toBe(true);

    const safeSigRes = await analyzeSoliditySecurity({
      sourceCode: sigCase.safeSrc,
      contractName: sigCase.safeContract,
      compilerVersion: '0.8.24',
    });
    expect(safeSigRes.findings.some((f) => f.ruleId === 'CR-SIG-NO-DOMAIN-SEP')).toBe(false);
    expect(safeSigRes.findings.some((f) => f.ruleId === 'CR-SIG-MALLEABILITY')).toBe(false);
  }, 60_000);
});
