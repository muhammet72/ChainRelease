import { describe, expect, it } from 'vitest';
import {
  analyzeSoliditySecurity,
  detectUpgradeableFamily,
} from '../src/index';

describe('Task 07 — Contract Standards & Protocol-Aware Analysis', () => {
  it('analyzes ordinary contracts, libraries, and name-spoofed contracts without falsely classifying them as proxies or compliant standards', async () => {
    const ordinarySrc = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract FakeERC20Proxy {
    uint256 public counter;
    function inc() external { counter += 1; }
}`;
    const res = await analyzeSoliditySecurity({
      sourceCode: ordinarySrc,
      contractName: 'FakeERC20Proxy',
      compilerVersion: '0.8.24',
    });

    const proto = res.protocolAnalysis!;
    expect(proto.classification.detectedCategory).toBe('general');
    expect(proto.classification.isProxy).toBe(false);
    expect(proto.classification.upgradeableFamily).toBe('none');
    expect(proto.standards.every((s) => s.status === 'not_applicable')).toBe(true);
    expect(res.findings.some((f) => f.ruleId.startsWith('CR-PROXY-'))).toBe(false);
    expect(res.findings.some((f) => f.ruleId.startsWith('CR-ERC20-'))).toBe(false);
    expect(proto.manualReviewChecklist.length).toBeGreaterThan(0);
    expect(proto.testTemplate).toContain('FakeERC20Proxy');
  });

  it('distinguishes compliant ERC-20, non-compliant ERC-20, ERC-721, and ERC-1155 using real ABI/event verification', async () => {
    // 1. Compliant OpenZeppelin ERC-20 + Permit (OZ 5.6.1 uses Cancun mcopy -> solc 0.8.28)
    const ozErc20Src = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";
contract CompliantToken is ERC20Permit {
    constructor() ERC20("Chain", "CHN") ERC20Permit("Chain") {
        _mint(msg.sender, 1000 ether);
    }
}`;
    const erc20Res = await analyzeSoliditySecurity({
      sourceCode: ozErc20Src,
      contractName: 'CompliantToken',
      compilerVersion: '0.8.28',
    });
    expect(erc20Res.protocolAnalysis?.classification.detectedCategory).toBe('erc20');
    const erc20Spec = erc20Res.protocolAnalysis?.standards.find((s) => s.standard === 'ERC-20')!;
    expect(erc20Spec.status).toBe('compliant');
    expect(erc20Spec.detectedExtensions).toEqual(
      expect.arrayContaining(['ERC-20 Metadata', 'ERC-2612 Permit']),
    );
    expect(erc20Res.findings.some((f) => f.ruleId === 'CR-ERC20-NONCOMPLIANT')).toBe(false);

    // 2. Non-compliant ERC-20 (void transfer, missing Approval event, unprotected mint)
    const badErc20Src = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract BadToken {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function transfer(address to, uint256 amt) external {
        balanceOf[msg.sender] -= amt;
        balanceOf[to] += amt;
        emit Transfer(msg.sender, to, amt);
    }
    function mint(address to, uint256 amt) external {
        balanceOf[to] += amt;
        totalSupply += amt;
    }
}`;
    const badErc20Res = await analyzeSoliditySecurity({
      sourceCode: badErc20Src,
      contractName: 'BadToken',
      compilerVersion: '0.8.24',
    });
    expect(badErc20Res.protocolAnalysis?.classification.detectedCategory).toBe('erc20');
    const badSpec = badErc20Res.protocolAnalysis?.standards.find((s) => s.standard === 'ERC-20')!;
    expect(badSpec.status).toBe('non_compliant');
    expect(badSpec.signatureMismatches.some((m) => m.includes('transfer(address,uint256)'))).toBe(true);
    expect(badErc20Res.findings.some((f) => f.ruleId === 'CR-ERC20-NONCOMPLIANT')).toBe(true);
    expect(badErc20Res.findings.some((f) => f.ruleId === 'CR-ERC20-UNPROTECTED-MINT')).toBe(true);

    // 3. Compliant OpenZeppelin ERC-721
    const ozErc721Src = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import "@openzeppelin/contracts/token/ERC721/ERC721.sol";
contract CompliantNFT is ERC721 {
    constructor() ERC721("ChainNFT", "CNFT") {}
}`;
    const erc721Res = await analyzeSoliditySecurity({
      sourceCode: ozErc721Src,
      contractName: 'CompliantNFT',
      compilerVersion: '0.8.28',
    });
    expect(erc721Res.protocolAnalysis?.classification.detectedCategory).toBe('erc721');
    expect(
      erc721Res.protocolAnalysis?.standards.find((s) => s.standard === 'ERC-721')?.status,
    ).toBe('compliant');

    // 4. Compliant OpenZeppelin ERC-1155
    const ozErc1155Src = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import "@openzeppelin/contracts/token/ERC1155/ERC1155.sol";
contract CompliantMultiToken is ERC1155 {
    constructor() ERC1155("https://meta.chainrelease.io/{id}.json") {}
}`;
    const erc1155Res = await analyzeSoliditySecurity({
      sourceCode: ozErc1155Src,
      contractName: 'CompliantMultiToken',
      compilerVersion: '0.8.28',
    });
    expect(erc1155Res.protocolAnalysis?.classification.detectedCategory).toBe('erc1155');
    expect(
      erc1155Res.protocolAnalysis?.standards.find((s) => s.standard === 'ERC-1155')?.status,
    ).toBe('compliant');
  }, 180_000);

  it('detects UUPS, Transparent Proxy, EIP-2535 Diamond, and EIP-1167 Minimal Proxy families with family-specific checks', async () => {
    // UUPS with unprotected _authorizeUpgrade
    const uupsSrc = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract BadUUPS {
    address public impl;
    function proxiableUUID() external pure returns (bytes32) {
        return 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    }
    function _authorizeUpgrade(address newImpl) external {
        impl = newImpl;
    }
}`;
    const uupsRes = await analyzeSoliditySecurity({
      sourceCode: uupsSrc,
      contractName: 'BadUUPS',
      compilerVersion: '0.8.24',
    });
    expect(uupsRes.protocolAnalysis?.classification.upgradeableFamily).toBe('uups');
    expect(uupsRes.findings.some((f) => f.ruleId === 'CR-PROXY-UUPS-UNPROTECTED-UPGRADE')).toBe(true);

    // Transparent Proxy
    const transparentSrc = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SimpleTransparent {
    address public admin;
    address public impl;
    constructor() { admin = msg.sender; }
    function changeAdmin(address next) external { require(msg.sender == admin); admin = next; }
    function upgradeTo(address next) external { require(msg.sender == admin); impl = next; }
}`;
    const transRes = await analyzeSoliditySecurity({
      sourceCode: transparentSrc,
      contractName: 'SimpleTransparent',
      compilerVersion: '0.8.24',
    });
    expect(transRes.protocolAnalysis?.classification.upgradeableFamily).toBe('transparent');
    expect(transRes.protocolAnalysis?.classification.isProxy).toBe(true);

    // EIP-2535 Diamond
    const diamondSrc = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SimpleDiamond {
    mapping(bytes4 => address) public facetAddress;
    function diamondCut(bytes4 sel, address facet) external {
        facetAddress[sel] = facet;
    }
    function facets() external pure returns (address[] memory) {
        return new address[](0);
    }
}`;
    const diamondRes = await analyzeSoliditySecurity({
      sourceCode: diamondSrc,
      contractName: 'SimpleDiamond',
      compilerVersion: '0.8.24',
    });
    expect(diamondRes.protocolAnalysis?.classification.upgradeableFamily).toBe('diamond_eip2535');
    expect(diamondRes.findings.some((f) => f.ruleId === 'CR-PROXY-DIAMOND-UNPROTECTED-CUT')).toBe(true);

    // EIP-1167 Minimal Proxy Clone bytecode
    const eip1167Bytecode =
      '0x363d3d373d3d3d363d7311111111111111111111111111111111111111115af43d82803e903d91602b57fd5bf3';
    const cloneInfo = detectUpgradeableFamily({
      abi: [],
      sourceCode: '',
      runtimeBytecode: eip1167Bytecode,
    });
    expect(cloneInfo.family).toBe('eip1167');
    expect(cloneInfo.isProxy).toBe(true);
  }, 45_000);

  it('classifies and analyzes Staking, Vesting, AMM, Lending, Multisig, and DAO Governance with category-specific rule packs', async () => {
    const cases: Array<{ src: string; name: string; expectedCat: string; expectedRule: string }> = [
      {
        name: 'BadStaking',
        expectedCat: 'staking',
        expectedRule: 'CR-STAKING-UNPROTECTED-REWARD-RATE',
        src: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract BadStaking {
    uint256 public totalStaked;
    uint256 public rewardRate;
    mapping(address => uint256) public staked;
    function stake(uint256 amt) external { staked[msg.sender] += amt; totalStaked += amt; }
    function setRewardRate(uint256 r) external { rewardRate = r; }
}`,
      },
      {
        name: 'BadVesting',
        expectedCat: 'vesting',
        expectedRule: 'CR-VESTING-UNPROTECTED-REVOKE',
        src: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract BadVesting {
    uint256 public cliff;
    uint256 public duration;
    bool public revoked;
    function vestedAmount(uint256 t) external view returns (uint256) { return t > cliff ? duration : 0; }
    function release() external {}
    function revoke() external { revoked = true; }
}`,
      },
      {
        name: 'BadAMM',
        expectedCat: 'dex_amm',
        expectedRule: 'CR-AMM-NO-SLIPPAGE-CHECK',
        src: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract BadAMM {
    uint256 public reserve0;
    uint256 public reserve1;
    function swap(uint256 amountIn) external returns (uint256) {
        reserve0 += amountIn;
        return amountIn;
    }
}`,
      },
      {
        name: 'BadLending',
        expectedCat: 'lending',
        expectedRule: 'CR-LENDING-NO-HEALTH-CHECK',
        src: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
interface IFeed { function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80); }
contract BadLending {
    mapping(address => uint256) public collateral;
    mapping(address => uint256) public debt;
    function depositCollateral(uint256 a) external { collateral[msg.sender] += a; }
    function borrow(uint256 a) external { debt[msg.sender] += a; }
    function getPrice(IFeed f) external view returns (int256) { (, int256 ans, , , ) = f.latestRoundData(); return ans; }
}`,
      },
      {
        name: 'BadMultisig',
        expectedCat: 'multisig',
        expectedRule: 'CR-MULTISIG-NO-EXEC-REPLAY-GUARD',
        src: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract BadMultisig {
    uint256 public threshold = 2;
    function submitTransaction(address to) external {}
    function executeTransaction(address to, bytes calldata data) external {
        (bool ok, ) = to.call(data);
        require(ok, "fail");
    }
}`,
      },
      {
        name: 'BadGovernance',
        expectedCat: 'dao_governance',
        expectedRule: 'CR-GOV-FLASHLOAN-VOTING',
        src: `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
interface IToken { function balanceOf(address a) external view returns (uint256); }
contract BadGovernance {
    IToken public token;
    uint256 public quorum;
    mapping(uint256 => uint256) public proposals;
    function propose() external {}
    function vote(uint256 id) external { proposals[id] += token.balanceOf(msg.sender); }
    function execute(uint256 id) external {}
}`,
      },
    ];

    for (const c of cases) {
      const res = await analyzeSoliditySecurity({
        sourceCode: c.src,
        contractName: c.name,
        compilerVersion: '0.8.24',
      });
      expect(res.protocolAnalysis?.classification.detectedCategory).toBe(c.expectedCat);
      expect(res.findings.some((f) => f.ruleId === c.expectedRule)).toBe(true);
    }
  }, 60_000);

  it('supports user category override and reports unsupported or ambiguous categories accurately', async () => {
    const src = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract CustomEscrow {
    address public beneficiary;
    function release() external {}
}`;
    // User overrides detected category to 'escrow'
    const overridden = await analyzeSoliditySecurity({
      sourceCode: src,
      contractName: 'CustomEscrow',
      compilerVersion: '0.8.24',
      protocolCategory: 'escrow',
    });
    expect(overridden.protocolAnalysis?.classification.overriddenByUser).toBe(true);
    expect(overridden.protocolAnalysis?.classification.effectiveCategory).toBe('escrow');
    expect(overridden.findings.some((f) => f.ruleId === 'CR-ESCROW-UNPROTECTED-RELEASE')).toBe(true);

    // Unsupported category reported cleanly
    const unsupported = await analyzeSoliditySecurity({
      sourceCode: src,
      contractName: 'CustomEscrow',
      compilerVersion: '0.8.24',
      protocolCategory: 'quantum_zk_rollup',
    });
    expect(unsupported.protocolAnalysis?.classification.effectiveCategory).toBe('unsupported');
  }, 30_000);
});
