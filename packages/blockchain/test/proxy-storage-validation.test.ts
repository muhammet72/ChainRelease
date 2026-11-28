import { spawn, type ChildProcess } from 'node:child_process';
import net from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  createPublicClient,
  createWalletClient,
  encodeAbiParameters,
  http as viemHttp,
  type Address,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { foundry } from 'viem/chains';
import {
  compileSolidityWithManager,
  EIP1967_IMPLEMENTATION_SLOT,
  inspectContractProxyAndRpc,
  parseEip1167CloneBytecode,
  validateProxyUpgradeCompatibility,
} from '../src/index';

const ANVIL_DEV_KEY =
  '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80' as Hex;

const ONCHAIN_PROXY_FIXTURES = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract OrdinaryContract {
    uint256 public value;
    function setValue(uint256 v) external { value = v; }
}

contract UupsImplV1 {
    address public owner;
    uint256 public balance;
    function proxiableUUID() external pure returns (bytes32) {
        return 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    }
}

contract TestTransparentProxy {
    bytes32 private constant _IMPL_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    bytes32 private constant _ADMIN_SLOT = 0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103;
    constructor(address impl, address admin) {
        assembly {
            sstore(_IMPL_SLOT, impl)
            sstore(_ADMIN_SLOT, admin)
        }
    }
}

contract TestUupsProxy {
    bytes32 private constant _IMPL_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    constructor(address impl) {
        assembly { sstore(_IMPL_SLOT, impl) }
    }
}

contract TestBeacon {
    address private _impl;
    constructor(address impl) { _impl = impl; }
    function implementation() external view returns (address) { return _impl; }
}

contract TestBeaconProxy {
    bytes32 private constant _BEACON_SLOT = 0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50;
    constructor(address beacon) {
        assembly { sstore(_BEACON_SLOT, beacon) }
    }
}

contract CloneFactory {
    function deployClone(address target) external returns (address result) {
        bytes20 targetBytes = bytes20(target);
        assembly {
            let clone := mload(0x40)
            mstore(clone, 0x3d602d80600a3d3981f3363d3d373d3d3d363d73000000000000000000000000)
            mstore(add(clone, 0x14), targetBytes)
            mstore(add(clone, 0x28), 0x5af43d82803e903d91602b57fd5bf30000000000000000000000000000000000)
            result := create(0, clone, 0x37)
        }
        require(result != address(0), "clone failed");
    }
}

contract TestDiamond {
    struct Facet {
        address facetAddress;
        bytes4[] functionSelectors;
    }
    address private _facetA;
    constructor(address facetA) { _facetA = facetA; }
    function facets() external view returns (Facet[] memory out) {
        out = new Facet[](1);
        bytes4[] memory sels = new bytes4[](2);
        sels[0] = 0x12345678;
        sels[1] = 0xabcdef01;
        out[0] = Facet(_facetA, sels);
    }
}

contract LegacyZosProxy {
    bytes32 private constant _LEGACY_SLOT = 0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3;
    constructor(address impl) {
        assembly { sstore(_LEGACY_SLOT, impl) }
    }
}`;

async function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => resolve(typeof addr === 'object' && addr ? addr.port : 18546));
    });
    srv.on('error', reject);
  });
}

async function waitForRpc(rpcUrl: string, timeoutMs = 15_000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(rpcUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
      });
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Anvil RPC did not become ready at ${rpcUrl}`);
}

describe('Task 09 — Real Proxy Inspection & Storage Layout Upgrade Validation', () => {
  let anvilProc: ChildProcess | null = null;
  let rpcUrl = '';
  let ordinaryAddr: Address;
  let implAddr: Address;
  let transparentProxyAddr: Address;
  let uupsProxyAddr: Address;
  let beaconAddr: Address;
  let beaconProxyAddr: Address;
  let cloneAddr: Address;
  let diamondAddr: Address;
  let badSlotProxyAddr: Address;
  let legacyZosProxyAddr: Address;
  const adminAddr = '0x9999999999999999999999999999999999999999' as Address;
  const eoaAddr = '0x8888888888888888888888888888888888888888' as Address;

  beforeAll(async () => {
    const port = await getFreePort();
    rpcUrl = `http://127.0.0.1:${port}`;
    anvilProc = spawn('anvil', ['--port', String(port), '--chain-id', '31337', '--silent'], {
      stdio: 'ignore',
    });
    await waitForRpc(rpcUrl);

    const account = privateKeyToAccount(ANVIL_DEV_KEY);
    const walletClient = createWalletClient({
      account,
      chain: foundry,
      transport: viemHttp(rpcUrl),
    });
    const publicClient = createPublicClient({
      chain: foundry,
      transport: viemHttp(rpcUrl),
    });

    async function deploy(contractName: string, encodedArgs: Hex = '0x'): Promise<Address> {
      const compiled = await compileSolidityWithManager({
        sourceCode: ONCHAIN_PROXY_FIXTURES,
        targetContractName: contractName,
        compilerVersion: '0.8.24',
      });
      const data = `${compiled.creationBytecode}${encodedArgs.slice(2)}` as Hex;
      const hash = await walletClient.sendTransaction({ data, chain: foundry });
      const receipt = await publicClient.waitForTransactionReceipt({ hash });
      return receipt.contractAddress!;
    }

    ordinaryAddr = await deploy('OrdinaryContract');
    implAddr = await deploy('UupsImplV1');
    transparentProxyAddr = await deploy(
      'TestTransparentProxy',
      encodeAbiParameters([{ type: 'address' }, { type: 'address' }], [implAddr, adminAddr]),
    );
    uupsProxyAddr = await deploy(
      'TestUupsProxy',
      encodeAbiParameters([{ type: 'address' }], [implAddr]),
    );
    beaconAddr = await deploy(
      'TestBeacon',
      encodeAbiParameters([{ type: 'address' }], [implAddr]),
    );
    beaconProxyAddr = await deploy(
      'TestBeaconProxy',
      encodeAbiParameters([{ type: 'address' }], [beaconAddr]),
    );
    diamondAddr = await deploy(
      'TestDiamond',
      encodeAbiParameters([{ type: 'address' }], [implAddr]),
    );
    badSlotProxyAddr = await deploy(
      'TestUupsProxy',
      encodeAbiParameters([{ type: 'address' }], [eoaAddr]),
    );
    legacyZosProxyAddr = await deploy(
      'LegacyZosProxy',
      encodeAbiParameters([{ type: 'address' }], [implAddr]),
    );

    // Deploy real EIP-1167 minimal proxy clone via CloneFactory
    const factoryCompiled = await compileSolidityWithManager({
      sourceCode: ONCHAIN_PROXY_FIXTURES,
      targetContractName: 'CloneFactory',
      compilerVersion: '0.8.24',
    });
    const factoryHash = await walletClient.sendTransaction({
      data: factoryCompiled.creationBytecode as Hex,
      chain: foundry,
    });
    const factoryReceipt = await publicClient.waitForTransactionReceipt({ hash: factoryHash });
    const factoryAddr = factoryReceipt.contractAddress!;
    const { result: predictedClone } = await publicClient.simulateContract({
      address: factoryAddr,
      abi: factoryCompiled.abi,
      functionName: 'deployClone',
      args: [implAddr],
      account,
    });
    const cloneTx = await walletClient.writeContract({
      address: factoryAddr,
      abi: factoryCompiled.abi,
      functionName: 'deployClone',
      args: [implAddr],
      chain: foundry,
    });
    await publicClient.waitForTransactionReceipt({ hash: cloneTx });
    cloneAddr = predictedClone as Address;
  }, 180_000);

  afterAll(() => {
    if (anvilProc) {
      anvilProc.kill('SIGKILL');
      anvilProc = null;
    }
  });

  it('distinguishes ordinary contracts from Transparent, UUPS, Beacon, EIP-1167, Diamond, bad slots, and unsupported legacy proxies via live RPC', async () => {
    // 1. Ordinary contract -> NEVER classified as proxy
    const ordinary = await inspectContractProxyAndRpc({
      address: ordinaryAddr,
      rpcUrl,
      inspectRpc: true,
    });
    expect(ordinary.isProxy).toBe(false);
    expect(ordinary.proxyType).toBe('none');
    expect(ordinary.implementationAddress).toBeNull();

    // 2. Transparent Proxy
    const transparent = await inspectContractProxyAndRpc({
      address: transparentProxyAddr,
      rpcUrl,
      inspectRpc: true,
    });
    expect(transparent.isProxy).toBe(true);
    expect(transparent.proxyType).toBe('transparent');
    expect(transparent.implementationAddress?.toLowerCase()).toBe(implAddr.toLowerCase());
    expect(transparent.adminAddress?.toLowerCase()).toBe(adminAddr.toLowerCase());
    expect(transparent.implementationHasCode).toBe(true);

    // 3. UUPS Proxy (verified via proxiableUUID() == EIP1967_IMPLEMENTATION_SLOT)
    const uups = await inspectContractProxyAndRpc({
      address: uupsProxyAddr,
      rpcUrl,
      inspectRpc: true,
    });
    expect(uups.isProxy).toBe(true);
    expect(uups.proxyType).toBe('uups');
    expect(uups.implementationAddress?.toLowerCase()).toBe(implAddr.toLowerCase());
    expect(uups.implementationHasCode).toBe(true);

    // 4. Beacon Proxy (resolves beacon slot + calls beacon.implementation())
    const beacon = await inspectContractProxyAndRpc({
      address: beaconProxyAddr,
      rpcUrl,
      inspectRpc: true,
    });
    expect(beacon.isProxy).toBe(true);
    expect(beacon.proxyType).toBe('beacon');
    expect(beacon.beaconAddress?.toLowerCase()).toBe(beaconAddr.toLowerCase());
    expect(beacon.implementationAddress?.toLowerCase()).toBe(implAddr.toLowerCase());
    expect(beacon.implementationHasCode).toBe(true);

    // 5. EIP-1167 Minimal Proxy Clone
    const clone = await inspectContractProxyAndRpc({
      address: cloneAddr,
      rpcUrl,
      inspectRpc: true,
    });
    expect(clone.isProxy).toBe(true);
    expect(clone.proxyType).toBe('eip1167');
    expect(clone.implementationAddress?.toLowerCase()).toBe(implAddr.toLowerCase());
    expect(clone.implementationHasCode).toBe(true);
    expect(parseEip1167CloneBytecode(clone.onchainBytecode)?.toLowerCase()).toBe(
      implAddr.toLowerCase(),
    );

    // 6. EIP-2535 Diamond Proxy
    const diamond = await inspectContractProxyAndRpc({
      address: diamondAddr,
      rpcUrl,
      inspectRpc: true,
    });
    expect(diamond.isProxy).toBe(true);
    expect(diamond.proxyType).toBe('diamond');
    expect(diamond.diamondFacets?.length).toBe(1);
    expect(diamond.diamondFacets?.[0].facetAddress.toLowerCase()).toBe(implAddr.toLowerCase());
    expect(diamond.diamondFacets?.[0].functionSelectors).toEqual(['0x12345678', '0xabcdef01']);

    // 7. Incorrect implementation slot (points to EOA with no code)
    const badSlot = await inspectContractProxyAndRpc({
      address: badSlotProxyAddr,
      rpcUrl,
      inspectRpc: true,
    });
    expect(badSlot.implementationHasCode).toBe(false);
    expect(badSlot.slotWarnings?.some((w) => /NO deployed runtime bytecode/i.test(w))).toBe(true);

    // 8. Unsupported legacy ZeppelinOS proxy pattern explicitly reported
    const legacy = await inspectContractProxyAndRpc({
      address: legacyZosProxyAddr,
      rpcUrl,
      inspectRpc: true,
    });
    expect(legacy.isProxy).toBe(true);
    expect(legacy.proxyType).toBe('custom');
    expect(legacy.unsupportedPattern).toMatch(/Legacy ZeppelinOS/i);
    expect(EIP1967_IMPLEMENTATION_SLOT).toBeTruthy();
  }, 45_000);

  it('validates safe storage appends and __gap consumption as compatible, while rejecting reordering, type/struct changes, collisions, and inheritance shifts', async () => {
    const v1Src = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VaultV1 {
    struct Position { uint128 amount; uint128 debt; }
    address public owner;
    uint128 public feeBps;
    uint128 public cap;
    Position public pos;
    uint256[50] private __gap;
}`;

    // Safe V2: consumes 1 slot from __gap AND appends a new variable after __gap
    const safeV2Src = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VaultV1 {
    struct Position { uint128 amount; uint128 debt; }
    address public owner;
    uint128 public feeBps;
    uint128 public cap;
    Position public pos;
    uint256 public treasury;
    uint256[49] private __gap;
    bool public paused;
}`;

    // Unsafe V2: reordered variables (feeBps and cap swapped)
    const reorderedSrc = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VaultV1 {
    struct Position { uint128 amount; uint128 debt; }
    address public owner;
    uint128 public cap;
    uint128 public feeBps;
    Position public pos;
    uint256[50] private __gap;
}`;

    // Unsafe V2: struct member type changed (same variable name 'pos', different member width!)
    const structTypeChangedSrc = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VaultV1 {
    struct Position { uint256 amount; uint128 debt; }
    address public owner;
    uint128 public feeBps;
    uint128 public cap;
    Position public pos;
    uint256[49] private __gap;
}`;

    // Unsafe V2: packed storage collision (feeBps widened uint128 -> uint256, pushing cap)
    const collisionSrc = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract VaultV1 {
    struct Position { uint128 amount; uint128 debt; }
    address public owner;
    uint256 public feeBps;
    uint128 public cap;
    Position public pos;
    uint256[50] private __gap;
}`;

    const [v1, safeV2, reordered, structChanged, collision] = await Promise.all([
      compileSolidityWithManager({ sourceCode: v1Src, targetContractName: 'VaultV1', compilerVersion: '0.8.24' }),
      compileSolidityWithManager({ sourceCode: safeV2Src, targetContractName: 'VaultV1', compilerVersion: '0.8.24' }),
      compileSolidityWithManager({ sourceCode: reorderedSrc, targetContractName: 'VaultV1', compilerVersion: '0.8.24' }),
      compileSolidityWithManager({ sourceCode: structTypeChangedSrc, targetContractName: 'VaultV1', compilerVersion: '0.8.24' }),
      compileSolidityWithManager({ sourceCode: collisionSrc, targetContractName: 'VaultV1', compilerVersion: '0.8.24' }),
    ]);

    // Safe append + __gap consumption
    const safeReport = validateProxyUpgradeCompatibility({
      baseline: { contractName: 'VaultV1', storageLayout: v1.storageLayout, runtimeBytecode: v1.runtimeBytecode, asts: v1.asts },
      target: { contractName: 'VaultV1', storageLayout: safeV2.storageLayout, runtimeBytecode: safeV2.runtimeBytecode, asts: safeV2.asts },
    });
    expect(safeReport.compatible).toBe(true);
    expect(safeReport.storageIssues.some((i) => i.kind === 'safe_gap_consumed')).toBe(true);
    expect(safeReport.storageIssues.some((i) => i.kind === 'safe_append')).toBe(true);

    // Unsafe reordering
    const reorderReport = validateProxyUpgradeCompatibility({
      baseline: { contractName: 'VaultV1', storageLayout: v1.storageLayout, runtimeBytecode: v1.runtimeBytecode, asts: v1.asts },
      target: { contractName: 'VaultV1', storageLayout: reordered.storageLayout, runtimeBytecode: reordered.runtimeBytecode, asts: reordered.asts },
    });
    expect(reorderReport.compatible).toBe(false);
    expect(reorderReport.storageIssues.some((i) => i.kind === 'variable_reordered')).toBe(true);

    // Unsafe struct member type change (same variable name 'pos'!)
    const structReport = validateProxyUpgradeCompatibility({
      baseline: { contractName: 'VaultV1', storageLayout: v1.storageLayout, runtimeBytecode: v1.runtimeBytecode, asts: v1.asts },
      target: { contractName: 'VaultV1', storageLayout: structChanged.storageLayout, runtimeBytecode: structChanged.runtimeBytecode, asts: structChanged.asts },
    });
    expect(structReport.compatible).toBe(false);
    expect(structReport.storageIssues.some((i) => i.kind === 'type_changed' && i.variable === 'pos')).toBe(true);

    // Unsafe type widening / packed collision
    const collisionReport = validateProxyUpgradeCompatibility({
      baseline: { contractName: 'VaultV1', storageLayout: v1.storageLayout, runtimeBytecode: v1.runtimeBytecode, asts: v1.asts },
      target: { contractName: 'VaultV1', storageLayout: collision.storageLayout, runtimeBytecode: collision.runtimeBytecode, asts: collision.asts },
    });
    expect(collisionReport.compatible).toBe(false);
    expect(collisionReport.storageIssues.some((i) => i.kind === 'type_changed' || i.kind === 'storage_collision')).toBe(true);

    // Inheritance layout order change (is BaseA, BaseB -> is BaseB, BaseA)
    const inhV1Src = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract BaseA { uint256 public a; }
contract BaseB { uint256 public b; }
contract Derived is BaseA, BaseB { uint256 public c; }`;
    const inhV2Src = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract BaseA { uint256 public a; }
contract BaseB { uint256 public b; }
contract Derived is BaseB, BaseA { uint256 public c; }`;

    const [inh1, inh2] = await Promise.all([
      compileSolidityWithManager({ sourceCode: inhV1Src, targetContractName: 'Derived', compilerVersion: '0.8.24' }),
      compileSolidityWithManager({ sourceCode: inhV2Src, targetContractName: 'Derived', compilerVersion: '0.8.24' }),
    ]);
    const inhReport = validateProxyUpgradeCompatibility({
      baseline: { contractName: 'Derived', storageLayout: inh1.storageLayout, runtimeBytecode: inh1.runtimeBytecode, asts: inh1.asts },
      target: { contractName: 'Derived', storageLayout: inh2.storageLayout, runtimeBytecode: inh2.runtimeBytecode, asts: inh2.asts },
    });
    expect(inhReport.compatible).toBe(false);
    expect(inhReport.storageIssues.some((i) => i.kind === 'inheritance_layout_changed')).toBe(true);
  }, 45_000);

  it('detects initialization vulnerabilities, unauthorized upgrades, and invalid implementation slots', async () => {
    const unsafeUupsSrc = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract UnsafeUups {
    address public owner;
    uint256 public total;
    constructor() {
        total = 100;
    }
    function initialize(address _owner) external {
        owner = _owner;
    }
    function _authorizeUpgrade(address newImpl) internal {}
    function upgradeTo(address newImpl) external {}
}`;

    const safeUupsSrc = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract SafeUups {
    address public owner;
    bool private _initialized;
    modifier initializer() { require(!_initialized, "init"); _initialized = true; _; }
    modifier onlyOwner() { require(msg.sender == owner, "owner"); _; }
    function _disableInitializers() internal { _initialized = true; }
    constructor() { _disableInitializers(); }
    function initialize(address _owner) external initializer { owner = _owner; }
    function _authorizeUpgrade(address newImpl) internal onlyOwner {}
    function upgradeTo(address newImpl) external onlyOwner { _authorizeUpgrade(newImpl); }
}`;

    const [unsafeC, safeC] = await Promise.all([
      compileSolidityWithManager({ sourceCode: unsafeUupsSrc, targetContractName: 'UnsafeUups', compilerVersion: '0.8.24' }),
      compileSolidityWithManager({ sourceCode: safeUupsSrc, targetContractName: 'SafeUups', compilerVersion: '0.8.24' }),
    ]);

    const unsafeReport = validateProxyUpgradeCompatibility({
      baseline: null,
      target: {
        contractName: 'UnsafeUups',
        storageLayout: unsafeC.storageLayout,
        runtimeBytecode: unsafeC.runtimeBytecode,
        sourceCode: unsafeUupsSrc,
        asts: unsafeC.asts,
      },
      proxyInspection: await inspectContractProxyAndRpc({
        address: badSlotProxyAddr,
        rpcUrl,
        inspectRpc: true,
      }),
    });

    expect(unsafeReport.compatible).toBe(false);
    expect(unsafeReport.initializationRisks.some((r) => r.code === 'UPGRADE-INIT-UNPROTECTED')).toBe(true);
    expect(unsafeReport.initializationRisks.some((r) => r.code === 'UPGRADE-INIT-NO-DISABLE')).toBe(true);
    expect(unsafeReport.initializationRisks.some((r) => r.code === 'UPGRADE-INIT-CONSTRUCTOR-STATE')).toBe(true);
    expect(unsafeReport.authorizationRisks.some((r) => r.code === 'UPGRADE-AUTH-UUPS-UNPROTECTED')).toBe(true);
    expect(unsafeReport.authorizationRisks.some((r) => r.code === 'UPGRADE-AUTH-ENTRYPOINT-UNPROTECTED')).toBe(true);
    expect(unsafeReport.slotRisks.some((r) => r.code === 'PROXY-INVALID-SLOT')).toBe(true);

    const safeReport = validateProxyUpgradeCompatibility({
      baseline: null,
      target: {
        contractName: 'SafeUups',
        storageLayout: safeC.storageLayout,
        runtimeBytecode: safeC.runtimeBytecode,
        sourceCode: safeUupsSrc,
        asts: safeC.asts,
      },
    });
    expect(safeReport.compatible).toBe(true);
    expect(safeReport.initializationRisks.length).toBe(0);
    expect(safeReport.authorizationRisks.length).toBe(0);
  }, 45_000);
});
