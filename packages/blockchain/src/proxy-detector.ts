import {
  createPublicClient,
  decodeFunctionResult,
  encodeFunctionData,
  getAddress,
  http,
  keccak256,
  type Address,
  type Hex,
} from 'viem';
import type { ProxyType } from '@chainrelease/shared';
import { createSafeRpcFetch } from './rpc-security';

// EIP-1967 canonical storage slots
export const EIP1967_IMPLEMENTATION_SLOT =
  '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc' as Hex;
export const EIP1967_ADMIN_SLOT =
  '0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103' as Hex;
export const EIP1967_BEACON_SLOT =
  '0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50' as Hex;

// Legacy ZeppelinOS / OpenZeppelin unstructured storage slot (unsupported legacy pattern)
export const LEGACY_ZEPPELINOS_IMPLEMENTATION_SLOT =
  '0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3' as Hex;

const BEACON_ABI = [
  {
    type: 'function',
    name: 'implementation',
    inputs: [],
    outputs: [{ name: '', type: 'address' }],
    stateMutability: 'view',
  },
] as const;

const UUPS_ABI = [
  {
    type: 'function',
    name: 'proxiableUUID',
    inputs: [],
    outputs: [{ name: '', type: 'bytes32' }],
    stateMutability: 'view',
  },
] as const;

const DIAMOND_LOUPE_ABI = [
  {
    type: 'function',
    name: 'facets',
    inputs: [],
    outputs: [
      {
        name: 'facets_',
        type: 'tuple[]',
        components: [
          { name: 'facetAddress', type: 'address' },
          { name: 'functionSelectors', type: 'bytes4[]' },
        ],
      },
    ],
    stateMutability: 'view',
  },
] as const;

export interface DiamondFacetInfo {
  facetAddress: string;
  functionSelectors: string[];
}

export interface ProxyInspectionResult {
  isProxy: boolean;
  proxyType: ProxyType;
  implementationAddress: string | null;
  adminAddress: string | null;
  beaconAddress: string | null;
  onchainBytecode: string | null;
  rpcReachable: boolean;
  notes: string[];
  implementationHasCode?: boolean | null;
  implementationBytecodeHash?: string | null;
  diamondFacets?: DiamondFacetInfo[];
  slotWarnings?: string[];
  unsupportedPattern?: string | null;
  evidence?: string[];
}

function extractAddressFromStorageWord(word: string | undefined): string | null {
  if (!word || word === '0x' || /^0x0+$/.test(word)) {
    return null;
  }
  const cleaned = word.replace(/^0x/, '').padStart(64, '0');
  const addrHex = `0x${cleaned.slice(24)}`;
  if (/^0x0+$/.test(addrHex)) return null;
  try {
    return getAddress(addrHex);
  } catch {
    return null;
  }
}

/**
 * Parses EIP-1167 minimal proxy clone runtime bytecode and returns the checksummed
 * target implementation address, or null if the bytecode is not an EIP-1167 clone.
 */
export function parseEip1167CloneBytecode(bytecode: string | null | undefined): string | null {
  if (!bytecode) return null;
  const clean = bytecode.toLowerCase().replace(/^0x/, '');
  // Standard EIP-1167 minimal proxy (45 bytes):
  // 363d3d373d3d3d363d73<20-byte-address>5af43d82803e903d91602b57fd5bf3
  const standardMatch = clean.match(
    /^363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3$/,
  );
  if (standardMatch) {
    try {
      return getAddress(`0x${standardMatch[1]}`);
    } catch {
      return null;
    }
  }
  // Shortened EIP-1167 clones with leading-zero addresses (PUSH1..PUSH19: 0x60..0x72)
  const shortMatch = clean.match(
    /^363d3d373d3d3d363d(6[0-9a-f]|7[0-2])([0-9a-f]{2,38})5af43d82803e903d9160[0-9a-f]{2}57fd5bf3$/,
  );
  if (shortMatch) {
    const pushBytes = parseInt(shortMatch[1], 16) - 0x5f;
    if (shortMatch[2].length === pushBytes * 2) {
      try {
        return getAddress(`0x${shortMatch[2].padStart(40, '0')}`);
      } catch {
        return null;
      }
    }
  }
  return null;
}

export async function withRpcRetry<T>(fn: () => Promise<T>, retries = 2, delayMs = 200): Promise<T> {
  let lastError: unknown;
  for (let attempt = 0; attempt <= retries; attempt += 1) {
    try {
      return await fn();
    } catch (err) {
      lastError = err;
      if (attempt < retries) {
        await new Promise((resolve) => setTimeout(resolve, delayMs * (attempt + 1)));
      }
    }
  }
  throw lastError;
}

/**
 * Inspects contract source/ABI/bytecode and optionally live RPC EIP-1967 slots,
 * Beacon implementation(), UUPS proxiableUUID(), EIP-1167 clones, Diamond facets(),
 * and unsupported legacy proxy patterns. Never classifies an ordinary contract as a proxy without evidence.
 */
export async function inspectContractProxyAndRpc(options: {
  address: string;
  rpcUrl?: string;
  abi?: Array<Record<string, unknown>>;
  sourceCode?: string;
  runtimeBytecode?: string;
  explicitProxyAddress?: string;
  explicitImplementationAddress?: string;
  inspectRpc?: boolean;
}): Promise<ProxyInspectionResult> {
  const notes: string[] = [];
  const evidence: string[] = [];
  const slotWarnings: string[] = [];
  let isProxy = Boolean(options.explicitProxyAddress || options.explicitImplementationAddress);
  let proxyType: ProxyType = isProxy ? 'eip1967' : 'none';
  let implementationAddress: string | null = options.explicitImplementationAddress
    ? getAddress(options.explicitImplementationAddress)
    : null;
  let adminAddress: string | null = null;
  let beaconAddress: string | null = null;
  let onchainBytecode: string | null = options.runtimeBytecode ?? null;
  let rpcReachable = false;
  let implementationHasCode: boolean | null = null;
  let implementationBytecodeHash: string | null = null;
  let diamondFacets: DiamondFacetInfo[] = [];
  let unsupportedPattern: string | null = null;

  if (options.explicitProxyAddress) {
    evidence.push(`Explicit proxy address provided: ${getAddress(options.explicitProxyAddress)}`);
  }
  if (implementationAddress) {
    evidence.push(`Explicit implementation address provided: ${implementationAddress}`);
  }

  // Offline EIP-1167 check if runtimeBytecode was supplied directly
  if (onchainBytecode) {
    const cloneImpl = parseEip1167CloneBytecode(onchainBytecode);
    if (cloneImpl) {
      isProxy = true;
      proxyType = 'eip1167';
      implementationAddress = cloneImpl;
      notes.push(`Detected EIP-1167 minimal proxy clone pointing to ${cloneImpl}.`);
      evidence.push(`EIP-1167 runtime bytecode delegates to ${cloneImpl}`);
    }
  }

  const abiNames = new Set(
    (options.abi ?? [])
      .filter((i) => i.type === 'function' || i.type === 'event')
      .map((i) => String(i.name ?? '')),
  );

  // Structural ABI / source indicators (never triggered by contract name alone)
  if (abiNames.has('diamondCut') || (abiNames.has('facets') && abiNames.has('facetAddresses'))) {
    isProxy = true;
    proxyType = 'diamond';
    notes.push('Detected EIP-2535 Diamond proxy loupe / diamondCut interface.');
    evidence.push('ABI exposes EIP-2535 Diamond interface (diamondCut / facets / facetAddresses)');
  } else if (abiNames.has('proxiableUUID') || (options.sourceCode && /UUPSUpgradeable/.test(options.sourceCode))) {
    isProxy = true;
    proxyType = 'uups';
    notes.push('Detected UUPS proxiableUUID / UUPSUpgradeable indicator.');
    evidence.push('Contract exposes UUPS proxiableUUID() or inherits UUPSUpgradeable');
  } else if (abiNames.has('upgradeTo') || abiNames.has('upgradeToAndCall')) {
    isProxy = true;
    if (proxyType === 'none' || proxyType === 'eip1967') proxyType = 'transparent';
    notes.push('Detected upgradeTo / upgradeToAndCall proxy admin interface.');
    evidence.push('ABI exposes upgradeTo / upgradeToAndCall');
  } else if (
    options.sourceCode &&
    /\b(?:ERC1967Proxy|TransparentUpgradeableProxy|BeaconProxy|ERC1967Utils)\b/.test(options.sourceCode)
  ) {
    isProxy = true;
    proxyType = /\bBeaconProxy\b/.test(options.sourceCode)
      ? 'beacon'
      : /\bTransparentUpgradeableProxy\b/.test(options.sourceCode)
        ? 'transparent'
        : 'eip1967';
    notes.push('Detected EIP-1967 / Transparent / Beacon proxy inheritance in Solidity source.');
    evidence.push(`Source references ${proxyType} proxy standard`);
  }

  if (options.inspectRpc && options.rpcUrl) {
    try {
      const client = createPublicClient({
        transport: http(options.rpcUrl, {
          timeout: 3000,
          retryCount: 1,
          fetchFn: createSafeRpcFetch(),
        }),
      });
      const targetAddr = getAddress(options.explicitProxyAddress ?? options.address) as Address;
      const [code, implWord, adminWord, beaconWord, legacyZosWord] = await withRpcRetry(
        () =>
          Promise.all([
            client.getBytecode({ address: targetAddr }),
            client.getStorageAt({ address: targetAddr, slot: EIP1967_IMPLEMENTATION_SLOT }),
            client.getStorageAt({ address: targetAddr, slot: EIP1967_ADMIN_SLOT }),
            client.getStorageAt({ address: targetAddr, slot: EIP1967_BEACON_SLOT }),
            client.getStorageAt({ address: targetAddr, slot: LEGACY_ZEPPELINOS_IMPLEMENTATION_SLOT }),
          ]),
        1,
        150,
      );

      rpcReachable = true;
      onchainBytecode = code ?? null;

      // 1. Check EIP-1167 minimal proxy clone from live bytecode
      const eip1167Target = parseEip1167CloneBytecode(onchainBytecode);
      if (eip1167Target) {
        isProxy = true;
        proxyType = 'eip1167';
        implementationAddress = eip1167Target;
        notes.push(`Resolved EIP-1167 minimal proxy clone target: ${eip1167Target}`);
        evidence.push(`On-chain runtime bytecode matches EIP-1167 clone -> ${eip1167Target}`);
      }

      // 2. Check EIP-1967 slots
      const slotImpl = extractAddressFromStorageWord(implWord);
      const slotAdmin = extractAddressFromStorageWord(adminWord);
      const slotBeacon = extractAddressFromStorageWord(beaconWord);
      const slotLegacyZos = extractAddressFromStorageWord(legacyZosWord);

      if (slotImpl) {
        isProxy = true;
        implementationAddress = slotImpl;
        if (proxyType === 'none') proxyType = 'eip1967';
        notes.push(`Resolved EIP-1967 implementation slot: ${slotImpl}`);
        evidence.push(`EIP-1967 implementation slot (${EIP1967_IMPLEMENTATION_SLOT}) = ${slotImpl}`);
      }
      if (slotAdmin) {
        adminAddress = slotAdmin;
        if (slotImpl && (proxyType === 'eip1967' || proxyType === 'none')) {
          proxyType = 'transparent';
        }
        notes.push(`Resolved EIP-1967 admin slot: ${slotAdmin}`);
        evidence.push(`EIP-1967 admin slot (${EIP1967_ADMIN_SLOT}) = ${slotAdmin}`);
      }
      if (slotBeacon) {
        isProxy = true;
        proxyType = 'beacon';
        beaconAddress = slotBeacon;
        notes.push(`Resolved EIP-1967 beacon slot: ${slotBeacon}`);
        evidence.push(`EIP-1967 beacon slot (${EIP1967_BEACON_SLOT}) = ${slotBeacon}`);

        // Query beacon.implementation() on-chain
        try {
          const beaconCallData = encodeFunctionData({
            abi: BEACON_ABI,
            functionName: 'implementation',
          });
          const beaconResp = await client.call({
            to: slotBeacon as Address,
            data: beaconCallData,
          });
          if (beaconResp.data && beaconResp.data !== '0x') {
            const decodedImpl = decodeFunctionResult({
              abi: BEACON_ABI,
              functionName: 'implementation',
              data: beaconResp.data,
            });
            const resolvedBeaconImpl = getAddress(decodedImpl as string);
            if (!/^0x0+$/.test(resolvedBeaconImpl)) {
              implementationAddress = resolvedBeaconImpl;
              notes.push(`Resolved Beacon implementation(): ${resolvedBeaconImpl}`);
              evidence.push(`Beacon ${slotBeacon}.implementation() returned ${resolvedBeaconImpl}`);
            } else {
              slotWarnings.push(`Beacon ${slotBeacon}.implementation() returned the zero address.`);
            }
          }
        } catch (err) {
          slotWarnings.push(
            `Beacon slot points to ${slotBeacon}, but calling implementation() failed (${err instanceof Error ? err.message : 'revert'}).`,
          );
        }
      }

      // 3. Check UUPS proxiableUUID() on implementation if EIP-1967 implementation is present without admin
      if (slotImpl && !slotAdmin && proxyType === 'eip1967') {
        try {
          const uuidData = encodeFunctionData({
            abi: UUPS_ABI,
            functionName: 'proxiableUUID',
          });
          const uuidResp = await client.call({
            to: slotImpl as Address,
            data: uuidData,
          });
          if (uuidResp.data && uuidResp.data !== '0x') {
            const uuid = decodeFunctionResult({
              abi: UUPS_ABI,
              functionName: 'proxiableUUID',
              data: uuidResp.data,
            }) as string;
            if (uuid.toLowerCase() === EIP1967_IMPLEMENTATION_SLOT.toLowerCase()) {
              proxyType = 'uups';
              notes.push(`Verified UUPS proxiableUUID() on implementation ${slotImpl}.`);
              evidence.push(`Implementation ${slotImpl}.proxiableUUID() == EIP-1967 implementation slot`);
            }
          }
        } catch {
          // Not UUPS — remain eip1967
        }
      }

      // 4. Probe EIP-2535 Diamond loupe facets() if no EIP-1967/1167 proxy was detected (or Diamond ABI indicated)
      if ((!slotImpl && !slotBeacon && !eip1167Target) || proxyType === 'diamond') {
        if (onchainBytecode && onchainBytecode !== '0x') {
          try {
            const facetsCall = encodeFunctionData({
              abi: DIAMOND_LOUPE_ABI,
              functionName: 'facets',
            });
            const facetsResp = await client.call({
              to: targetAddr,
              data: facetsCall,
            });
            if (facetsResp.data && facetsResp.data !== '0x' && facetsResp.data.length > 66) {
              const decoded = decodeFunctionResult({
                abi: DIAMOND_LOUPE_ABI,
                functionName: 'facets',
                data: facetsResp.data,
              }) as Array<{ facetAddress: string; functionSelectors: readonly string[] }>;
              if (Array.isArray(decoded) && decoded.length > 0) {
                isProxy = true;
                proxyType = 'diamond';
                diamondFacets = decoded.map((f) => ({
                  facetAddress: getAddress(f.facetAddress),
                  functionSelectors: [...f.functionSelectors],
                }));
                notes.push(`Resolved EIP-2535 Diamond with ${diamondFacets.length} facet(s).`);
                evidence.push(`DiamondLoupe.facets() returned ${diamondFacets.length} facet(s)`);
              }
            }
          } catch {
            // Not a Diamond Loupe proxy — leave untouched
          }
        }
      }

      // 5. Detect unsupported legacy ZeppelinOS unstructured storage proxy pattern
      if (!slotImpl && !slotBeacon && !eip1167Target && diamondFacets.length === 0 && slotLegacyZos) {
        isProxy = true;
        proxyType = 'custom';
        implementationAddress = slotLegacyZos;
        unsupportedPattern = `Legacy ZeppelinOS unstructured storage slot (${LEGACY_ZEPPELINOS_IMPLEMENTATION_SLOT}) detected; only EIP-1967, Transparent, UUPS, Beacon, EIP-1167, and EIP-2535 Diamond proxies are fully supported.`;
        notes.push(unsupportedPattern);
        evidence.push(`Legacy ZeppelinOS slot = ${slotLegacyZos}`);
      }

      // 6. Validate resolved implementation address actually has deployed code & is not self-referential
      if (implementationAddress) {
        if (implementationAddress.toLowerCase() === targetAddr.toLowerCase()) {
          slotWarnings.push(
            `Self-referential implementation slot: proxy ${targetAddr} points to itself as implementation.`,
          );
        }
        try {
          const implCode = await client.getBytecode({ address: implementationAddress as Address });
          if (!implCode || implCode === '0x') {
            implementationHasCode = false;
            slotWarnings.push(
              `Incorrect implementation slot: ${implementationAddress} has NO deployed runtime bytecode (EOA or destroyed contract).`,
            );
          } else {
            implementationHasCode = true;
            implementationBytecodeHash = keccak256(implCode);
          }
        } catch (err) {
          slotWarnings.push(
            `Could not verify implementation bytecode at ${implementationAddress}: ${err instanceof Error ? err.message : 'RPC error'}`,
          );
        }
      } else if (options.explicitProxyAddress && diamondFacets.length === 0) {
        slotWarnings.push(
          `Explicit proxy address ${targetAddr} has empty EIP-1967 implementation/beacon slots, is not an EIP-1167 clone, and does not expose EIP-2535 facets().`,
        );
      }
    } catch (err) {
      notes.push(`RPC inspection skipped/unreachable (${err instanceof Error ? err.message : 'unknown error'}).`);
    }
  }

  return {
    isProxy,
    proxyType,
    implementationAddress,
    adminAddress,
    beaconAddress,
    onchainBytecode,
    rpcReachable,
    notes,
    implementationHasCode,
    implementationBytecodeHash,
    diamondFacets,
    slotWarnings,
    unsupportedPattern,
    evidence,
  };
}
