import crypto from 'node:crypto';
import { encodeAbiParameters, keccak256, stringToBytes, stringToHex, type Hex } from 'viem';
import type { ReleaseManifest } from '@chainrelease/shared';

export function sha256Hex(input: string): string {
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

export function keccak256Text(input: string): `0x${string}` {
  return keccak256(stringToHex(input));
}

export function keccak256HexBytes(hexValue: string): `0x${string}` {
  const normalized = hexValue.startsWith('0x') ? hexValue : `0x${hexValue}`;
  return keccak256(normalized as Hex);
}

/**
 * Deterministic canonical JSON serialization with lexicographically sorted object keys.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`);
  return `{${entries.join(',')}}`;
}

export function deriveOnchainProjectId(organizationId: string, slug: string): `0x${string}` {
  return keccak256Text(`${organizationId}:${slug}`);
}

export function deriveOnchainContractId(projectId: string, chainId: number, address: string): `0x${string}` {
  return keccak256Text(`${projectId}:${chainId}:${address.toLowerCase()}`);
}

/**
 * Matches ReleaseRegistry.sol:
 * keccak256(abi.encode(projectId, contractId, keccak256(bytes(version))))
 */
export function computeReleaseKey(
  projectId: `0x${string}`,
  contractId: `0x${string}`,
  version: string,
): `0x${string}` {
  const versionHash = keccak256(stringToBytes(version));
  return keccak256(
    encodeAbiParameters(
      [{ type: 'bytes32' }, { type: 'bytes32' }, { type: 'bytes32' }],
      [projectId, contractId, versionHash],
    ),
  );
}

export function computeManifestHash(manifest: Omit<ReleaseManifest, 'approvals'> | ReleaseManifest): `0x${string}` {
  const coreManifest = {
    schemaVersion: manifest.schemaVersion,
    projectId: manifest.projectId,
    onchainProjectId: manifest.onchainProjectId,
    contractId: manifest.contractId,
    contractName: manifest.contractName,
    contractAddress: manifest.contractAddress.toLowerCase(),
    chainId: manifest.chainId,
    version: manifest.version,
    gitCommitHash: manifest.gitCommitHash ?? null,
    compilerVersion: manifest.compilerVersion,
    compilerSettings: manifest.compilerSettings,
    sourceCodeHash: manifest.sourceCodeHash,
    runtimeBytecodeHash: manifest.runtimeBytecodeHash,
    executableBytecodeHash: manifest.executableBytecodeHash,
    storageLayoutHash: manifest.storageLayoutHash,
    proxyAddress: manifest.proxyAddress?.toLowerCase() ?? null,
    implementationAddress: manifest.implementationAddress?.toLowerCase() ?? null,
  };
  return keccak256Text(canonicalJson(coreManifest));
}
