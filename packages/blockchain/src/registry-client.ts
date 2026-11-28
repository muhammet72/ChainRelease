import {
  createPublicClient,
  createWalletClient,
  getAddress,
  http,
  parseAbi,
  parseEventLogs,
  type Address,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { createSafeRpcFetch } from './rpc-security';

export const RELEASE_REGISTRY_ABI = parseAbi([
  'function DEFAULT_ADMIN_ROLE() external view returns (bytes32)',
  'function hasRole(bytes32 role, address account) external view returns (bool)',
  'function registerProject(bytes32 projectId, address projectOwner) external',
  'function setProjectSigner(bytes32 projectId, address signer, bool authorized) external',
  'function transferProjectOwnership(bytes32 projectId, address newOwner) external',
  'function registerRelease(bytes32 projectId, bytes32 contractId, string version, bytes32 manifestHash, bytes32 bytecodeHash, bytes32 storageLayoutHash, address contractAddress, address implementationAddress, uint256 chainId) external returns (bytes32 releaseKey)',
  'function revokeRelease(bytes32 releaseKey, string reason) external',
  'function isProjectRegistered(bytes32 projectId) external view returns (bool)',
  'function isAuthorizedSigner(bytes32 projectId, address signer) external view returns (bool)',
  'function verifyReleaseManifest(bytes32 projectId, bytes32 contractId, string version, bytes32 expectedManifestHash) external view returns (bool valid, bool revoked, bytes32 releaseKey)',
  'function computeReleaseKey(bytes32 projectId, bytes32 contractId, string version) external pure returns (bytes32)',
  'function getContractVersionHistory(bytes32 projectId, bytes32 contractId) external view returns (bytes32[])',
  'event ReleaseRegistered(bytes32 indexed releaseKey, bytes32 indexed projectId, bytes32 indexed contractId, string version, bytes32 manifestHash, bytes32 bytecodeHash, bytes32 storageLayoutHash, address contractAddress, address implementationAddress, uint256 chainId, address registeredBy, uint64 releasedAt)',
  'event ReleaseRevoked(bytes32 indexed releaseKey, bytes32 indexed projectId, bytes32 indexed contractId, string reason, address revokedBy, uint64 revokedAt)',
]);

export interface RegisterReleaseOnchainParams {
  rpcUrl: string;
  registryAddress: string;
  signerPrivateKey: string;
  projectId: `0x${string}`;
  contractId: `0x${string}`;
  version: string;
  manifestHash: `0x${string}`;
  bytecodeHash: `0x${string}`;
  storageLayoutHash: `0x${string}`;
  contractAddress: string;
  implementationAddress: string;
  chainId: number;
}

export interface OnchainRegistrationReceipt {
  txHash: `0x${string}`;
  blockNumber: number;
  registryAddress: string;
  releaseKey: `0x${string}`;
  mode: 'live_rpc' | 'local_deterministic_attestation';
  eventVerified: boolean;
  registeredBy: string;
  releasedAt: number;
}

export interface OnchainRevocationReceipt {
  txHash: `0x${string}`;
  blockNumber: number;
  registryAddress: string;
  releaseKey: `0x${string}`;
  reason: string;
  revokedBy: string;
  revokedAt: number;
  eventVerified: boolean;
}

export async function checkRegistrySignerAuthorization(params: {
  rpcUrl: string;
  registryAddress: string;
  projectId: `0x${string}`;
  signerAddress: string;
}): Promise<{ projectRegistered: boolean; authorized: boolean; isAdmin: boolean }> {
  const publicClient = createPublicClient({
    transport: http(params.rpcUrl, { timeout: 5000, fetchFn: createSafeRpcFetch() }),
  });
  const registryAddr = getAddress(params.registryAddress) as Address;
  const signerAddr = getAddress(params.signerAddress) as Address;

  const [projectRegistered, defaultAdminRole] = await Promise.all([
    publicClient.readContract({
      address: registryAddr,
      abi: RELEASE_REGISTRY_ABI,
      functionName: 'isProjectRegistered',
      args: [params.projectId],
    }),
    publicClient.readContract({
      address: registryAddr,
      abi: RELEASE_REGISTRY_ABI,
      functionName: 'DEFAULT_ADMIN_ROLE',
    }),
  ]);

  const [isSigner, isAdmin] = await Promise.all([
    publicClient.readContract({
      address: registryAddr,
      abi: RELEASE_REGISTRY_ABI,
      functionName: 'isAuthorizedSigner',
      args: [params.projectId, signerAddr],
    }),
    publicClient.readContract({
      address: registryAddr,
      abi: RELEASE_REGISTRY_ABI,
      functionName: 'hasRole',
      args: [defaultAdminRole, signerAddr],
    }),
  ]);

  return {
    projectRegistered: Boolean(projectRegistered),
    authorized: Boolean(isSigner || isAdmin),
    isAdmin: Boolean(isAdmin),
  };
}

export async function registerReleaseOnRegistry(
  params: RegisterReleaseOnchainParams,
): Promise<OnchainRegistrationReceipt> {
  const account = privateKeyToAccount(params.signerPrivateKey as Hex);
  const registryAddr = getAddress(params.registryAddress) as Address;
  const contractAddr = getAddress(params.contractAddress) as Address;
  const implAddr = getAddress(params.implementationAddress || params.contractAddress) as Address;

  const safeFetch = createSafeRpcFetch();
  const publicClient = createPublicClient({
    transport: http(params.rpcUrl, { timeout: 10_000, fetchFn: safeFetch }),
  });

  const walletClient = createWalletClient({
    account,
    transport: http(params.rpcUrl, { timeout: 10_000, fetchFn: safeFetch }),
  });

  const isRegistered = await publicClient.readContract({
    address: registryAddr,
    abi: RELEASE_REGISTRY_ABI,
    functionName: 'isProjectRegistered',
    args: [params.projectId],
  });

  if (!isRegistered) {
    const regProjHash = await walletClient.writeContract({
      address: registryAddr,
      abi: RELEASE_REGISTRY_ABI,
      functionName: 'registerProject',
      args: [params.projectId, account.address],
      chain: null,
    });
    const regProjReceipt = await publicClient.waitForTransactionReceipt({ hash: regProjHash });
    if (regProjReceipt.status !== 'success') {
      throw new Error(`registerProject transaction reverted (tx=${regProjHash})`);
    }
  }

  const txHash = await walletClient.writeContract({
    address: registryAddr,
    abi: RELEASE_REGISTRY_ABI,
    functionName: 'registerRelease',
    args: [
      params.projectId,
      params.contractId,
      params.version,
      params.manifestHash,
      params.bytecodeHash,
      params.storageLayoutHash,
      contractAddr,
      implAddr,
      BigInt(params.chainId),
    ],
    chain: null,
  });

  const receipt = await publicClient.waitForTransactionReceipt({ hash: txHash });
  if (receipt.status !== 'success') {
    throw new Error(`registerRelease transaction reverted on-chain (tx=${txHash})`);
  }

  const blockNumber = Number(receipt.blockNumber);
  if (!Number.isFinite(blockNumber) || blockNumber <= 0) {
    throw new Error(`Invalid block number in receipt for tx=${txHash}`);
  }

  const releaseKey = await publicClient.readContract({
    address: registryAddr,
    abi: RELEASE_REGISTRY_ABI,
    functionName: 'computeReleaseKey',
    args: [params.projectId, params.contractId, params.version],
  });

  // Verify emitted ReleaseRegistered event in the actual transaction receipt logs
  const parsedLogs = parseEventLogs({
    abi: RELEASE_REGISTRY_ABI,
    eventName: 'ReleaseRegistered',
    logs: receipt.logs,
  });
  const matchingEvent = parsedLogs.find(
    (log) =>
      log.args.releaseKey?.toLowerCase() === releaseKey.toLowerCase() &&
      log.args.manifestHash?.toLowerCase() === params.manifestHash.toLowerCase() &&
      log.args.projectId?.toLowerCase() === params.projectId.toLowerCase() &&
      log.args.contractId?.toLowerCase() === params.contractId.toLowerCase(),
  );

  if (!matchingEvent) {
    throw new Error(
      `ReleaseRegistered event verification failed: expected event for releaseKey=${releaseKey} not found in receipt logs (tx=${txHash})`,
    );
  }

  return {
    txHash,
    blockNumber,
    registryAddress: registryAddr,
    releaseKey,
    mode: 'live_rpc',
    eventVerified: true,
    registeredBy: getAddress(matchingEvent.args.registeredBy as string),
    releasedAt: Number(matchingEvent.args.releasedAt ?? 0),
  };
}

export async function revokeReleaseOnRegistry(params: {
  rpcUrl: string;
  registryAddress: string;
  signerPrivateKey: string;
  releaseKey: `0x${string}`;
  reason: string;
}): Promise<OnchainRevocationReceipt> {
  const account = privateKeyToAccount(params.signerPrivateKey as Hex);
  const registryAddr = getAddress(params.registryAddress) as Address;

  const safeFetch = createSafeRpcFetch();
  const publicClient = createPublicClient({
    transport: http(params.rpcUrl, { timeout: 10_000, fetchFn: safeFetch }),
  });

  const walletClient = createWalletClient({
    account,
    transport: http(params.rpcUrl, { timeout: 10_000, fetchFn: safeFetch }),
  });

  const txHash = await walletClient.writeContract({
    address: registryAddr,
    abi: RELEASE_REGISTRY_ABI,
    functionName: 'revokeRelease',
    args: [params.releaseKey, params.reason],
    chain: null,
  });

  const receipt = await publicClient.waitForTransactionReceipt({ hash: txHash });
  if (receipt.status !== 'success') {
    throw new Error(`revokeRelease transaction reverted on-chain (tx=${txHash})`);
  }

  const blockNumber = Number(receipt.blockNumber);
  if (!Number.isFinite(blockNumber) || blockNumber <= 0) {
    throw new Error(`Invalid block number in revoke receipt for tx=${txHash}`);
  }

  const parsedLogs = parseEventLogs({
    abi: RELEASE_REGISTRY_ABI,
    eventName: 'ReleaseRevoked',
    logs: receipt.logs,
  });
  const matchingEvent = parsedLogs.find(
    (log) =>
      log.args.releaseKey?.toLowerCase() === params.releaseKey.toLowerCase() &&
      log.args.reason === params.reason,
  );

  if (!matchingEvent) {
    throw new Error(
      `ReleaseRevoked event verification failed for releaseKey=${params.releaseKey} (tx=${txHash})`,
    );
  }

  return {
    txHash,
    blockNumber,
    registryAddress: registryAddr,
    releaseKey: params.releaseKey,
    reason: params.reason,
    revokedBy: getAddress(matchingEvent.args.revokedBy as string),
    revokedAt: Number(matchingEvent.args.revokedAt ?? 0),
    eventVerified: true,
  };
}

export async function verifyReleaseOnRegistry(params: {
  rpcUrl: string;
  registryAddress: string;
  projectId: `0x${string}`;
  contractId: `0x${string}`;
  version: string;
  expectedManifestHash: `0x${string}`;
}): Promise<{ valid: boolean; revoked: boolean; releaseKey: `0x${string}` }> {
  const publicClient = createPublicClient({
    transport: http(params.rpcUrl, { timeout: 5000, fetchFn: createSafeRpcFetch() }),
  });

  const [valid, revoked, releaseKey] = await publicClient.readContract({
    address: getAddress(params.registryAddress) as Address,
    abi: RELEASE_REGISTRY_ABI,
    functionName: 'verifyReleaseManifest',
    args: [params.projectId, params.contractId, params.version, params.expectedManifestHash],
  });

  return { valid, revoked, releaseKey };
}
