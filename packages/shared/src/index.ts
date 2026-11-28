import { z } from 'zod';

export const SECURITY_ANALYSIS_DISCLAIMER =
  'Automated static analysis and bytecode verification cannot prove the absence of all vulnerabilities or business-logic flaws. Zero findings does not guarantee that a contract is completely secure.';

export const ORG_ROLES = ['owner', 'admin', 'reviewer', 'developer', 'viewer'] as const;
export type OrgRole = (typeof ORG_ROLES)[number];

export const API_KEY_SCOPES = ['read', 'write', 'scan', 'release', 'monitor'] as const;
export type ApiKeyScope = (typeof API_KEY_SCOPES)[number];

export const VERIFICATION_STATUSES = [
  'unverified',
  'verified',
  'partial_match',
  'mismatch',
] as const;
export type VerificationStatus = (typeof VERIFICATION_STATUSES)[number];

export const PROXY_TYPES = [
  'none',
  'eip1967',
  'transparent',
  'uups',
  'beacon',
  'eip1167',
  'diamond',
  'custom',
] as const;
export type ProxyType = (typeof PROXY_TYPES)[number];

export const FINDING_SEVERITIES = [
  'critical',
  'high',
  'medium',
  'low',
  'informational',
] as const;
export type FindingSeverity = (typeof FINDING_SEVERITIES)[number];

export const FINDING_CONFIDENCES = ['high', 'medium', 'low'] as const;
export type FindingConfidence = (typeof FINDING_CONFIDENCES)[number];

export const VERIFICATION_TIERS = ['verified', 'heuristic'] as const;
export type VerificationTier = (typeof VERIFICATION_TIERS)[number];

export const SCAN_STATUSES = ['queued', 'running', 'completed', 'failed'] as const;
export type ScanStatus = (typeof SCAN_STATUSES)[number];

export const RELEASE_STATUSES = [
  'draft',
  'pending_approval',
  'approved',
  'rejected',
  'registered_onchain',
  'revoked',
] as const;
export type ReleaseStatus = (typeof RELEASE_STATUSES)[number];

export const RISK_CLASSIFICATIONS = [
  'safe_expected',
  'review_required',
  'potentially_dangerous',
] as const;
export type RiskClassification = (typeof RISK_CLASSIFICATIONS)[number];

export const MONITORING_RULE_TYPES = [
  'proxy_upgrade',
  'ownership_transfer',
  'role_change',
  'privileged_tx',
  'failed_tx',
  'contract_event',
] as const;
export type MonitoringRuleType = (typeof MONITORING_RULE_TYPES)[number];

export interface ApiSuccessEnvelope<T> {
  success: true;
  data: T;
  meta?: Record<string, unknown>;
}

export interface ApiErrorEnvelope {
  success: false;
  error: {
    code: string;
    message: string;
    details?: unknown;
  };
}

export type ApiResponse<T> = ApiSuccessEnvelope<T> | ApiErrorEnvelope;

export interface StorageSlotEntry {
  astId: number;
  contract: string;
  label: string;
  offset: number;
  slot: string;
  type: string;
  numberOfBytes?: number;
}

export interface StorageLayoutTypeInfo {
  encoding: string;
  label: string;
  numberOfBytes: string;
  base?: string;
  key?: string;
  value?: string;
  members?: StorageSlotEntry[];
}

export interface StorageLayout {
  storage: StorageSlotEntry[];
  types: Record<string, StorageLayoutTypeInfo>;
}

export interface PrivilegedRoleSummary {
  functionName: string;
  signature: string;
  modifiers: string[];
  category: 'ownership' | 'access_control' | 'upgrade' | 'admin_setter' | 'treasury';
}

export interface ScanSummaryCounts {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  informational: number;
  verifiedCount: number;
  heuristicCount: number;
}

export interface StorageSlotChange {
  slot: string;
  offset: number;
  changeType: 'unchanged' | 'appended' | 'mutated' | 'removed' | 'type_changed';
  classification: 'expected' | 'potentially_dangerous';
  previous?: StorageSlotEntry;
  current?: StorageSlotEntry;
  reason: string;
}

export interface RoleChange {
  signature: string;
  functionName: string;
  changeType: 'added' | 'removed' | 'modifiers_changed';
  classification: 'expected' | 'potentially_dangerous';
  previousModifiers: string[];
  currentModifiers: string[];
  reason: string;
}

export interface ReleaseComparisonReport {
  baselineVersion: string | null;
  targetVersion: string;
  bytecodeChanged: boolean;
  executableBytecodeChanged: boolean;
  bytecodeSizeDeltaBytes: number;
  previousRuntimeBytecodeHash: string | null;
  currentRuntimeBytecodeHash: string;
  storageLayoutChanged: boolean;
  storageChanges: StorageSlotChange[];
  roleChanges: RoleChange[];
  overallRisk: RiskClassification;
  summary: string;
}

export interface ReleaseManifest {
  schemaVersion: '1.0.0';
  projectId: string;
  onchainProjectId: string;
  contractId: string;
  contractName: string;
  contractAddress: string;
  chainId: number;
  version: string;
  gitCommitHash: string | null;
  compilerVersion: string;
  compilerSettings: Record<string, unknown>;
  sourceCodeHash: string;
  runtimeBytecodeHash: string;
  executableBytecodeHash: string;
  storageLayoutHash: string;
  proxyAddress: string | null;
  implementationAddress: string | null;
  approvals: Array<{
    reviewerId: string;
    reviewerEmail: string;
    decision: 'approved' | 'rejected';
    decidedAt: string;
  }>;
  createdAt: string;
}

// ============================================================================
// Zod Request Validation Schemas
// ============================================================================

export const evmAddressSchema = z
  .string()
  .trim()
  .regex(/^0x[a-fA-F0-9]{40}$/, 'Invalid EVM address');

export const registerSchema = z.object({
  email: z.string().trim().email(),
  password: z.string().min(8).max(128),
  fullName: z.string().trim().min(2).max(120),
  organizationName: z.string().trim().min(2).max(120).optional(),
});

export const loginSchema = z.object({
  email: z.string().trim().email(),
  password: z.string().min(1),
});

export const createOrganizationSchema = z.object({
  name: z.string().trim().min(2).max(120),
  slug: z
    .string()
    .trim()
    .toLowerCase()
    .regex(/^[a-z0-9-]+$/)
    .min(2)
    .max(64)
    .optional(),
});

export const addOrgMemberSchema = z.object({
  email: z.string().trim().email(),
  role: z.enum(ORG_ROLES).default('developer'),
});

export const updateOrgMemberRoleSchema = z.object({
  role: z.enum(ORG_ROLES),
});

export const createProjectSchema = z.object({
  name: z.string().trim().min(2).max(120),
  slug: z
    .string()
    .trim()
    .toLowerCase()
    .regex(/^[a-z0-9-]+$/)
    .min(2)
    .max(64)
    .optional(),
  description: z.string().max(1000).optional(),
  repoUrl: z.string().url().optional().or(z.literal('')),
  defaultChainId: z.coerce.number().int().positive().default(31337),
});

export const createChainSchema = z.object({
  chainId: z.coerce.number().int().positive(),
  name: z.string().trim().min(2).max(80),
  shortName: z.string().trim().min(2).max(24),
  rpcUrl: z.string().url(),
  explorerUrl: z.string().url().optional().or(z.literal('')),
  isTestnet: z.boolean().default(false),
  registryAddress: evmAddressSchema.optional(),
});

export const compilerConfigSchema = z
  .object({
    optimizer: z
      .object({
        enabled: z.boolean().optional(),
        runs: z.coerce.number().int().min(1).max(10_000_000).optional(),
      })
      .optional(),
    viaIR: z.boolean().optional(),
    evmVersion: z.string().trim().min(2).max(32).optional(),
    metadata: z
      .object({
        bytecodeHash: z.enum(['ipfs', 'bzzr1', 'none']).optional(),
        useLiteralContent: z.boolean().optional(),
        appendCBOR: z.boolean().optional(),
      })
      .optional(),
    libraries: z.record(z.record(evmAddressSchema)).optional(),
    remappings: z.array(z.string().min(1).max(256)).optional(),
  })
  .optional();

export const registerContractSchema = z
  .object({
    projectId: z.string().uuid(),
    chainId: z.coerce.number().int().positive().default(31337),
    name: z.string().trim().min(1).max(120),
    address: evmAddressSchema,
    version: z.string().trim().min(1).max(32).default('1.0.0'),
    sourceCode: z.string().min(20).optional(),
    files: z.record(z.string()).optional(),
    entryFile: z.string().trim().min(1).max(256).optional(),
    projectZipBase64: z.string().min(20).optional(),
    compilerVersion: z.string().trim().min(1).optional(),
    compilerConfig: compilerConfigSchema,
    gitCommitHash: z.string().max(64).optional(),
    proxyAddress: evmAddressSchema.optional(),
    implementationAddress: evmAddressSchema.optional(),
    deployedRuntimeBytecode: z.string().optional(),
    inspectRpc: z.boolean().default(false),
  })
  .refine(
    (data) =>
      Boolean(data.sourceCode) ||
      Boolean(data.projectZipBase64) ||
      (Boolean(data.files) && Object.keys(data.files ?? {}).length > 0),
    {
      message: 'One of sourceCode, files, or projectZipBase64 must be provided',
      path: ['sourceCode'],
    },
  );

export const addContractVersionSchema = z
  .object({
    version: z.string().trim().min(1).max(32),
    sourceCode: z.string().min(20).optional(),
    files: z.record(z.string()).optional(),
    entryFile: z.string().trim().min(1).max(256).optional(),
    projectZipBase64: z.string().min(20).optional(),
    compilerVersion: z.string().trim().min(1).optional(),
    compilerConfig: compilerConfigSchema,
    gitCommitHash: z.string().max(64).optional(),
    implementationAddress: evmAddressSchema.optional(),
  })
  .refine(
    (data) =>
      Boolean(data.sourceCode) ||
      Boolean(data.projectZipBase64) ||
      (Boolean(data.files) && Object.keys(data.files ?? {}).length > 0),
    {
      message: 'One of sourceCode, files, or projectZipBase64 must be provided',
      path: ['sourceCode'],
    },
  );

export const verifyContractSchema = z.object({
  versionId: z.string().uuid().optional(),
  deployedBytecode: z.string().optional(),
  deployedCreationTxInput: z.string().optional(),
  deploymentTxHash: z.string().regex(/^0x[a-fA-F0-9]{64}$/).optional(),
  constructorArgsHex: z.string().optional(),
  useRpc: z.boolean().default(false),
  checkSourcify: z.boolean().default(false),
  explorerApiUrl: z.string().url().optional(),
});

export const proxyUpgradeCheckSchema = z.object({
  baselineVersionId: z.string().uuid().optional(),
  targetVersionId: z.string().uuid().optional(),
  useRpc: z.boolean().default(false),
  proxyAddress: evmAddressSchema.optional(),
  previousImplementationAddress: evmAddressSchema.optional(),
  newImplementationAddress: evmAddressSchema.optional(),
});

export const triggerScanSchema = z.object({
  contractVersionId: z.string().uuid().optional(),
  tools: z.array(z.enum(['slither', 'solc-ast', 'heuristics'])).optional(),
  protocolCategory: z.string().trim().min(2).max(40).optional(),
});

export const createReleaseSchema = z.object({
  contractId: z.string().uuid(),
  contractVersionId: z.string().uuid(),
  previousReleaseId: z.string().uuid().optional(),
  version: z.string().trim().min(1).max(32),
  requiredApprovals: z.coerce.number().int().min(1).max(10).default(1),
  notes: z.string().max(2000).optional(),
});

export const approveReleaseSchema = z.object({
  decision: z.enum(['approved', 'rejected']),
  comment: z.string().max(1000).optional(),
});

export const registerOnchainSchema = z.object({
  registryAddress: evmAddressSchema.optional(),
  rpcUrl: z.string().url().optional(),
  simulateLocalIfUnavailable: z.boolean().optional(),
});

export const revokeReleaseSchema = z.object({
  reason: z.string().trim().min(3).max(1000),
  registryAddress: evmAddressSchema.optional(),
  rpcUrl: z.string().url().optional(),
});

export const createMonitoringRuleSchema = z.object({
  contractId: z.string().uuid(),
  ruleType: z.enum(MONITORING_RULE_TYPES),
  name: z.string().trim().min(2).max(120),
  isEnabled: z.boolean().default(true),
  config: z.record(z.unknown()).default({}),
});

export const pollMonitoringSchema = z.object({
  contractId: z.string().uuid().optional(),
  maxBlockRange: z.coerce.number().int().min(1).max(10000).optional(),
  reorgLookbackBlocks: z.coerce.number().int().min(0).max(100).optional(),
  confirmations: z.coerce.number().int().min(0).max(256).optional(),
  customEventSignatures: z.array(z.string().min(6).max(256)).max(20).optional(),
});

export const createApiKeySchema = z.object({
  name: z.string().trim().min(2).max(80),
  scopes: z
    .array(z.enum(API_KEY_SCOPES))
    .min(1)
    .default(['read', 'write', 'scan', 'release']),
  expiresInDays: z.coerce.number().int().min(1).max(365).optional(),
});

export const createIntegrationSchema = z.object({
  type: z.enum(['github', 'webhook', 'slack']),
  name: z.string().trim().min(2).max(120),
  config: z.record(z.unknown()),
});
