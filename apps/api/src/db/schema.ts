import {
  boolean,
  index,
  integer,
  jsonb,
  pgTable,
  serial,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';

// 1. users
export const users = pgTable('users', {
  id: uuid('id').defaultRandom().primaryKey(),
  email: text('email').notNull().unique(),
  passwordHash: text('password_hash').notNull(),
  fullName: text('full_name').notNull(),
  isActive: boolean('is_active').notNull().default(true),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
});

// 2. refresh_tokens
export const refreshTokens = pgTable(
  'refresh_tokens',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    tokenHash: text('token_hash').notNull().unique(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index('idx_refresh_tokens_user_id').on(table.userId)],
);

// 3. organizations
export const organizations = pgTable('organizations', {
  id: uuid('id').defaultRandom().primaryKey(),
  name: text('name').notNull(),
  slug: text('slug').notNull().unique(),
  planTier: text('plan_tier').notNull().default('pro'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
});

// 4. organization_members
export const organizationMembers = pgTable(
  'organization_members',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    role: text('role').notNull().default('developer'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex('uq_org_members_org_user').on(table.organizationId, table.userId),
    index('idx_org_members_user_id').on(table.userId),
  ],
);

// 5. chains
export const chains = pgTable('chains', {
  id: serial('id').primaryKey(),
  chainId: integer('chain_id').notNull().unique(),
  name: text('name').notNull(),
  shortName: text('short_name').notNull(),
  rpcUrl: text('rpc_url').notNull(),
  explorerUrl: text('explorer_url'),
  isTestnet: boolean('is_testnet').notNull().default(false),
  isActive: boolean('is_active').notNull().default(true),
  registryAddress: text('registry_address'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

// 6. projects
export const projects = pgTable(
  'projects',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    slug: text('slug').notNull(),
    description: text('description'),
    repoUrl: text('repo_url'),
    defaultChainId: integer('default_chain_id').notNull().default(31337),
    onchainProjectId: text('onchain_project_id').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex('uq_projects_org_slug').on(table.organizationId, table.slug),
    index('idx_projects_org_id').on(table.organizationId),
  ],
);

// 7. contracts
export const contracts = pgTable(
  'contracts',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    chainId: integer('chain_id').notNull(),
    name: text('name').notNull(),
    address: text('address').notNull(),
    onchainContractId: text('onchain_contract_id').notNull(),
    isProxy: boolean('is_proxy').notNull().default(false),
    proxyType: text('proxy_type').notNull().default('none'),
    implementationAddress: text('implementation_address'),
    adminAddress: text('admin_address'),
    verificationStatus: text('verification_status').notNull().default('unverified'),
    currentVersionId: uuid('current_version_id'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex('uq_contracts_proj_chain_addr').on(table.projectId, table.chainId, table.address),
    index('idx_contracts_org_id').on(table.organizationId),
  ],
);

// 8. contract_versions
export const contractVersions = pgTable(
  'contract_versions',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    contractId: uuid('contract_id')
      .notNull()
      .references(() => contracts.id, { onDelete: 'cascade' }),
    version: text('version').notNull(),
    sourceCode: text('source_code').notNull(),
    sourceCodeHash: text('source_code_hash').notNull(),
    compilerVersion: text('compiler_version').notNull(),
    compilerSettings: jsonb('compiler_settings').$type<Record<string, unknown>>().notNull(),
    abi: jsonb('abi').$type<Array<Record<string, unknown>>>().notNull(),
    creationBytecodeHash: text('creation_bytecode_hash').notNull(),
    runtimeBytecode: text('runtime_bytecode').notNull(),
    runtimeBytecodeHash: text('runtime_bytecode_hash').notNull(),
    executableBytecodeHash: text('executable_bytecode_hash').notNull(),
    storageLayout: jsonb('storage_layout').$type<Record<string, unknown>>().notNull(),
    storageLayoutHash: text('storage_layout_hash').notNull(),
    privilegedRoles: jsonb('privileged_roles').$type<Array<Record<string, unknown>>>().notNull(),
    gitCommitHash: text('git_commit_hash'),
    implementationAddress: text('implementation_address'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex('uq_contract_versions_contract_ver').on(table.contractId, table.version),
    index('idx_contract_versions_org_id').on(table.organizationId),
  ],
);

// 9. security_scans
export const securityScans = pgTable(
  'security_scans',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    contractId: uuid('contract_id')
      .notNull()
      .references(() => contracts.id, { onDelete: 'cascade' }),
    contractVersionId: uuid('contract_version_id')
      .notNull()
      .references(() => contractVersions.id, { onDelete: 'cascade' }),
    status: text('status').notNull().default('queued'),
    toolsUsed: jsonb('tools_used').$type<string[]>().notNull().default([]),
    summary: jsonb('summary').$type<Record<string, number>>().notNull().default({}),
    disclaimer: text('disclaimer').notNull(),
    errorMessage: text('error_message'),
    startedAt: timestamp('started_at', { withTimezone: true }),
    completedAt: timestamp('completed_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index('idx_security_scans_org_id').on(table.organizationId),
    index('idx_security_scans_contract_id').on(table.contractId),
  ],
);

// 10. security_findings
export const securityFindings = pgTable(
  'security_findings',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    scanId: uuid('scan_id')
      .notNull()
      .references(() => securityScans.id, { onDelete: 'cascade' }),
    findingCode: text('finding_code').notNull(),
    title: text('title').notNull(),
    severity: text('severity').notNull(),
    confidence: text('confidence').notNull(),
    verificationTier: text('verification_tier').notNull(),
    category: text('category').notNull(),
    description: text('description').notNull(),
    affectedContract: text('affected_contract').notNull(),
    affectedFunction: text('affected_function'),
    lineStart: integer('line_start'),
    lineEnd: integer('line_end'),
    evidence: text('evidence').notNull(),
    remediation: text('remediation').notNull(),
    analysisTool: text('analysis_tool').notNull(),
    detectedAt: timestamp('detected_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index('idx_security_findings_scan_id').on(table.scanId),
    index('idx_security_findings_org_id').on(table.organizationId),
  ],
);

// 11. releases
export const releases = pgTable(
  'releases',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    contractId: uuid('contract_id')
      .notNull()
      .references(() => contracts.id, { onDelete: 'cascade' }),
    contractVersionId: uuid('contract_version_id')
      .notNull()
      .references(() => contractVersions.id, { onDelete: 'cascade' }),
    previousReleaseId: uuid('previous_release_id'),
    version: text('version').notNull(),
    status: text('status').notNull().default('draft'),
    requiredApprovals: integer('required_approvals').notNull().default(1),
    notes: text('notes'),
    manifest: jsonb('manifest').$type<Record<string, unknown>>().notNull(),
    manifestHash: text('manifest_hash').notNull(),
    comparisonReport: jsonb('comparison_report').$type<Record<string, unknown>>().notNull(),
    riskClassification: text('risk_classification').notNull().default('safe_expected'),
    onchainTxHash: text('onchain_tx_hash'),
    onchainBlockNumber: integer('onchain_block_number'),
    onchainRegistryAddress: text('onchain_registry_address'),
    onchainReleaseKey: text('onchain_release_key'),
    onchainRegisteredAt: timestamp('onchain_registered_at', { withTimezone: true }),
    createdBy: uuid('created_by').references(() => users.id, { onDelete: 'set null' }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex('uq_releases_contract_version').on(table.contractId, table.version),
    index('idx_releases_org_id').on(table.organizationId),
  ],
);

// 12. release_approvals
export const releaseApprovals = pgTable(
  'release_approvals',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    releaseId: uuid('release_id')
      .notNull()
      .references(() => releases.id, { onDelete: 'cascade' }),
    reviewerId: uuid('reviewer_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    decision: text('decision').notNull(),
    comment: text('comment'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [uniqueIndex('uq_release_approvals_rel_rev').on(table.releaseId, table.reviewerId)],
);

// 13. monitoring_rules
export const monitoringRules = pgTable(
  'monitoring_rules',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    contractId: uuid('contract_id')
      .notNull()
      .references(() => contracts.id, { onDelete: 'cascade' }),
    chainId: integer('chain_id').notNull(),
    ruleType: text('rule_type').notNull(),
    name: text('name').notNull(),
    isEnabled: boolean('is_enabled').notNull().default(true),
    config: jsonb('config').$type<Record<string, unknown>>().notNull().default({}),
    lastCheckedBlock: integer('last_checked_block').notNull().default(0),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index('idx_monitoring_rules_org_id').on(table.organizationId)],
);

// 14. monitoring_events
export const monitoringEvents = pgTable(
  'monitoring_events',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    contractId: uuid('contract_id')
      .notNull()
      .references(() => contracts.id, { onDelete: 'cascade' }),
    ruleId: uuid('rule_id').references(() => monitoringRules.id, { onDelete: 'set null' }),
    chainId: integer('chain_id').notNull(),
    eventType: text('event_type').notNull(),
    severity: text('severity').notNull(),
    isExpectedChange: boolean('is_expected_change').notNull().default(false),
    title: text('title').notNull(),
    description: text('description').notNull(),
    txHash: text('tx_hash').notNull(),
    blockNumber: integer('block_number').notNull(),
    logIndex: integer('log_index').notNull().default(0),
    actorAddress: text('actor_address'),
    payload: jsonb('payload').$type<Record<string, unknown>>().notNull().default({}),
    detectedAt: timestamp('detected_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex('uq_monitoring_events_chain_tx_log').on(table.chainId, table.txHash, table.logIndex),
    index('idx_monitoring_events_org_id').on(table.organizationId),
  ],
);

// 15. notifications
export const notifications = pgTable(
  'notifications',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    userId: uuid('user_id').references(() => users.id, { onDelete: 'cascade' }),
    severity: text('severity').notNull().default('info'),
    channel: text('channel').notNull().default('in_app'),
    title: text('title').notNull(),
    message: text('message').notNull(),
    resourceType: text('resource_type'),
    resourceId: text('resource_id'),
    isRead: boolean('is_read').notNull().default(false),
    readAt: timestamp('read_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index('idx_notifications_org_id').on(table.organizationId)],
);

// 16. integrations
export const integrations = pgTable(
  'integrations',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    type: text('type').notNull(),
    name: text('name').notNull(),
    config: jsonb('config').$type<Record<string, unknown>>().notNull().default({}),
    isActive: boolean('is_active').notNull().default(true),
    lastTriggeredAt: timestamp('last_triggered_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index('idx_integrations_org_id').on(table.organizationId)],
);

// 17. api_keys
export const apiKeys = pgTable(
  'api_keys',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    createdBy: uuid('created_by')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    keyPrefix: text('key_prefix').notNull(),
    keyHash: text('key_hash').notNull().unique(),
    scopes: jsonb('scopes').$type<string[]>().notNull().default([]),
    lastUsedAt: timestamp('last_used_at', { withTimezone: true }),
    expiresAt: timestamp('expires_at', { withTimezone: true }),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index('idx_api_keys_org_id').on(table.organizationId)],
);

// 18. audit_logs
export const auditLogs = pgTable(
  'audit_logs',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    actorUserId: uuid('actor_user_id'),
    actorApiKeyId: uuid('actor_api_key_id'),
    action: text('action').notNull(),
    resourceType: text('resource_type').notNull(),
    resourceId: text('resource_id'),
    metadata: jsonb('metadata').$type<Record<string, unknown>>().notNull().default({}),
    ipAddress: text('ip_address'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index('idx_audit_logs_org_id').on(table.organizationId)],
);

// 19. proxy_upgrades
export const proxyUpgrades = pgTable(
  'proxy_upgrades',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    contractId: uuid('contract_id')
      .notNull()
      .references(() => contracts.id, { onDelete: 'cascade' }),
    baselineVersionId: uuid('baseline_version_id').references(() => contractVersions.id, {
      onDelete: 'set null',
    }),
    targetVersionId: uuid('target_version_id')
      .notNull()
      .references(() => contractVersions.id, { onDelete: 'cascade' }),
    proxyAddress: text('proxy_address'),
    proxyType: text('proxy_type').notNull().default('none'),
    previousImplementationAddress: text('previous_implementation_address'),
    newImplementationAddress: text('new_implementation_address'),
    adminAddress: text('admin_address'),
    beaconAddress: text('beacon_address'),
    compatible: boolean('compatible').notNull(),
    riskClassification: text('risk_classification').notNull(),
    storageIssues: jsonb('storage_issues')
      .$type<Array<Record<string, unknown>>>()
      .notNull()
      .default([]),
    initializationRisks: jsonb('initialization_risks')
      .$type<Array<Record<string, unknown>>>()
      .notNull()
      .default([]),
    authorizationRisks: jsonb('authorization_risks')
      .$type<Array<Record<string, unknown>>>()
      .notNull()
      .default([]),
    implementationComparison: jsonb('implementation_comparison')
      .$type<Record<string, unknown>>()
      .notNull()
      .default({}),
    evidenceHash: text('evidence_hash').notNull(),
    summary: text('summary').notNull(),
    actorUserId: uuid('actor_user_id').references(() => users.id, { onDelete: 'set null' }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index('idx_proxy_upgrades_org_id').on(table.organizationId),
    index('idx_proxy_upgrades_contract_id').on(table.contractId),
  ],
);
