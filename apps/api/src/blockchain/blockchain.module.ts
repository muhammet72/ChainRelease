import {
  Body,
  Controller,
  Get,
  HttpStatus,
  Inject,
  Injectable,
  Module,
  Param,
  Post,
  Req,
  UseGuards,
} from '@nestjs/common';
import { getEnv } from '@chainrelease/config';
import {
  RpcUrlValidationError,
  computeManifestHash,
  computeReleaseKey,
  keccak256Text,
  registerReleaseOnRegistry,
  revokeReleaseOnRegistry,
  validateRpcUrl,
  verifyReleaseOnRegistry,
} from '@chainrelease/blockchain';
import {
  registerOnchainSchema,
  revokeReleaseSchema,
  type ReleaseManifest,
} from '@chainrelease/shared';
import { and, eq } from 'drizzle-orm';
import {
  chains,
  contractVersions,
  contracts,
  projects,
  releases,
  type AppDatabase,
} from '../db';
import { DRIZZLE_DB } from '../database/database.constants';
import {
  AuthGuard,
  OrgGuard,
  RequireApiKeyScopes,
  RequireOrgRoles,
  type AuthenticatedRequest,
} from '../common/auth.guard';
import { AppHttpException, ok } from '../common/envelope';
import { parseWithZod } from '../common/validation';
import { AuditLogsModule, AuditLogsService } from '../audit-logs/audit-logs.module';
import { NotificationsModule, NotificationsService } from '../notifications/notifications.module';

@Injectable()
export class BlockchainService {
  constructor(
    @Inject(DRIZZLE_DB) private readonly db: AppDatabase,
    private readonly auditLogs: AuditLogsService,
    private readonly notifications: NotificationsService,
  ) {}

  async registerReleaseOnchain(
    orgId: string,
    releaseId: string,
    actorUserId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(registerOnchainSchema, rawInput ?? {});
    const env = getEnv();

    const [release] = await this.db
      .select()
      .from(releases)
      .where(and(eq(releases.id, releaseId), eq(releases.organizationId, orgId)))
      .limit(1);

    if (!release) {
      throw new AppHttpException('NOT_FOUND', 'Release not found', HttpStatus.NOT_FOUND);
    }

    if (release.status !== 'approved') {
      throw new AppHttpException(
        'RELEASE_NOT_APPROVED',
        `Release must be 'approved' before on-chain registration (current status: ${release.status})`,
        HttpStatus.BAD_REQUEST,
      );
    }

    // Verify manifest cryptographic integrity before submitting any attestation
    const rawManifest = release.manifest as Record<string, unknown>;
    const { revocation: _rev, ...manifestCore } = rawManifest;
    const recomputedManifestHash = computeManifestHash({
      ...(manifestCore as unknown as ReleaseManifest),
      approvals: [],
    });
    if (recomputedManifestHash.toLowerCase() !== release.manifestHash.toLowerCase()) {
      throw new AppHttpException(
        'MANIFEST_HASH_MISMATCH',
        `Release manifest integrity check failed (expected ${release.manifestHash}, computed ${recomputedManifestHash})`,
        HttpStatus.BAD_REQUEST,
      );
    }

    if (env.NODE_ENV === 'production' && input.simulateLocalIfUnavailable === true) {
      throw new AppHttpException(
        'SIMULATION_FORBIDDEN_IN_PRODUCTION',
        'Local deterministic attestation simulation is strictly forbidden in production',
        HttpStatus.BAD_REQUEST,
      );
    }

    const [project] = await this.db
      .select()
      .from(projects)
      .where(eq(projects.id, release.projectId))
      .limit(1);

    const [contract] = await this.db
      .select()
      .from(contracts)
      .where(eq(contracts.id, release.contractId))
      .limit(1);

    const [versionRow] = await this.db
      .select()
      .from(contractVersions)
      .where(eq(contractVersions.id, release.contractVersionId))
      .limit(1);

    const [chainRow] = await this.db
      .select()
      .from(chains)
      .where(eq(chains.chainId, contract.chainId))
      .limit(1);

    const rpcUrl = input.rpcUrl || chainRow?.rpcUrl || env.DEFAULT_RPC_URL;
    const registryAddress =
      input.registryAddress || chainRow?.registryAddress || env.RELEASE_REGISTRY_ADDRESS;
    const signerPrivateKey = env.REGISTRY_SIGNER_PRIVATE_KEY;

    if (input.rpcUrl || (registryAddress && signerPrivateKey)) {
      try {
        await validateRpcUrl(rpcUrl, {
          nodeEnv: env.NODE_ENV,
          allowLocalhost: env.NODE_ENV !== 'production' && env.ALLOW_LOCALHOST_RPC !== 'false',
        });
      } catch (err) {
        throw new AppHttpException(
          'INVALID_RPC_URL',
          err instanceof RpcUrlValidationError ? err.message : 'Invalid or disallowed RPC URL',
          HttpStatus.BAD_REQUEST,
        );
      }
    }

    let txHash: string;
    let blockNumber: number;
    let usedRegistry: string;
    let releaseKey: string;
    let mode: 'live_rpc' | 'local_deterministic_attestation';
    let eventVerified = false;
    let registeredBy: string | null = null;
    let releasedAt: number | null = null;

    if (registryAddress && signerPrivateKey) {
      const receipt = await registerReleaseOnRegistry({
        rpcUrl,
        registryAddress,
        signerPrivateKey,
        projectId: project.onchainProjectId as `0x${string}`,
        contractId: contract.onchainContractId as `0x${string}`,
        version: release.version,
        manifestHash: release.manifestHash as `0x${string}`,
        bytecodeHash: versionRow.runtimeBytecodeHash as `0x${string}`,
        storageLayoutHash: versionRow.storageLayoutHash as `0x${string}`,
        contractAddress: contract.address,
        implementationAddress:
          versionRow.implementationAddress ?? contract.implementationAddress ?? contract.address,
        chainId: contract.chainId,
      });
      txHash = receipt.txHash;
      blockNumber = receipt.blockNumber;
      usedRegistry = receipt.registryAddress;
      releaseKey = receipt.releaseKey;
      mode = 'live_rpc';
      eventVerified = receipt.eventVerified;
      registeredBy = receipt.registeredBy;
      releasedAt = receipt.releasedAt;
    } else if (
      env.NODE_ENV !== 'production' &&
      input.simulateLocalIfUnavailable === true &&
      contract.chainId === 31337
    ) {
      releaseKey = computeReleaseKey(
        project.onchainProjectId as `0x${string}`,
        contract.onchainContractId as `0x${string}`,
        release.version,
      );
      txHash = keccak256Text(`${releaseKey}:${release.manifestHash}`);
      blockNumber = 1;
      usedRegistry = registryAddress || '0x0000000000000000000000000000000000000000';
      mode = 'local_deterministic_attestation';
      eventVerified = false;
    } else {
      throw new AppHttpException(
        'REGISTRY_NOT_CONFIGURED',
        'On-chain ReleaseRegistry address and dev/testnet signer key are not configured for this network',
        HttpStatus.BAD_REQUEST,
      );
    }

    const [updated] = await this.db
      .update(releases)
      .set({
        status: 'registered_onchain',
        onchainTxHash: txHash,
        onchainBlockNumber: blockNumber,
        onchainRegistryAddress: usedRegistry,
        onchainReleaseKey: releaseKey,
        onchainRegisteredAt: new Date(),
        updatedAt: new Date(),
      })
      .where(eq(releases.id, releaseId))
      .returning();

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'release.registered_onchain',
      resourceType: 'release',
      resourceId: releaseId,
      metadata: {
        txHash,
        blockNumber,
        registryAddress: usedRegistry,
        releaseKey,
        mode,
        eventVerified,
        registeredBy,
      },
    });

    await this.notifications.create({
      organizationId: orgId,
      severity: 'info',
      title: `Release v${release.version} attested on-chain`,
      message: `Manifest hash ${release.manifestHash.slice(0, 14)}... recorded (${mode}).`,
      resourceType: 'release',
      resourceId: releaseId,
    });

    return {
      release: updated,
      mode,
      isSimulated: mode === 'local_deterministic_attestation',
      attestationStatus:
        mode === 'live_rpc' ? 'VERIFIED_ONCHAIN' : 'SIMULATED_LOCAL',
      eventVerified,
      registeredBy,
      releasedAt,
      txHash,
      blockNumber,
      registryAddress: usedRegistry,
      releaseKey,
    };
  }

  async revokeReleaseOnchain(
    orgId: string,
    releaseId: string,
    actorUserId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(revokeReleaseSchema, rawInput ?? {});
    const env = getEnv();

    const [release] = await this.db
      .select()
      .from(releases)
      .where(and(eq(releases.id, releaseId), eq(releases.organizationId, orgId)))
      .limit(1);

    if (!release) {
      throw new AppHttpException('NOT_FOUND', 'Release not found', HttpStatus.NOT_FOUND);
    }

    if (release.status !== 'registered_onchain' || !release.onchainReleaseKey) {
      throw new AppHttpException(
        'INVALID_STATE',
        `Release must be 'registered_onchain' with an on-chain releaseKey to revoke on-chain (current status: ${release.status})`,
        HttpStatus.BAD_REQUEST,
      );
    }

    const [contract] = await this.db
      .select()
      .from(contracts)
      .where(eq(contracts.id, release.contractId))
      .limit(1);

    const [chainRow] = await this.db
      .select()
      .from(chains)
      .where(eq(chains.chainId, contract.chainId))
      .limit(1);

    const rpcUrl = input.rpcUrl || chainRow?.rpcUrl || env.DEFAULT_RPC_URL;
    const registryAddress =
      input.registryAddress ||
      release.onchainRegistryAddress ||
      chainRow?.registryAddress ||
      env.RELEASE_REGISTRY_ADDRESS;
    const signerPrivateKey = env.REGISTRY_SIGNER_PRIVATE_KEY;

    if (
      !registryAddress ||
      registryAddress === '0x0000000000000000000000000000000000000000' ||
      !signerPrivateKey
    ) {
      throw new AppHttpException(
        'REGISTRY_NOT_CONFIGURED',
        'On-chain ReleaseRegistry address and signer key are required for on-chain revocation',
        HttpStatus.BAD_REQUEST,
      );
    }

    try {
      await validateRpcUrl(rpcUrl, {
        nodeEnv: env.NODE_ENV,
        allowLocalhost: env.NODE_ENV !== 'production' && env.ALLOW_LOCALHOST_RPC !== 'false',
      });
    } catch (err) {
      throw new AppHttpException(
        'INVALID_RPC_URL',
        err instanceof RpcUrlValidationError ? err.message : 'Invalid or disallowed RPC URL',
        HttpStatus.BAD_REQUEST,
      );
    }

    const receipt = await revokeReleaseOnRegistry({
      rpcUrl,
      registryAddress,
      signerPrivateKey,
      releaseKey: release.onchainReleaseKey as `0x${string}`,
      reason: input.reason,
    });

    const updatedManifest = {
      ...(release.manifest as Record<string, unknown>),
      revocation: {
        reason: input.reason,
        revokedBy: actorUserId,
        revokedOnchainBy: receipt.revokedBy,
        revokedTxHash: receipt.txHash,
        revokedBlockNumber: receipt.blockNumber,
        revokedAt: new Date().toISOString(),
      },
    };

    const [updated] = await this.db
      .update(releases)
      .set({
        status: 'revoked',
        manifest: updatedManifest,
        updatedAt: new Date(),
      })
      .where(eq(releases.id, releaseId))
      .returning();

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'release.revoked_onchain',
      resourceType: 'release',
      resourceId: releaseId,
      metadata: {
        txHash: receipt.txHash,
        blockNumber: receipt.blockNumber,
        releaseKey: receipt.releaseKey,
        reason: input.reason,
        revokedBy: receipt.revokedBy,
        eventVerified: receipt.eventVerified,
      },
    });

    return {
      release: updated,
      mode: 'live_rpc' as const,
      isSimulated: false,
      eventVerified: receipt.eventVerified,
      txHash: receipt.txHash,
      blockNumber: receipt.blockNumber,
      registryAddress: receipt.registryAddress,
      releaseKey: receipt.releaseKey,
      reason: receipt.reason,
      revokedBy: receipt.revokedBy,
    };
  }

  async verifyReleaseOnchain(orgId: string, releaseId: string) {
    const env = getEnv();
    const [release] = await this.db
      .select()
      .from(releases)
      .where(and(eq(releases.id, releaseId), eq(releases.organizationId, orgId)))
      .limit(1);

    if (!release) {
      throw new AppHttpException('NOT_FOUND', 'Release not found', HttpStatus.NOT_FOUND);
    }

    const [project] = await this.db
      .select()
      .from(projects)
      .where(eq(projects.id, release.projectId))
      .limit(1);

    const [contract] = await this.db
      .select()
      .from(contracts)
      .where(eq(contracts.id, release.contractId))
      .limit(1);

    const [chainRow] = await this.db
      .select()
      .from(chains)
      .where(eq(chains.chainId, contract.chainId))
      .limit(1);

    const registryAddress =
      release.onchainRegistryAddress ||
      chainRow?.registryAddress ||
      env.RELEASE_REGISTRY_ADDRESS;

    if (
      registryAddress &&
      registryAddress !== '0x0000000000000000000000000000000000000000'
    ) {
      try {
        const result = await verifyReleaseOnRegistry({
          rpcUrl: chainRow?.rpcUrl || env.DEFAULT_RPC_URL,
          registryAddress,
          projectId: project.onchainProjectId as `0x${string}`,
          contractId: contract.onchainContractId as `0x${string}`,
          version: release.version,
          expectedManifestHash: release.manifestHash as `0x${string}`,
        });
        return {
          verified: result.valid,
          revoked: result.revoked,
          releaseKey: result.releaseKey,
          manifestHash: release.manifestHash,
          source: 'live_rpc',
          isSimulated: false,
          verificationStatus: result.valid ? 'VERIFIED_ONCHAIN' : 'UNVERIFIED',
        };
      } catch (err) {
        return {
          verified: false,
          revoked: false,
          releaseKey: release.onchainReleaseKey,
          manifestHash: release.manifestHash,
          source: 'rpc_unreachable',
          isSimulated: false,
          verificationStatus: 'NOT_VERIFIED',
          error: err instanceof Error ? err.message : 'RPC error',
        };
      }
    }

    return {
      verified: false,
      simulatedRecordPresent: release.status === 'registered_onchain' && Boolean(release.onchainTxHash),
      revoked: release.status === 'revoked',
      releaseKey: release.onchainReleaseKey,
      manifestHash: release.manifestHash,
      source: 'local_attestation_record',
      isSimulated: true,
      verificationStatus: 'SIMULATED_LOCAL',
    };
  }
}

@Controller('organizations/:orgId/releases/:releaseId')
@UseGuards(AuthGuard, OrgGuard)
export class BlockchainController {
  constructor(private readonly blockchainService: BlockchainService) {}

  @Post('register-onchain')
  @RequireOrgRoles('owner', 'admin', 'reviewer')
  @RequireApiKeyScopes('release')
  async registerOnchain(
    @Param('orgId') orgId: string,
    @Param('releaseId') releaseId: string,
    @Req() req: AuthenticatedRequest,
    @Body() body: unknown,
  ) {
    const res = await this.blockchainService.registerReleaseOnchain(
      orgId,
      releaseId,
      req.auth.userId,
      body,
      req.auth.apiKeyId,
    );
    return ok(res);
  }

  @Post('revoke-onchain')
  @RequireOrgRoles('owner', 'admin', 'reviewer')
  @RequireApiKeyScopes('release')
  async revokeOnchain(
    @Param('orgId') orgId: string,
    @Param('releaseId') releaseId: string,
    @Req() req: AuthenticatedRequest,
    @Body() body: unknown,
  ) {
    const res = await this.blockchainService.revokeReleaseOnchain(
      orgId,
      releaseId,
      req.auth.userId,
      body,
      req.auth.apiKeyId,
    );
    return ok(res);
  }

  @Get('verify-onchain')
  @RequireApiKeyScopes('read')
  async verifyOnchain(
    @Param('orgId') orgId: string,
    @Param('releaseId') releaseId: string,
  ) {
    const res = await this.blockchainService.verifyReleaseOnchain(orgId, releaseId);
    return ok(res);
  }
}

@Module({
  imports: [AuditLogsModule, NotificationsModule],
  controllers: [BlockchainController],
  providers: [BlockchainService],
  exports: [BlockchainService],
})
export class BlockchainModule {}
