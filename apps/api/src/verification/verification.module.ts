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
import {
  compileSolidityWithManager,
  inspectContractProxyAndRpc,
  validateProxyUpgradeCompatibility,
  verifyDeployedContract,
  type ImmutableReferencesMap,
} from '@chainrelease/blockchain';
import {
  proxyUpgradeCheckSchema,
  verifyContractSchema,
  type StorageLayout,
} from '@chainrelease/shared';
import { and, desc, eq } from 'drizzle-orm';
import {
  chains,
  contractVersions,
  contracts,
  proxyUpgrades,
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

@Injectable()
export class VerificationService {
  constructor(
    @Inject(DRIZZLE_DB) private readonly db: AppDatabase,
    private readonly auditLogs: AuditLogsService,
  ) {}

  async verifyContract(
    orgId: string,
    contractId: string,
    actorUserId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(verifyContractSchema, rawInput);

    const [contract] = await this.db
      .select()
      .from(contracts)
      .where(and(eq(contracts.id, contractId), eq(contracts.organizationId, orgId)))
      .limit(1);

    if (!contract) {
      throw new AppHttpException('NOT_FOUND', 'Contract not found', HttpStatus.NOT_FOUND);
    }

    const versionId = input.versionId ?? contract.currentVersionId;
    const [versionRow] = versionId
      ? await this.db
          .select()
          .from(contractVersions)
          .where(eq(contractVersions.id, versionId))
          .limit(1)
      : await this.db
          .select()
          .from(contractVersions)
          .where(eq(contractVersions.contractId, contractId))
          .orderBy(desc(contractVersions.createdAt))
          .limit(1);

    if (!versionRow) {
      throw new AppHttpException('NOT_FOUND', 'Contract version not found', HttpStatus.NOT_FOUND);
    }

    const [chainRow] = input.useRpc
      ? await this.db
          .select()
          .from(chains)
          .where(eq(chains.chainId, contract.chainId))
          .limit(1)
      : [undefined];

    if (!input.deployedBytecode && !input.useRpc) {
      throw new AppHttpException(
        'BYTECODE_UNAVAILABLE',
        'No deployed bytecode provided and RPC verification not enabled',
        HttpStatus.BAD_REQUEST,
      );
    }

    const immutableReferences = (
      (versionRow.compilerSettings as Record<string, unknown>)?.chainreleaseImmutableReferences ??
      {}
    ) as ImmutableReferencesMap;

    const report = await verifyDeployedContract({
      address: contract.implementationAddress || contract.address,
      expectedChainId: contract.chainId,
      rpcUrl: input.useRpc ? chainRow?.rpcUrl : undefined,
      deployedRuntimeBytecode: input.deployedBytecode,
      deployedCreationTxInput: input.deployedCreationTxInput,
      deploymentTxHash: input.deploymentTxHash,
      constructorArgsHex: input.constructorArgsHex,
      compiledRuntimeBytecode: versionRow.runtimeBytecode,
      immutableReferences,
      compilerVersion: versionRow.compilerVersion,
      compilerSettings: versionRow.compilerSettings,
      checkSourcify: input.checkSourcify,
      explorerApiUrl: input.explorerApiUrl,
    });

    if (!report.runtimeCheck && (report.status === 'unverified' || report.status === 'failed')) {
      throw new AppHttpException(
        'BYTECODE_UNAVAILABLE',
        report.mismatches[0] ?? 'No deployed bytecode provided and RPC bytecode unavailable',
        HttpStatus.BAD_REQUEST,
        { rpcNotes: report.notes, mismatches: report.mismatches },
      );
    }

    const persistedStatus =
      report.status === 'verified' || report.status === 'partial_match' || report.status === 'mismatch'
        ? report.status
        : 'unverified';

    await this.db
      .update(contracts)
      .set({ verificationStatus: persistedStatus, updatedAt: new Date() })
      .where(eq(contracts.id, contractId));

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'contract.verified',
      resourceType: 'contract',
      resourceId: contractId,
      metadata: {
        version: versionRow.version,
        status: report.status,
        exactMatch: report.runtimeCheck?.exactMatch ?? false,
        executableMatch: report.runtimeCheck?.executableMatch ?? false,
        verificationEvidenceHash: report.verificationEvidenceHash,
        mismatches: report.mismatches,
      },
    });

    return {
      contractId,
      version: versionRow.version,
      status: report.status,
      exactMatch: report.runtimeCheck?.exactMatch ?? false,
      executableMatch: report.runtimeCheck?.executableMatch ?? false,
      compiledHash: report.runtimeCheck?.compiledHash ?? versionRow.runtimeBytecodeHash,
      deployedHash: report.runtimeCheck?.deployedHash ?? '',
      rpcNotes: report.notes,
      mismatches: report.mismatches,
      evidence: report,
    };
  }

  async validateProxyUpgrade(
    orgId: string,
    contractId: string,
    actorUserId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(proxyUpgradeCheckSchema, rawInput);

    const [contract] = await this.db
      .select()
      .from(contracts)
      .where(and(eq(contracts.id, contractId), eq(contracts.organizationId, orgId)))
      .limit(1);

    if (!contract) {
      throw new AppHttpException('NOT_FOUND', 'Contract not found', HttpStatus.NOT_FOUND);
    }

    const versions = await this.db
      .select()
      .from(contractVersions)
      .where(eq(contractVersions.contractId, contractId))
      .orderBy(desc(contractVersions.createdAt));

    if (versions.length === 0) {
      throw new AppHttpException('NOT_FOUND', 'No contract versions found', HttpStatus.NOT_FOUND);
    }

    const targetRow = input.targetVersionId
      ? versions.find((v) => v.id === input.targetVersionId)
      : (versions.find((v) => v.id === contract.currentVersionId) ?? versions[0]);

    if (!targetRow) {
      throw new AppHttpException('NOT_FOUND', 'Target contract version not found', HttpStatus.NOT_FOUND);
    }

    const baselineRow = input.baselineVersionId
      ? versions.find((v) => v.id === input.baselineVersionId)
      : versions.find((v) => v.id !== targetRow.id);

    const [chainRow] = input.useRpc
      ? await this.db
          .select()
          .from(chains)
          .where(eq(chains.chainId, contract.chainId))
          .limit(1)
      : [undefined];

    const proxyInspection = await inspectContractProxyAndRpc({
      address: input.proxyAddress ?? contract.address,
      rpcUrl: input.useRpc ? chainRow?.rpcUrl : undefined,
      abi: targetRow.abi,
      sourceCode: targetRow.sourceCode,
      runtimeBytecode: targetRow.runtimeBytecode,
      explicitProxyAddress: input.proxyAddress,
      explicitImplementationAddress:
        input.newImplementationAddress ?? targetRow.implementationAddress ?? undefined,
      inspectRpc: input.useRpc,
    });

    // Compile ASTs for initialization & authorization & inheritance checks when source is available
    let targetAsts: Record<string, Record<string, unknown>> | undefined;
    let baselineAsts: Record<string, Record<string, unknown>> | undefined;
    try {
      if (targetRow.sourceCode) {
        const compiledTarget = await compileSolidityWithManager({
          sourceCode: targetRow.sourceCode,
          targetContractName: contract.name,
          compilerVersion: targetRow.compilerVersion,
        });
        targetAsts = compiledTarget.asts;
      }
      if (baselineRow?.sourceCode) {
        const compiledBase = await compileSolidityWithManager({
          sourceCode: baselineRow.sourceCode,
          targetContractName: contract.name,
          compilerVersion: baselineRow.compilerVersion,
        });
        baselineAsts = compiledBase.asts;
      }
    } catch {
      // Fall back to stored storageLayout + runtimeBytecode if source recompilation is unavailable
    }

    const report = validateProxyUpgradeCompatibility({
      baseline: baselineRow
        ? {
            version: baselineRow.version,
            contractName: contract.name,
            storageLayout: baselineRow.storageLayout as unknown as StorageLayout,
            runtimeBytecode: baselineRow.runtimeBytecode,
            sourceCode: baselineRow.sourceCode,
            asts: baselineAsts,
            compilerVersion: baselineRow.compilerVersion,
          }
        : null,
      target: {
        version: targetRow.version,
        contractName: contract.name,
        storageLayout: targetRow.storageLayout as unknown as StorageLayout,
        runtimeBytecode: targetRow.runtimeBytecode,
        sourceCode: targetRow.sourceCode,
        asts: targetAsts,
        compilerVersion: targetRow.compilerVersion,
      },
      proxyInspection,
    });

    const [upgradeRecord] = await this.db
      .insert(proxyUpgrades)
      .values({
        organizationId: orgId,
        contractId,
        baselineVersionId: baselineRow?.id ?? null,
        targetVersionId: targetRow.id,
        proxyAddress: input.proxyAddress ?? (proxyInspection.isProxy ? contract.address : null),
        proxyType: report.proxyType,
        previousImplementationAddress:
          input.previousImplementationAddress ?? baselineRow?.implementationAddress ?? null,
        newImplementationAddress:
          input.newImplementationAddress ??
          proxyInspection.implementationAddress ??
          targetRow.implementationAddress ??
          null,
        adminAddress: proxyInspection.adminAddress ?? contract.adminAddress ?? null,
        beaconAddress: proxyInspection.beaconAddress ?? null,
        compatible: report.compatible,
        riskClassification: report.riskClassification,
        storageIssues: report.storageIssues as unknown as Array<Record<string, unknown>>,
        initializationRisks: report.initializationRisks as unknown as Array<Record<string, unknown>>,
        authorizationRisks: report.authorizationRisks as unknown as Array<Record<string, unknown>>,
        implementationComparison: report.implementationComparison as unknown as Record<string, unknown>,
        evidenceHash: report.evidenceHash,
        summary: report.summary,
        actorUserId,
      })
      .returning();

    if (proxyInspection.isProxy) {
      await this.db
        .update(contracts)
        .set({
          isProxy: true,
          proxyType: proxyInspection.proxyType,
          implementationAddress:
            proxyInspection.implementationAddress ?? contract.implementationAddress,
          adminAddress: proxyInspection.adminAddress ?? contract.adminAddress,
          updatedAt: new Date(),
        })
        .where(eq(contracts.id, contractId));
    }

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'contract.proxy_upgrade_validated',
      resourceType: 'proxy_upgrade',
      resourceId: upgradeRecord.id,
      metadata: {
        contractId,
        baselineVersion: baselineRow?.version ?? null,
        targetVersion: targetRow.version,
        proxyType: report.proxyType,
        compatible: report.compatible,
        riskClassification: report.riskClassification,
        evidenceHash: report.evidenceHash,
      },
    });

    return { upgradeRecord, report };
  }

  async listUpgradeHistory(orgId: string, contractId: string) {
    const [contract] = await this.db
      .select()
      .from(contracts)
      .where(and(eq(contracts.id, contractId), eq(contracts.organizationId, orgId)))
      .limit(1);

    if (!contract) {
      throw new AppHttpException('NOT_FOUND', 'Contract not found', HttpStatus.NOT_FOUND);
    }

    return this.db
      .select()
      .from(proxyUpgrades)
      .where(and(eq(proxyUpgrades.contractId, contractId), eq(proxyUpgrades.organizationId, orgId)))
      .orderBy(desc(proxyUpgrades.createdAt));
  }
}

@Controller('organizations/:orgId/contracts/:contractId/verify')
@UseGuards(AuthGuard, OrgGuard)
export class VerificationController {
  constructor(private readonly verificationService: VerificationService) {}

  @Post()
  @RequireOrgRoles('owner', 'admin', 'developer', 'reviewer')
  @RequireApiKeyScopes('write')
  async verify(
    @Param('orgId') orgId: string,
    @Param('contractId') contractId: string,
    @Req() req: AuthenticatedRequest,
    @Body() body: unknown,
  ) {
    const res = await this.verificationService.verifyContract(
      orgId,
      contractId,
      req.auth.userId,
      body ?? {},
      req.auth.apiKeyId,
    );
    return ok(res);
  }

  @Post('proxy-upgrade')
  @RequireOrgRoles('owner', 'admin', 'developer', 'reviewer')
  @RequireApiKeyScopes('write')
  async validateProxyUpgrade(
    @Param('orgId') orgId: string,
    @Param('contractId') contractId: string,
    @Req() req: AuthenticatedRequest,
    @Body() body: unknown,
  ) {
    const res = await this.verificationService.validateProxyUpgrade(
      orgId,
      contractId,
      req.auth.userId,
      body ?? {},
      req.auth.apiKeyId,
    );
    return ok(res);
  }

  @Get('upgrade-history')
  @RequireApiKeyScopes('read')
  async listUpgradeHistory(
    @Param('orgId') orgId: string,
    @Param('contractId') contractId: string,
  ) {
    const items = await this.verificationService.listUpgradeHistory(orgId, contractId);
    return ok(items);
  }
}

@Module({
  imports: [AuditLogsModule],
  controllers: [VerificationController],
  providers: [VerificationService],
  exports: [VerificationService],
})
export class VerificationModule {}
