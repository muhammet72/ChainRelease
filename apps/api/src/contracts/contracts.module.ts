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
  Query,
  Req,
  UseGuards,
} from '@nestjs/common';
import { getEnv } from '@chainrelease/config';
import {
  RpcUrlValidationError,
  compileSolidityProjectPackage,
  compileSolidityWithManager,
  deriveOnchainContractId,
  inspectContractProxyAndRpc,
  validateRpcUrl,
  verifyRuntimeBytecodeMatch,
} from '@chainrelease/blockchain';
import {
  addContractVersionSchema,
  createChainSchema,
  registerContractSchema,
} from '@chainrelease/shared';
import { and, desc, eq } from 'drizzle-orm';
import { getAddress } from 'viem';
import {
  chains,
  contractVersions,
  contracts,
  projects,
  type AppDatabase,
} from '../db';
import { DRIZZLE_DB } from '../database/database.constants';
import {
  AuthGuard,
  OrgGuard,
  PlatformAdminGuard,
  RequireApiKeyScopes,
  RequireOrgRoles,
  type AuthenticatedRequest,
} from '../common/auth.guard';
import { AppHttpException, ok } from '../common/envelope';
import { parseWithZod } from '../common/validation';
import { AuditLogsModule, AuditLogsService } from '../audit-logs/audit-logs.module';

@Injectable()
export class ContractsService {
  constructor(
    @Inject(DRIZZLE_DB) private readonly db: AppDatabase,
    private readonly auditLogs: AuditLogsService,
  ) {}

  async listChains() {
    return this.db.select().from(chains).orderBy(chains.chainId);
  }

  async upsertChain(rawInput: unknown) {
    const input = parseWithZod(createChainSchema, rawInput);
    const env = getEnv();
    try {
      await validateRpcUrl(input.rpcUrl, {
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

    const [existing] = await this.db
      .select()
      .from(chains)
      .where(eq(chains.chainId, input.chainId))
      .limit(1);

    if (existing) {
      const [updated] = await this.db
        .update(chains)
        .set({
          name: input.name,
          shortName: input.shortName,
          rpcUrl: input.rpcUrl,
          explorerUrl: input.explorerUrl || null,
          isTestnet: input.isTestnet,
          registryAddress: input.registryAddress ?? existing.registryAddress,
        })
        .where(eq(chains.chainId, input.chainId))
        .returning();
      return updated;
    }

    const [created] = await this.db
      .insert(chains)
      .values({
        chainId: input.chainId,
        name: input.name,
        shortName: input.shortName,
        rpcUrl: input.rpcUrl,
        explorerUrl: input.explorerUrl || null,
        isTestnet: input.isTestnet,
        registryAddress: input.registryAddress ?? null,
      })
      .returning();
    return created;
  }

  async list(orgId: string, filters?: { projectId?: string; chainId?: number }) {
    const conditions = [eq(contracts.organizationId, orgId)];
    if (filters?.projectId) {
      conditions.push(eq(contracts.projectId, filters.projectId));
    }
    if (filters?.chainId) {
      conditions.push(eq(contracts.chainId, filters.chainId));
    }

    const rows = await this.db
      .select()
      .from(contracts)
      .where(and(...conditions))
      .orderBy(desc(contracts.createdAt));

    return rows;
  }

  async register(
    orgId: string,
    actorUserId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(registerContractSchema, rawInput);
    const normalizedAddress = getAddress(input.address);

    const [project] = await this.db
      .select()
      .from(projects)
      .where(and(eq(projects.id, input.projectId), eq(projects.organizationId, orgId)))
      .limit(1);

    if (!project) {
      throw new AppHttpException('NOT_FOUND', 'Project not found', HttpStatus.NOT_FOUND);
    }

    const [existing] = await this.db
      .select()
      .from(contracts)
      .where(
        and(
          eq(contracts.projectId, input.projectId),
          eq(contracts.chainId, input.chainId),
          eq(contracts.address, normalizedAddress),
        ),
      )
      .limit(1);

    if (existing) {
      throw new AppHttpException(
        'CONTRACT_EXISTS',
        `Contract ${normalizedAddress} on chain ${input.chainId} is already registered in this project`,
        HttpStatus.CONFLICT,
      );
    }

    let compiled;
    let storedSourceCode = input.sourceCode ?? '';
    let storedCompilerSettings: Record<string, unknown> = {};
    try {
      if (input.projectZipBase64 || (input.files && Object.keys(input.files).length > 0)) {
        const projectRes = await compileSolidityProjectPackage({
          files: input.files,
          zipBase64: input.projectZipBase64,
          entryFile: input.entryFile,
          targetContractName: input.name,
          compilerVersion: input.compilerVersion,
          compilerConfig: input.compilerConfig,
        });
        compiled = projectRes.compiled;
        storedSourceCode = projectRes.graph.sources[projectRes.graph.entryFile] ?? storedSourceCode;
        storedCompilerSettings = {
          ...compiled.compilerSettings,
          chainreleaseBuildManifest: projectRes.buildManifest,
        };
      } else {
        compiled = await compileSolidityWithManager({
          sourceCode: input.sourceCode!,
          targetContractName: input.name,
          compilerVersion: input.compilerVersion,
          compilerConfig: input.compilerConfig,
        });
        storedCompilerSettings = compiled.compilerSettings;
      }
    } catch (err) {
      throw new AppHttpException(
        'COMPILATION_ERROR',
        err instanceof Error ? err.message : 'Solidity compilation failed',
        HttpStatus.BAD_REQUEST,
      );
    }

    const [chainRow] = await this.db
      .select()
      .from(chains)
      .where(eq(chains.chainId, input.chainId))
      .limit(1);

    const proxyInfo = await inspectContractProxyAndRpc({
      address: normalizedAddress,
      rpcUrl: chainRow?.rpcUrl,
      abi: compiled.abi,
      sourceCode: storedSourceCode,
      explicitProxyAddress: input.proxyAddress,
      explicitImplementationAddress: input.implementationAddress,
      inspectRpc: input.inspectRpc,
    });

    const targetBytecode = input.deployedRuntimeBytecode || proxyInfo.onchainBytecode;
    let verificationStatus: string = 'unverified';
    if (targetBytecode && targetBytecode !== '0x') {
      const check = verifyRuntimeBytecodeMatch(compiled.runtimeBytecode, targetBytecode);
      verificationStatus = check.status;
    }

    const onchainContractId = deriveOnchainContractId(
      project.id,
      input.chainId,
      normalizedAddress,
    );

    const [createdContract] = await this.db
      .insert(contracts)
      .values({
        organizationId: orgId,
        projectId: project.id,
        chainId: input.chainId,
        name: input.name.trim() || compiled.contractName,
        address: normalizedAddress,
        onchainContractId,
        isProxy: proxyInfo.isProxy,
        proxyType: proxyInfo.proxyType,
        implementationAddress: proxyInfo.implementationAddress,
        adminAddress: proxyInfo.adminAddress,
        verificationStatus,
      })
      .returning();

    const [versionRow] = await this.db
      .insert(contractVersions)
      .values({
        organizationId: orgId,
        contractId: createdContract.id,
        version: input.version,
        sourceCode: storedSourceCode,
        sourceCodeHash: compiled.sourceCodeHash,
        compilerVersion: compiled.compilerVersion,
        compilerSettings: storedCompilerSettings,
        abi: compiled.abi,
        creationBytecodeHash: compiled.creationBytecodeHash,
        runtimeBytecode: compiled.runtimeBytecode,
        runtimeBytecodeHash: compiled.runtimeBytecodeHash,
        executableBytecodeHash: compiled.executableBytecodeHash,
        storageLayout: compiled.storageLayout as unknown as Record<string, unknown>,
        storageLayoutHash: compiled.storageLayoutHash,
        privilegedRoles: compiled.privilegedRoles as unknown as Array<Record<string, unknown>>,
        gitCommitHash: input.gitCommitHash ?? null,
        implementationAddress: proxyInfo.implementationAddress,
      })
      .returning();

    const [updatedContract] = await this.db
      .update(contracts)
      .set({ currentVersionId: versionRow.id, updatedAt: new Date() })
      .where(eq(contracts.id, createdContract.id))
      .returning();

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'contract.registered',
      resourceType: 'contract',
      resourceId: createdContract.id,
      metadata: {
        name: createdContract.name,
        address: normalizedAddress,
        chainId: input.chainId,
        isProxy: proxyInfo.isProxy,
        proxyType: proxyInfo.proxyType,
        verificationStatus,
      },
    });

    return {
      contract: updatedContract,
      version: versionRow,
      proxyInspection: proxyInfo,
    };
  }

  async getById(orgId: string, contractId: string) {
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

    return {
      ...contract,
      versions,
    };
  }

  async addVersion(
    orgId: string,
    contractId: string,
    actorUserId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(addContractVersionSchema, rawInput);
    const [contract] = await this.db
      .select()
      .from(contracts)
      .where(and(eq(contracts.id, contractId), eq(contracts.organizationId, orgId)))
      .limit(1);

    if (!contract) {
      throw new AppHttpException('NOT_FOUND', 'Contract not found', HttpStatus.NOT_FOUND);
    }

    const [existingVer] = await this.db
      .select()
      .from(contractVersions)
      .where(
        and(
          eq(contractVersions.contractId, contractId),
          eq(contractVersions.version, input.version),
        ),
      )
      .limit(1);

    if (existingVer) {
      throw new AppHttpException(
        'VERSION_EXISTS',
        `Version ${input.version} already exists for this contract`,
        HttpStatus.CONFLICT,
      );
    }

    let compiled;
    let storedSourceCode = input.sourceCode ?? '';
    let storedCompilerSettings: Record<string, unknown> = {};
    try {
      if (input.projectZipBase64 || (input.files && Object.keys(input.files).length > 0)) {
        const projectRes = await compileSolidityProjectPackage({
          files: input.files,
          zipBase64: input.projectZipBase64,
          entryFile: input.entryFile,
          targetContractName: contract.name,
          compilerVersion: input.compilerVersion,
          compilerConfig: input.compilerConfig,
        });
        compiled = projectRes.compiled;
        storedSourceCode = projectRes.graph.sources[projectRes.graph.entryFile] ?? storedSourceCode;
        storedCompilerSettings = {
          ...compiled.compilerSettings,
          chainreleaseBuildManifest: projectRes.buildManifest,
        };
      } else {
        compiled = await compileSolidityWithManager({
          sourceCode: input.sourceCode!,
          targetContractName: contract.name,
          compilerVersion: input.compilerVersion,
          compilerConfig: input.compilerConfig,
        });
        storedCompilerSettings = compiled.compilerSettings;
      }
    } catch (err) {
      throw new AppHttpException(
        'COMPILATION_ERROR',
        err instanceof Error ? err.message : 'Solidity compilation failed',
        HttpStatus.BAD_REQUEST,
      );
    }

    const implAddress = input.implementationAddress
      ? getAddress(input.implementationAddress)
      : contract.implementationAddress;

    const [versionRow] = await this.db
      .insert(contractVersions)
      .values({
        organizationId: orgId,
        contractId,
        version: input.version,
        sourceCode: storedSourceCode,
        sourceCodeHash: compiled.sourceCodeHash,
        compilerVersion: compiled.compilerVersion,
        compilerSettings: storedCompilerSettings,
        abi: compiled.abi,
        creationBytecodeHash: compiled.creationBytecodeHash,
        runtimeBytecode: compiled.runtimeBytecode,
        runtimeBytecodeHash: compiled.runtimeBytecodeHash,
        executableBytecodeHash: compiled.executableBytecodeHash,
        storageLayout: compiled.storageLayout as unknown as Record<string, unknown>,
        storageLayoutHash: compiled.storageLayoutHash,
        privilegedRoles: compiled.privilegedRoles as unknown as Array<Record<string, unknown>>,
        gitCommitHash: input.gitCommitHash ?? null,
        implementationAddress: implAddress,
      })
      .returning();

    await this.db
      .update(contracts)
      .set({
        currentVersionId: versionRow.id,
        ...(implAddress ? { implementationAddress: implAddress } : {}),
        updatedAt: new Date(),
      })
      .where(eq(contracts.id, contractId));

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'contract.version_added',
      resourceType: 'contract_version',
      resourceId: versionRow.id,
      metadata: { contractId, version: input.version },
    });

    return versionRow;
  }
}

@Controller('chains')
export class ChainsController {
  constructor(private readonly contractsService: ContractsService) {}

  @Get()
  async list() {
    const items = await this.contractsService.listChains();
    return ok(items);
  }

  @Post()
  @UseGuards(AuthGuard, PlatformAdminGuard)
  async upsert(@Body() body: unknown) {
    const chain = await this.contractsService.upsertChain(body);
    return ok(chain);
  }
}

@Controller('organizations/:orgId/contracts')
@UseGuards(AuthGuard, OrgGuard)
export class ContractsController {
  constructor(private readonly contractsService: ContractsService) {}

  @Get()
  @RequireApiKeyScopes('read')
  async list(
    @Param('orgId') orgId: string,
    @Query('projectId') projectId?: string,
    @Query('chainId') chainId?: string,
  ) {
    const items = await this.contractsService.list(orgId, {
      projectId,
      chainId: chainId ? Number(chainId) : undefined,
    });
    return ok(items);
  }

  @Post()
  @RequireOrgRoles('owner', 'admin', 'developer')
  @RequireApiKeyScopes('write')
  async register(
    @Param('orgId') orgId: string,
    @Req() req: AuthenticatedRequest,
    @Body() body: unknown,
  ) {
    const res = await this.contractsService.register(
      orgId,
      req.auth.userId,
      body,
      req.auth.apiKeyId,
    );
    return ok(res);
  }

  @Get(':contractId')
  @RequireApiKeyScopes('read')
  async getOne(@Param('orgId') orgId: string, @Param('contractId') contractId: string) {
    const item = await this.contractsService.getById(orgId, contractId);
    return ok(item);
  }

  @Post(':contractId/versions')
  @RequireOrgRoles('owner', 'admin', 'developer')
  @RequireApiKeyScopes('write')
  async addVersion(
    @Param('orgId') orgId: string,
    @Param('contractId') contractId: string,
    @Req() req: AuthenticatedRequest,
    @Body() body: unknown,
  ) {
    const ver = await this.contractsService.addVersion(
      orgId,
      contractId,
      req.auth.userId,
      body,
      req.auth.apiKeyId,
    );
    return ok(ver);
  }
}

@Module({
  imports: [AuditLogsModule],
  controllers: [ChainsController, ContractsController],
  providers: [ContractsService],
  exports: [ContractsService],
})
export class ContractsModule {}
