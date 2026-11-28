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
  buildReleaseManifest,
  computeManifestHash,
  generateReleaseComparison,
  type VersionSnapshot,
} from '@chainrelease/blockchain';
import {
  approveReleaseSchema,
  createReleaseSchema,
  revokeReleaseSchema,
  type OrgRole,
  type PrivilegedRoleSummary,
  type ReleaseManifest,
  type StorageLayout,
} from '@chainrelease/shared';
import { and, desc, eq } from 'drizzle-orm';
import {
  contractVersions,
  contracts,
  organizationMembers,
  projects,
  releaseApprovals,
  releases,
  users,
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

function toVersionSnapshot(row: typeof contractVersions.$inferSelect): VersionSnapshot {
  return {
    version: row.version,
    sourceCodeHash: row.sourceCodeHash,
    runtimeBytecode: row.runtimeBytecode,
    runtimeBytecodeHash: row.runtimeBytecodeHash,
    executableBytecodeHash: row.executableBytecodeHash,
    storageLayout: row.storageLayout as unknown as StorageLayout,
    storageLayoutHash: row.storageLayoutHash,
    privilegedRoles: row.privilegedRoles as unknown as PrivilegedRoleSummary[],
    compilerVersion: row.compilerVersion,
    compilerSettings: row.compilerSettings,
    gitCommitHash: row.gitCommitHash,
  };
}

@Injectable()
export class ReleasesService {
  constructor(
    @Inject(DRIZZLE_DB) private readonly db: AppDatabase,
    private readonly auditLogs: AuditLogsService,
    private readonly notifications: NotificationsService,
  ) {}

  async list(orgId: string) {
    return this.db
      .select()
      .from(releases)
      .where(eq(releases.organizationId, orgId))
      .orderBy(desc(releases.createdAt));
  }

  async create(
    orgId: string,
    actorUserId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(createReleaseSchema, rawInput);

    const [contract] = await this.db
      .select()
      .from(contracts)
      .where(and(eq(contracts.id, input.contractId), eq(contracts.organizationId, orgId)))
      .limit(1);

    if (!contract) {
      throw new AppHttpException('NOT_FOUND', 'Contract not found', HttpStatus.NOT_FOUND);
    }

    const [project] = await this.db
      .select()
      .from(projects)
      .where(eq(projects.id, contract.projectId))
      .limit(1);

    const [targetVersion] = await this.db
      .select()
      .from(contractVersions)
      .where(
        and(
          eq(contractVersions.id, input.contractVersionId),
          eq(contractVersions.contractId, contract.id),
        ),
      )
      .limit(1);

    if (!targetVersion) {
      throw new AppHttpException('NOT_FOUND', 'Contract version not found', HttpStatus.NOT_FOUND);
    }

    const [dupRelease] = await this.db
      .select()
      .from(releases)
      .where(
        and(
          eq(releases.contractId, contract.id),
          eq(releases.version, input.version),
        ),
      )
      .limit(1);

    if (dupRelease) {
      throw new AppHttpException(
        'RELEASE_EXISTS',
        `Release version ${input.version} already exists for this contract`,
        HttpStatus.CONFLICT,
      );
    }

    let previousVersionSnapshot: VersionSnapshot | null = null;
    let resolvedPrevReleaseId: string | null = input.previousReleaseId ?? null;

    if (input.previousReleaseId) {
      const [prevRel] = await this.db
        .select()
        .from(releases)
        .where(and(eq(releases.id, input.previousReleaseId), eq(releases.organizationId, orgId)))
        .limit(1);
      if (prevRel) {
        const [prevVer] = await this.db
          .select()
          .from(contractVersions)
          .where(eq(contractVersions.id, prevRel.contractVersionId))
          .limit(1);
        if (prevVer) {
          previousVersionSnapshot = toVersionSnapshot(prevVer);
        }
      }
    } else {
      const [latestRel] = await this.db
        .select()
        .from(releases)
        .where(eq(releases.contractId, contract.id))
        .orderBy(desc(releases.createdAt))
        .limit(1);

      if (latestRel) {
        resolvedPrevReleaseId = latestRel.id;
        const [prevVer] = await this.db
          .select()
          .from(contractVersions)
          .where(eq(contractVersions.id, latestRel.contractVersionId))
          .limit(1);
        if (prevVer) {
          previousVersionSnapshot = toVersionSnapshot(prevVer);
        }
      }
    }

    const targetSnapshot = toVersionSnapshot(targetVersion);
    const comparisonReport = generateReleaseComparison(previousVersionSnapshot, targetSnapshot);
    const { manifest, manifestHash } = buildReleaseManifest({
      projectId: project.id,
      onchainProjectId: project.onchainProjectId,
      contractId: contract.id,
      contractName: contract.name,
      contractAddress: contract.address,
      chainId: contract.chainId,
      version: input.version,
      snapshot: targetSnapshot,
      proxyAddress: contract.isProxy ? contract.address : null,
      implementationAddress: targetVersion.implementationAddress ?? contract.implementationAddress,
    });

    const [created] = await this.db
      .insert(releases)
      .values({
        organizationId: orgId,
        projectId: project.id,
        contractId: contract.id,
        contractVersionId: targetVersion.id,
        previousReleaseId: resolvedPrevReleaseId,
        version: input.version,
        status: 'draft',
        requiredApprovals: input.requiredApprovals,
        notes: input.notes ?? null,
        manifest: manifest as unknown as Record<string, unknown>,
        manifestHash,
        comparisonReport: comparisonReport as unknown as Record<string, unknown>,
        riskClassification: comparisonReport.overallRisk,
        createdBy: actorUserId,
      })
      .returning();

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'release.created',
      resourceType: 'release',
      resourceId: created.id,
      metadata: {
        version: created.version,
        manifestHash,
        riskClassification: comparisonReport.overallRisk,
      },
    });

    if (comparisonReport.overallRisk === 'potentially_dangerous') {
      await this.notifications.create({
        organizationId: orgId,
        severity: 'critical',
        title: `Potentially dangerous release diff detected (${contract.name} v${input.version})`,
        message: comparisonReport.summary,
        resourceType: 'release',
        resourceId: created.id,
      });
    }

    return created;
  }

  async getById(orgId: string, releaseId: string) {
    const [release] = await this.db
      .select()
      .from(releases)
      .where(and(eq(releases.id, releaseId), eq(releases.organizationId, orgId)))
      .limit(1);

    if (!release) {
      throw new AppHttpException('NOT_FOUND', 'Release not found', HttpStatus.NOT_FOUND);
    }

    const approvals = await this.db
      .select({
        id: releaseApprovals.id,
        reviewerId: releaseApprovals.reviewerId,
        reviewerEmail: users.email,
        reviewerName: users.fullName,
        decision: releaseApprovals.decision,
        comment: releaseApprovals.comment,
        createdAt: releaseApprovals.createdAt,
      })
      .from(releaseApprovals)
      .innerJoin(users, eq(releaseApprovals.reviewerId, users.id))
      .where(eq(releaseApprovals.releaseId, releaseId));

    return {
      ...release,
      approvals,
    };
  }

  async submit(
    orgId: string,
    releaseId: string,
    actorUserId: string,
    actorApiKeyId?: string | null,
  ) {
    const release = await this.getById(orgId, releaseId);
    if (release.status !== 'draft') {
      throw new AppHttpException(
        'INVALID_STATE',
        `Cannot submit release in status '${release.status}'`,
        HttpStatus.BAD_REQUEST,
      );
    }

    const [updated] = await this.db
      .update(releases)
      .set({ status: 'pending_approval', updatedAt: new Date() })
      .where(eq(releases.id, releaseId))
      .returning();

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'release.submitted',
      resourceType: 'release',
      resourceId: releaseId,
    });

    return updated;
  }

  async approve(
    orgId: string,
    releaseId: string,
    reviewerId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(approveReleaseSchema, rawInput);

    const [membership] = await this.db
      .select()
      .from(organizationMembers)
      .where(
        and(
          eq(organizationMembers.organizationId, orgId),
          eq(organizationMembers.userId, reviewerId),
        ),
      )
      .limit(1);

    const allowedRoles: OrgRole[] = ['owner', 'admin', 'reviewer'];
    if (!membership || !allowedRoles.includes(membership.role as OrgRole)) {
      throw new AppHttpException(
        'FORBIDDEN',
        'Reviewer must have owner, admin, or reviewer role in this organization',
        HttpStatus.FORBIDDEN,
      );
    }

    const { updated, approvedCount } = await this.db.transaction(async (tx) => {
      const [release] = await tx
        .select()
        .from(releases)
        .where(and(eq(releases.id, releaseId), eq(releases.organizationId, orgId)))
        .for('update')
        .limit(1);

      if (!release) {
        throw new AppHttpException('NOT_FOUND', 'Release not found', HttpStatus.NOT_FOUND);
      }

      if (release.createdBy && release.createdBy === reviewerId) {
        throw new AppHttpException(
          'SELF_APPROVAL_FORBIDDEN',
          'Release creator cannot approve or review their own release',
          HttpStatus.FORBIDDEN,
        );
      }

      if (release.status !== 'pending_approval') {
        throw new AppHttpException(
          'INVALID_STATE',
          `Release must be submitted ('pending_approval') before review (current status: '${release.status}')`,
          HttpStatus.BAD_REQUEST,
        );
      }

      const rawManifest = release.manifest as Record<string, unknown>;
      const { revocation: _rev, ...manifestCore } = rawManifest;
      const recomputedHash = computeManifestHash({
        ...(manifestCore as unknown as ReleaseManifest),
        approvals: [],
      });
      if (recomputedHash.toLowerCase() !== release.manifestHash.toLowerCase()) {
        throw new AppHttpException(
          'MANIFEST_HASH_MISMATCH',
          `Stored release manifest failed integrity verification (expected ${release.manifestHash}, computed ${recomputedHash})`,
          HttpStatus.BAD_REQUEST,
        );
      }

      const [existingVote] = await tx
        .select()
        .from(releaseApprovals)
        .where(
          and(
            eq(releaseApprovals.releaseId, releaseId),
            eq(releaseApprovals.reviewerId, reviewerId),
          ),
        )
        .limit(1);

      if (existingVote) {
        throw new AppHttpException(
          'ALREADY_REVIEWED',
          'Reviewer has already recorded a decision for this release',
          HttpStatus.CONFLICT,
        );
      }

      await tx.insert(releaseApprovals).values({
        organizationId: orgId,
        releaseId,
        reviewerId,
        decision: input.decision,
        comment: input.comment ?? null,
      });

      const approvalRows = await tx
        .select({
          reviewerId: releaseApprovals.reviewerId,
          reviewerEmail: users.email,
          decision: releaseApprovals.decision,
          createdAt: releaseApprovals.createdAt,
        })
        .from(releaseApprovals)
        .innerJoin(users, eq(releaseApprovals.reviewerId, users.id))
        .where(eq(releaseApprovals.releaseId, releaseId))
        .orderBy(releaseApprovals.createdAt);

      const approved = approvalRows.filter((a) => a.decision === 'approved').length;
      const rejected = approvalRows.filter((a) => a.decision === 'rejected').length;

      let nextStatus = release.status;
      if (rejected > 0) {
        nextStatus = 'rejected';
      } else if (approved >= release.requiredApprovals) {
        nextStatus = 'approved';
      }

      const manifestApprovals = approvalRows.map((a) => ({
        reviewerId: a.reviewerId,
        reviewerEmail: a.reviewerEmail,
        decision: a.decision as 'approved' | 'rejected',
        decidedAt: a.createdAt.toISOString(),
      }));

      const updatedManifest = {
        ...(release.manifest as Record<string, unknown>),
        approvals: manifestApprovals,
      };

      const [saved] = await tx
        .update(releases)
        .set({
          status: nextStatus,
          manifest: updatedManifest,
          updatedAt: new Date(),
        })
        .where(eq(releases.id, releaseId))
        .returning();

      return { updated: saved, approvedCount: approved };
    });

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId: reviewerId,
      actorApiKeyId,
      action: `release.${input.decision}`,
      resourceType: 'release',
      resourceId: releaseId,
      metadata: {
        nextStatus: updated.status,
        approvedCount,
        requiredApprovals: updated.requiredApprovals,
      },
    });

    await this.notifications.create({
      organizationId: orgId,
      severity: updated.status === 'rejected' ? 'high' : 'info',
      title: `Release v${updated.version} ${updated.status === 'approved' ? 'approved' : updated.status}`,
      message: `Reviewer recorded '${input.decision}' (${approvedCount}/${updated.requiredApprovals} approvals).`,
      resourceType: 'release',
      resourceId: releaseId,
    });

    return this.getById(orgId, updated.id);
  }

  async revoke(
    orgId: string,
    releaseId: string,
    actorUserId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(revokeReleaseSchema, rawInput);

    const [membership] = await this.db
      .select()
      .from(organizationMembers)
      .where(
        and(
          eq(organizationMembers.organizationId, orgId),
          eq(organizationMembers.userId, actorUserId),
        ),
      )
      .limit(1);

    const allowedRoles: OrgRole[] = ['owner', 'admin', 'reviewer'];
    if (!membership || !allowedRoles.includes(membership.role as OrgRole)) {
      throw new AppHttpException(
        'FORBIDDEN',
        'Only owner, admin, or reviewer can revoke a release',
        HttpStatus.FORBIDDEN,
      );
    }

    const updated = await this.db.transaction(async (tx) => {
      const [release] = await tx
        .select()
        .from(releases)
        .where(and(eq(releases.id, releaseId), eq(releases.organizationId, orgId)))
        .for('update')
        .limit(1);

      if (!release) {
        throw new AppHttpException('NOT_FOUND', 'Release not found', HttpStatus.NOT_FOUND);
      }

      if (release.status !== 'approved' && release.status !== 'registered_onchain') {
        throw new AppHttpException(
          'INVALID_STATE',
          `Cannot revoke release in status '${release.status}' (must be 'approved' or 'registered_onchain')`,
          HttpStatus.BAD_REQUEST,
        );
      }

      const updatedManifest = {
        ...(release.manifest as Record<string, unknown>),
        revocation: {
          reason: input.reason,
          revokedBy: actorUserId,
          revokedAt: new Date().toISOString(),
        },
      };

      const [saved] = await tx
        .update(releases)
        .set({
          status: 'revoked',
          manifest: updatedManifest,
          updatedAt: new Date(),
        })
        .where(eq(releases.id, releaseId))
        .returning();

      return saved;
    });

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'release.revoked',
      resourceType: 'release',
      resourceId: releaseId,
      metadata: {
        version: updated.version,
        reason: input.reason,
      },
    });

    await this.notifications.create({
      organizationId: orgId,
      severity: 'critical',
      title: `Release v${updated.version} revoked`,
      message: `Reason: ${input.reason}`,
      resourceType: 'release',
      resourceId: releaseId,
    });

    return this.getById(orgId, updated.id);
  }

  async getHistory(orgId: string, releaseId: string) {
    const release = await this.getById(orgId, releaseId);
    const allContractReleases = await this.db
      .select()
      .from(releases)
      .where(
        and(
          eq(releases.contractId, release.contractId),
          eq(releases.organizationId, orgId),
        ),
      )
      .orderBy(desc(releases.createdAt));

    const history = await Promise.all(
      allContractReleases.map(async (rel) => {
        const approvals = await this.db
          .select({
            id: releaseApprovals.id,
            reviewerId: releaseApprovals.reviewerId,
            reviewerEmail: users.email,
            decision: releaseApprovals.decision,
            comment: releaseApprovals.comment,
            createdAt: releaseApprovals.createdAt,
          })
          .from(releaseApprovals)
          .innerJoin(users, eq(releaseApprovals.reviewerId, users.id))
          .where(eq(releaseApprovals.releaseId, rel.id));
        return { ...rel, approvals };
      }),
    );

    return {
      contractId: release.contractId,
      total: history.length,
      releases: history,
    };
  }

  async generateReport(orgId: string, releaseId: string) {
    const release = await this.getById(orgId, releaseId);
    const reportMarkdown = [
      `# ChainRelease Verification Report — v${release.version}`,
      '',
      `- **Status**: ${release.status}`,
      `- **Risk Classification**: ${release.riskClassification}`,
      `- **Manifest Hash**: \`${release.manifestHash}\``,
      `- **On-Chain Tx Hash**: ${release.onchainTxHash ? `\`${release.onchainTxHash}\`` : 'Not registered on-chain'}`,
      '',
      '## Comparison Summary',
      String((release.comparisonReport as Record<string, unknown>).summary ?? ''),
      '',
      '## Approvals',
      ...release.approvals.map(
        (a) => `- ${a.reviewerEmail}: **${a.decision}** (${a.comment ?? 'No comment'})`,
      ),
    ].join('\n');

    return {
      release,
      markdown: reportMarkdown,
    };
  }
}

@Controller('organizations/:orgId/releases')
@UseGuards(AuthGuard, OrgGuard)
export class ReleasesController {
  constructor(private readonly releasesService: ReleasesService) {}

  @Get()
  @RequireApiKeyScopes('read')
  async list(@Param('orgId') orgId: string) {
    const items = await this.releasesService.list(orgId);
    return ok(items);
  }

  @Post()
  @RequireOrgRoles('owner', 'admin', 'developer', 'reviewer')
  @RequireApiKeyScopes('release')
  async create(
    @Param('orgId') orgId: string,
    @Req() req: AuthenticatedRequest,
    @Body() body: unknown,
  ) {
    const item = await this.releasesService.create(
      orgId,
      req.auth.userId,
      body,
      req.auth.apiKeyId,
    );
    return ok(item);
  }

  @Get(':releaseId')
  @RequireApiKeyScopes('read')
  async getOne(@Param('orgId') orgId: string, @Param('releaseId') releaseId: string) {
    const item = await this.releasesService.getById(orgId, releaseId);
    return ok(item);
  }

  @Post(':releaseId/submit')
  @RequireOrgRoles('owner', 'admin', 'developer', 'reviewer')
  @RequireApiKeyScopes('release')
  async submit(
    @Param('orgId') orgId: string,
    @Param('releaseId') releaseId: string,
    @Req() req: AuthenticatedRequest,
  ) {
    const item = await this.releasesService.submit(
      orgId,
      releaseId,
      req.auth.userId,
      req.auth.apiKeyId,
    );
    return ok(item);
  }

  @Post(':releaseId/approve')
  @RequireOrgRoles('owner', 'admin', 'reviewer')
  @RequireApiKeyScopes('release')
  async approve(
    @Param('orgId') orgId: string,
    @Param('releaseId') releaseId: string,
    @Req() req: AuthenticatedRequest,
    @Body() body: unknown,
  ) {
    const item = await this.releasesService.approve(
      orgId,
      releaseId,
      req.auth.userId,
      body,
      req.auth.apiKeyId,
    );
    return ok(item);
  }

  @Post(':releaseId/revoke')
  @RequireOrgRoles('owner', 'admin', 'reviewer')
  @RequireApiKeyScopes('release')
  async revoke(
    @Param('orgId') orgId: string,
    @Param('releaseId') releaseId: string,
    @Req() req: AuthenticatedRequest,
    @Body() body: unknown,
  ) {
    const item = await this.releasesService.revoke(
      orgId,
      releaseId,
      req.auth.userId,
      body,
      req.auth.apiKeyId,
    );
    return ok(item);
  }

  @Get(':releaseId/history')
  @RequireApiKeyScopes('read')
  async history(@Param('orgId') orgId: string, @Param('releaseId') releaseId: string) {
    const item = await this.releasesService.getHistory(orgId, releaseId);
    return ok(item);
  }

  @Get(':releaseId/report')
  @RequireApiKeyScopes('read')
  async report(@Param('orgId') orgId: string, @Param('releaseId') releaseId: string) {
    const item = await this.releasesService.generateReport(orgId, releaseId);
    return ok(item);
  }
}

@Module({
  imports: [AuditLogsModule, NotificationsModule],
  controllers: [ReleasesController],
  providers: [ReleasesService],
  exports: [ReleasesService],
})
export class ReleasesModule {}
