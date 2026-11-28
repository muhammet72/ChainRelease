import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Inject,
  Injectable,
  Module,
  Param,
  Post,
  Req,
  UseGuards,
} from '@nestjs/common';
import { SECURITY_ANALYSIS_DISCLAIMER, triggerScanSchema } from '@chainrelease/shared';
import { and, desc, eq } from 'drizzle-orm';
import {
  contractVersions,
  contracts,
  securityFindings,
  securityScans,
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
import { QueueService } from '../queue/queue.module';

@Injectable()
export class AnalysisService {
  constructor(
    @Inject(DRIZZLE_DB) private readonly db: AppDatabase,
    private readonly queueService: QueueService,
    private readonly auditLogs: AuditLogsService,
  ) {}

  async triggerScan(
    orgId: string,
    contractId: string,
    actorUserId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(triggerScanSchema, rawInput ?? {});

    const [contract] = await this.db
      .select()
      .from(contracts)
      .where(and(eq(contracts.id, contractId), eq(contracts.organizationId, orgId)))
      .limit(1);

    if (!contract) {
      throw new AppHttpException('NOT_FOUND', 'Contract not found', HttpStatus.NOT_FOUND);
    }

    const versionId = input.contractVersionId ?? contract.currentVersionId;
    if (!versionId) {
      throw new AppHttpException(
        'VERSION_REQUIRED',
        'Contract has no compiled version to analyze',
        HttpStatus.BAD_REQUEST,
      );
    }

    const [versionRow] = await this.db
      .select()
      .from(contractVersions)
      .where(and(eq(contractVersions.id, versionId), eq(contractVersions.contractId, contractId)))
      .limit(1);

    if (!versionRow) {
      throw new AppHttpException('NOT_FOUND', 'Contract version not found', HttpStatus.NOT_FOUND);
    }

    const [scan] = await this.db
      .insert(securityScans)
      .values({
        organizationId: orgId,
        contractId,
        contractVersionId: versionRow.id,
        status: 'queued',
        toolsUsed: input.tools ?? ['solc-ast', 'heuristics'],
        summary: {
          total: 0,
          critical: 0,
          high: 0,
          medium: 0,
          low: 0,
          informational: 0,
          verifiedCount: 0,
          heuristicCount: 0,
        },
        disclaimer: SECURITY_ANALYSIS_DISCLAIMER,
      })
      .returning();

    await this.queueService.enqueueSecurityScan({
      scanId: scan.id,
      organizationId: orgId,
      contractId,
      contractVersionId: versionRow.id,
    });

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'security_scan.queued',
      resourceType: 'security_scan',
      resourceId: scan.id,
      metadata: {
        contractId,
        contractVersionId: versionRow.id,
        queueBackend: this.queueService.getQueueBackendStatus(),
      },
    });

    return scan;
  }

  async listScans(orgId: string) {
    return this.db
      .select()
      .from(securityScans)
      .where(eq(securityScans.organizationId, orgId))
      .orderBy(desc(securityScans.createdAt));
  }

  async getScan(orgId: string, scanId: string) {
    const [scan] = await this.db
      .select()
      .from(securityScans)
      .where(and(eq(securityScans.id, scanId), eq(securityScans.organizationId, orgId)))
      .limit(1);

    if (!scan) {
      throw new AppHttpException('NOT_FOUND', 'Security scan not found', HttpStatus.NOT_FOUND);
    }

    const findings = await this.db
      .select()
      .from(securityFindings)
      .where(eq(securityFindings.scanId, scanId));

    return {
      ...scan,
      findings,
      verifiedFindings: findings.filter((f) => f.verificationTier === 'verified'),
      heuristicFindings: findings.filter((f) => f.verificationTier === 'heuristic'),
    };
  }
}

@Controller('organizations/:orgId')
@UseGuards(AuthGuard, OrgGuard)
export class AnalysisController {
  constructor(private readonly analysisService: AnalysisService) {}

  @Post('contracts/:contractId/scans')
  @HttpCode(HttpStatus.ACCEPTED)
  @RequireOrgRoles('owner', 'admin', 'developer', 'reviewer')
  @RequireApiKeyScopes('scan')
  async triggerScan(
    @Param('orgId') orgId: string,
    @Param('contractId') contractId: string,
    @Req() req: AuthenticatedRequest,
    @Body() body: unknown,
  ) {
    const scan = await this.analysisService.triggerScan(
      orgId,
      contractId,
      req.auth.userId,
      body,
      req.auth.apiKeyId,
    );
    return ok(scan);
  }

  @Get('scans')
  @RequireApiKeyScopes('read')
  async listScans(@Param('orgId') orgId: string) {
    const scans = await this.analysisService.listScans(orgId);
    return ok(scans);
  }

  @Get('scans/:scanId')
  @RequireApiKeyScopes('read')
  async getScan(@Param('orgId') orgId: string, @Param('scanId') scanId: string) {
    const scan = await this.analysisService.getScan(orgId, scanId);
    return ok(scan);
  }
}

@Module({
  imports: [AuditLogsModule],
  controllers: [AnalysisController],
  providers: [AnalysisService],
  exports: [AnalysisService],
})
export class AnalysisModule {}
