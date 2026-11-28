import {
  Body,
  Controller,
  Get,
  HttpStatus,
  Inject,
  Injectable,
  Module,
  Param,
  Patch,
  Post,
  Query,
  Req,
  UseGuards,
} from '@nestjs/common';
import { getEnv } from '@chainrelease/config';
import {
  RpcUrlValidationError,
  deliverExternalNotification,
  validateRpcUrl,
} from '@chainrelease/blockchain';
import { createIntegrationSchema } from '@chainrelease/shared';
import { and, desc, eq, inArray } from 'drizzle-orm';
import { z } from 'zod';
import { auditLogs, integrations, securityScans, type AppDatabase } from '../db';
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

const dispatchIntegrationSchema = z.object({
  event: z.string().trim().min(2).max(80).default('chainrelease.alert'),
  severity: z.enum(['critical', 'high', 'medium', 'low', 'info']).default('info'),
  title: z.string().trim().min(2).max(200),
  message: z.string().trim().min(1).max(2000),
  resourceType: z.string().trim().max(64).optional(),
  resourceId: z.string().trim().max(128).optional(),
  deliveryId: z.string().trim().max(128).optional(),
  timeoutMs: z.coerce.number().int().min(200).max(30000).optional(),
  maxAttempts: z.coerce.number().int().min(1).max(5).optional(),
  maxPayloadBytes: z.coerce.number().int().min(256).max(262144).optional(),
});

const rotateSecretSchema = z.object({
  secret: z.string().min(12, 'Webhook secret must be at least 12 characters').max(256),
});

const ciGateEvaluateSchema = z.object({
  scanId: z.string().uuid().optional(),
  contractId: z.string().uuid().optional(),
  failOnSeverity: z.enum(['critical', 'high', 'medium', 'low']).default('high'),
  maxCritical: z.coerce.number().int().min(0).optional(),
  maxHigh: z.coerce.number().int().min(0).optional(),
  maxMedium: z.coerce.number().int().min(0).optional(),
  failOnScanError: z.boolean().default(true),
});

function extractTargetUrl(config: Record<string, unknown>): string | null {
  const candidate = config.webhookUrl ?? config.url;
  return typeof candidate === 'string' && candidate.trim().length > 0 ? candidate.trim() : null;
}

function redactIntegrationConfig(config: Record<string, unknown>): Record<string, unknown> {
  const sanitized = { ...config };
  if ('secret' in sanitized && sanitized.secret) {
    sanitized.secret = '***';
  }
  return sanitized;
}

@Injectable()
export class IntegrationsService {
  private readonly deliveredKeys = new Set<string>();

  constructor(
    @Inject(DRIZZLE_DB) private readonly db: AppDatabase,
    private readonly auditLogs: AuditLogsService,
    private readonly queueService: QueueService,
  ) {}

  async list(orgId: string) {
    const rows = await this.db
      .select()
      .from(integrations)
      .where(eq(integrations.organizationId, orgId))
      .orderBy(desc(integrations.createdAt));

    return rows.map((row) => ({
      ...row,
      config: redactIntegrationConfig(row.config),
    }));
  }

  async create(
    orgId: string,
    actorUserId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(createIntegrationSchema, rawInput);
    const env = getEnv();
    const allowLocalhost = env.NODE_ENV !== 'production' && env.ALLOW_LOCALHOST_RPC !== 'false';

    if (input.type === 'webhook' || input.type === 'slack') {
      const targetUrl = extractTargetUrl(input.config);
      if (!targetUrl) {
        throw new AppHttpException(
          'INVALID_INTEGRATION_CONFIG',
          `Integration of type '${input.type}' requires config.url or config.webhookUrl`,
          HttpStatus.BAD_REQUEST,
        );
      }
      try {
        await validateRpcUrl(targetUrl, { nodeEnv: env.NODE_ENV, allowLocalhost });
      } catch (err) {
        throw new AppHttpException(
          'INVALID_WEBHOOK_URL',
          err instanceof RpcUrlValidationError ? err.message : 'Disallowed webhook URL',
          HttpStatus.BAD_REQUEST,
        );
      }
      if ('secret' in input.config && input.config.secret !== undefined) {
        if (typeof input.config.secret !== 'string' || input.config.secret.trim().length < 12) {
          throw new AppHttpException(
            'INVALID_WEBHOOK_SECRET',
            'Webhook signing secret must be a string of at least 12 characters',
            HttpStatus.BAD_REQUEST,
          );
        }
      }
    }

    const [created] = await this.db
      .insert(integrations)
      .values({
        organizationId: orgId,
        type: input.type,
        name: input.name,
        config: input.config,
      })
      .returning();

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'integration.created',
      resourceType: 'integration',
      resourceId: created.id,
      metadata: { type: created.type, name: created.name },
    });

    return {
      ...created,
      config: redactIntegrationConfig(created.config),
    };
  }

  async dispatchNotification(
    orgId: string,
    actorUserId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(dispatchIntegrationSchema, rawInput);
    const env = getEnv();
    const allowLocalhost = env.NODE_ENV !== 'production' && env.ALLOW_LOCALHOST_RPC !== 'false';

    const activeIntegrations = await this.db
      .select()
      .from(integrations)
      .where(and(eq(integrations.organizationId, orgId), eq(integrations.isActive, true)));

    const targets = activeIntegrations.filter(
      (i) => i.type === 'webhook' || i.type === 'slack',
    );

    const results: Array<{
      integrationId: string;
      type: string;
      delivered: boolean;
      queued?: boolean;
      skipped?: boolean;
      attempts?: number;
      statusCode?: number;
      error?: string;
    }> = [];

    for (const integration of targets) {
      const targetUrl = extractTargetUrl(integration.config);
      if (!targetUrl) continue;

      const dedupeKey = input.deliveryId
        ? `${orgId}:${integration.id}:${input.deliveryId}`
        : input.resourceType && input.resourceId
          ? `${orgId}:${integration.id}:${input.resourceType}:${input.resourceId}`
          : null;

      if (dedupeKey && this.deliveredKeys.has(dedupeKey)) {
        results.push({
          integrationId: integration.id,
          type: integration.type,
          delivered: false,
          skipped: true,
        });
        continue;
      }

      const secret =
        typeof integration.config.secret === 'string' ? integration.config.secret : undefined;
      const deliveryId = input.deliveryId ?? dedupeKey ?? undefined;

      if (env.USE_EXTERNAL_WORKER === 'true' && this.queueService.isRedisConnected()) {
        await this.queueService.enqueueNotification(
          {
            organizationId: orgId,
            severity: input.severity,
            channel: 'webhook',
            title: input.title,
            message: input.message,
            resourceType: input.resourceType ?? null,
            resourceId: input.resourceId ?? null,
            integrationId: integration.id,
            integrationType: integration.type as 'webhook' | 'slack',
            targetUrl,
            secret,
            event: input.event,
            deliveryId,
          },
          dedupeKey ? `notif:${dedupeKey}` : undefined,
        );
        if (dedupeKey) this.deliveredKeys.add(dedupeKey);
        results.push({
          integrationId: integration.id,
          type: integration.type,
          delivered: false,
          queued: true,
        });
        continue;
      }

      let deliveryRes;
      try {
        deliveryRes = await deliverExternalNotification({
          type: integration.type as 'webhook' | 'slack',
          targetUrl,
          secret,
          deliveryId,
          timeoutMs: input.timeoutMs,
          maxAttempts: input.maxAttempts,
          maxPayloadBytes: input.maxPayloadBytes,
          payload: {
            event: input.event,
            organizationId: orgId,
            severity: input.severity,
            title: input.title,
            message: input.message,
            resourceType: input.resourceType ?? null,
            resourceId: input.resourceId ?? null,
            timestamp: new Date().toISOString(),
          },
          validationOptions: { nodeEnv: env.NODE_ENV, allowLocalhost },
        });
      } catch (err) {
        deliveryRes = {
          delivered: false,
          deliveryId: deliveryId ?? 'unknown',
          attempts: 1,
          durationMs: 0,
          error: err instanceof Error ? err.message : 'Delivery error',
        };
      }

      if (deliveryRes.delivered) {
        if (dedupeKey) this.deliveredKeys.add(dedupeKey);
        await this.db
          .update(integrations)
          .set({ lastTriggeredAt: new Date() })
          .where(eq(integrations.id, integration.id));
      }

      await this.auditLogs.record({
        organizationId: orgId,
        actorUserId,
        actorApiKeyId,
        action: deliveryRes.delivered
          ? 'integration.delivery_succeeded'
          : 'integration.delivery_failed',
        resourceType: 'integration',
        resourceId: integration.id,
        metadata: {
          type: integration.type,
          event: input.event,
          deliveryId: deliveryRes.deliveryId,
          attempts: deliveryRes.attempts,
          statusCode: deliveryRes.statusCode ?? null,
          responseSnippet: deliveryRes.responseSnippet ?? null,
          durationMs: deliveryRes.durationMs,
          error: deliveryRes.error ?? null,
        },
      });

      results.push({
        integrationId: integration.id,
        type: integration.type,
        ...deliveryRes,
      });
    }

    return {
      totalTargets: targets.length,
      results,
    };
  }

  async rotateSecret(
    orgId: string,
    integrationId: string,
    actorUserId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(rotateSecretSchema, rawInput);
    const [existing] = await this.db
      .select()
      .from(integrations)
      .where(and(eq(integrations.id, integrationId), eq(integrations.organizationId, orgId)))
      .limit(1);

    if (!existing) {
      throw new AppHttpException('NOT_FOUND', 'Integration not found', HttpStatus.NOT_FOUND);
    }

    const updatedConfig = { ...existing.config, secret: input.secret };
    const [updated] = await this.db
      .update(integrations)
      .set({ config: updatedConfig })
      .where(eq(integrations.id, integrationId))
      .returning();

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'integration.secret_rotated',
      resourceType: 'integration',
      resourceId: integrationId,
      metadata: { type: existing.type, name: existing.name },
    });

    return { ...updated, config: redactIntegrationConfig(updated.config) };
  }

  async listDeliveries(orgId: string, integrationId?: string) {
    const conditions = [
      eq(auditLogs.organizationId, orgId),
      eq(auditLogs.resourceType, 'integration'),
      inArray(auditLogs.action, [
        'integration.delivery_succeeded',
        'integration.delivery_failed',
        'integration.delivery_queued',
      ]),
    ];
    if (integrationId) {
      conditions.push(eq(auditLogs.resourceId, integrationId));
    }

    const rows = await this.db
      .select()
      .from(auditLogs)
      .where(and(...conditions))
      .orderBy(desc(auditLogs.createdAt))
      .limit(100);

    return rows.map((row) => {
      const meta = (row.metadata ?? {}) as Record<string, unknown>;
      return {
        id: row.id,
        integrationId: row.resourceId,
        status:
          row.action === 'integration.delivery_succeeded'
            ? 'delivered'
            : row.action === 'integration.delivery_queued'
              ? 'queued'
              : 'failed',
        type: meta.type ?? null,
        event: meta.event ?? null,
        deliveryId: meta.deliveryId ?? null,
        attempts: meta.attempts ?? null,
        statusCode: meta.statusCode ?? null,
        responseSnippet: meta.responseSnippet ?? null,
        durationMs: meta.durationMs ?? null,
        error: meta.error ?? null,
        createdAt: row.createdAt,
      };
    });
  }

  async evaluateCiSecurityGate(orgId: string, rawInput: unknown) {
    const input = parseWithZod(ciGateEvaluateSchema, rawInput);
    if (!input.scanId && !input.contractId) {
      throw new AppHttpException(
        'INVALID_INPUT',
        'Either scanId or contractId must be provided to evaluate the CI security gate',
        HttpStatus.BAD_REQUEST,
      );
    }

    const scanRows = input.scanId
      ? await this.db
          .select()
          .from(securityScans)
          .where(and(eq(securityScans.id, input.scanId), eq(securityScans.organizationId, orgId)))
          .limit(1)
      : await this.db
          .select()
          .from(securityScans)
          .where(
            and(
              eq(securityScans.contractId, input.contractId!),
              eq(securityScans.organizationId, orgId),
            ),
          )
          .orderBy(desc(securityScans.createdAt))
          .limit(1);

    const scan = scanRows[0];
    if (!scan) {
      throw new AppHttpException('NOT_FOUND', 'Security scan not found', HttpStatus.NOT_FOUND);
    }

    const summary = {
      total: Number((scan.summary as Record<string, number>)?.total ?? 0),
      critical: Number((scan.summary as Record<string, number>)?.critical ?? 0),
      high: Number((scan.summary as Record<string, number>)?.high ?? 0),
      medium: Number((scan.summary as Record<string, number>)?.medium ?? 0),
      low: Number((scan.summary as Record<string, number>)?.low ?? 0),
      informational: Number((scan.summary as Record<string, number>)?.informational ?? 0),
    };

    const violations: string[] = [];

    if (scan.status === 'failed') {
      if (input.failOnScanError) {
        violations.push(`Security scan failed: ${scan.errorMessage ?? 'unknown scan error'}`);
      }
    } else if (scan.status !== 'completed') {
      violations.push(`Security scan is not completed (current status: '${scan.status}')`);
    } else {
      const severityRank: Record<string, number> = {
        critical: 4,
        high: 3,
        medium: 2,
        low: 1,
      };
      const minFailRank = severityRank[input.failOnSeverity];

      if (input.maxCritical !== undefined) {
        if (summary.critical > input.maxCritical) {
          violations.push(
            `Found ${summary.critical} critical finding(s) exceeding maxCritical=${input.maxCritical}`,
          );
        }
      } else if (minFailRank <= 4 && summary.critical > 0) {
        violations.push(
          `Found ${summary.critical} critical finding(s) exceeding failOnSeverity='${input.failOnSeverity}'`,
        );
      }

      if (input.maxHigh !== undefined) {
        if (summary.high > input.maxHigh) {
          violations.push(`Found ${summary.high} high finding(s) exceeding maxHigh=${input.maxHigh}`);
        }
      } else if (minFailRank <= 3 && summary.high > 0) {
        violations.push(
          `Found ${summary.high} high finding(s) exceeding failOnSeverity='${input.failOnSeverity}'`,
        );
      }

      if (input.maxMedium !== undefined) {
        if (summary.medium > input.maxMedium) {
          violations.push(
            `Found ${summary.medium} medium finding(s) exceeding maxMedium=${input.maxMedium}`,
          );
        }
      } else if (minFailRank <= 2 && summary.medium > 0) {
        violations.push(
          `Found ${summary.medium} medium finding(s) exceeding failOnSeverity='${input.failOnSeverity}'`,
        );
      }

      if (minFailRank <= 1 && summary.low > 0) {
        violations.push(
          `Found ${summary.low} low finding(s) exceeding failOnSeverity='${input.failOnSeverity}'`,
        );
      }
    }

    const passed = violations.length === 0;
    return {
      passed,
      exitCode: passed ? 0 : 1,
      scanId: scan.id,
      contractId: scan.contractId,
      scanStatus: scan.status,
      threshold: {
        failOnSeverity: input.failOnSeverity,
        maxCritical: input.maxCritical ?? null,
        maxHigh: input.maxHigh ?? null,
        maxMedium: input.maxMedium ?? null,
        failOnScanError: input.failOnScanError,
      },
      summary,
      violations,
      findingsCount: summary.total,
      evaluatedAt: new Date().toISOString(),
    };
  }

  generateGithubWorkflowYaml(
    orgId: string,
    projectId?: string,
    failOnSeverity: 'critical' | 'high' | 'medium' | 'low' = 'high',
  ): string {
    return `name: ChainRelease Contract Security & Release Gate

on:
  pull_request:
    paths:
      - 'contracts/**'
  push:
    branches: [main]

jobs:
  chainrelease-verify:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Setup Node.js
        uses: actions/setup-node@v4
        with:
          node-version: '20'

      - name: Compile Contracts & Run Tests
        run: |
          set -euo pipefail
          npm ci
          npm run test:contracts

      - name: Register Contract, Run Security Scan & Enforce CI Gate
        env:
          CHAINRELEASE_API_URL: \${{ secrets.CHAINRELEASE_API_URL }}
          CHAINRELEASE_API_KEY: \${{ secrets.CHAINRELEASE_API_KEY }}
          CHAINRELEASE_ORG_ID: "${orgId}"
          CHAINRELEASE_PROJECT_ID: "${projectId || '<YOUR_PROJECT_ID>'}"
          CHAINRELEASE_CHAIN_ID: "11155111"
          CHAINRELEASE_CONTRACT_NAME: "Vault"
          CHAINRELEASE_CONTRACT_ADDRESS: \${{ vars.CHAINRELEASE_CONTRACT_ADDRESS }}
          CHAINRELEASE_CONTRACT_PATH: "contracts/Vault.sol"
          CHAINRELEASE_VERSION: "1.0.0"
          CHAINRELEASE_FAIL_ON_SEVERITY: "${failOnSeverity}"
        run: |
          set -euo pipefail
          PAYLOAD=\$(node -e '
            const fs = require("node:fs");
            const sourceCode = fs.readFileSync(process.env.CHAINRELEASE_CONTRACT_PATH, "utf8");
            console.log(JSON.stringify({
              projectId: process.env.CHAINRELEASE_PROJECT_ID,
              chainId: Number(process.env.CHAINRELEASE_CHAIN_ID || 11155111),
              name: process.env.CHAINRELEASE_CONTRACT_NAME,
              address: process.env.CHAINRELEASE_CONTRACT_ADDRESS,
              version: process.env.CHAINRELEASE_VERSION || "1.0.0",
              sourceCode,
              gitCommitHash: process.env.GITHUB_SHA
            }));
          ')
          REG_RESP=\$(curl -sfS -X POST "\$CHAINRELEASE_API_URL/organizations/\$CHAINRELEASE_ORG_ID/contracts" \\
            -H "X-API-Key: \$CHAINRELEASE_API_KEY" \\
            -H "Content-Type: application/json" \\
            -d "\$PAYLOAD")
          CONTRACT_ID=\$(node -e 'const r = JSON.parse(process.argv[1]); console.log(r.data.contract.id);' "\$REG_RESP")

          SCAN_RESP=\$(curl -sfS -X POST "\$CHAINRELEASE_API_URL/organizations/\$CHAINRELEASE_ORG_ID/contracts/\$CONTRACT_ID/scans" \\
            -H "X-API-Key: \$CHAINRELEASE_API_KEY" \\
            -H "Content-Type: application/json" \\
            -d '{}')
          SCAN_ID=\$(node -e 'const r = JSON.parse(process.argv[1]); console.log(r.data.id);' "\$SCAN_RESP")

          for i in \$(seq 1 30); do
            STATUS_RESP=\$(curl -sfS -H "X-API-Key: \$CHAINRELEASE_API_KEY" \\
              "\$CHAINRELEASE_API_URL/organizations/\$CHAINRELEASE_ORG_ID/scans/\$SCAN_ID")
            STATUS=\$(node -e 'const r = JSON.parse(process.argv[1]); console.log(r.data.status);' "\$STATUS_RESP")
            if [ "\$STATUS" = "completed" ] || [ "\$STATUS" = "failed" ]; then
              break
            fi
            sleep 2
          done

          GATE_RESP=\$(curl -sfS -X POST "\$CHAINRELEASE_API_URL/organizations/\$CHAINRELEASE_ORG_ID/integrations/ci-gate" \\
            -H "X-API-Key: \$CHAINRELEASE_API_KEY" \\
            -H "Content-Type: application/json" \\
            -d "{\\"scanId\\":\\"\$SCAN_ID\\",\\"failOnSeverity\\":\\"\$CHAINRELEASE_FAIL_ON_SEVERITY\\",\\"failOnScanError\\":true}")
          echo "\$GATE_RESP" > chainrelease-scan-report.json
          node -e '
            const r = JSON.parse(process.argv[1]).data;
            console.log(JSON.stringify(r, null, 2));
            if (!r.passed) process.exit(r.exitCode || 1);
          ' "\$GATE_RESP"
`;
  }
}

@Controller('organizations/:orgId/integrations')
@UseGuards(AuthGuard, OrgGuard)
export class IntegrationsController {
  constructor(private readonly integrationsService: IntegrationsService) {}

  @Get()
  @RequireApiKeyScopes('read')
  async list(@Param('orgId') orgId: string) {
    const items = await this.integrationsService.list(orgId);
    return ok(items);
  }

  @Post()
  @RequireOrgRoles('owner', 'admin', 'developer')
  @RequireApiKeyScopes('write')
  async create(
    @Param('orgId') orgId: string,
    @Req() req: AuthenticatedRequest,
    @Body() body: unknown,
  ) {
    const item = await this.integrationsService.create(
      orgId,
      req.auth.userId,
      body,
      req.auth.apiKeyId,
    );
    return ok(item);
  }

  @Patch(':integrationId/secret')
  @RequireOrgRoles('owner', 'admin')
  @RequireApiKeyScopes('write')
  async rotateSecret(
    @Param('orgId') orgId: string,
    @Param('integrationId') integrationId: string,
    @Req() req: AuthenticatedRequest,
    @Body() body: unknown,
  ) {
    const item = await this.integrationsService.rotateSecret(
      orgId,
      integrationId,
      req.auth.userId,
      body,
      req.auth.apiKeyId,
    );
    return ok(item);
  }

  @Post('dispatch')
  @RequireOrgRoles('owner', 'admin', 'developer')
  @RequireApiKeyScopes('write')
  async dispatch(
    @Param('orgId') orgId: string,
    @Req() req: AuthenticatedRequest,
    @Body() body: unknown,
  ) {
    const res = await this.integrationsService.dispatchNotification(
      orgId,
      req.auth.userId,
      body,
      req.auth.apiKeyId,
    );
    return ok(res);
  }

  @Get('deliveries')
  @RequireApiKeyScopes('read')
  async listDeliveries(
    @Param('orgId') orgId: string,
    @Query('integrationId') integrationId?: string,
  ) {
    const items = await this.integrationsService.listDeliveries(orgId, integrationId);
    return ok(items);
  }

  @Post('ci-gate')
  @RequireApiKeyScopes('scan')
  async evaluateCiGate(@Param('orgId') orgId: string, @Body() body: unknown) {
    const res = await this.integrationsService.evaluateCiSecurityGate(orgId, body);
    return ok(res);
  }

  @Get('github-workflow')
  @RequireApiKeyScopes('read')
  async githubWorkflow(
    @Param('orgId') orgId: string,
    @Query('projectId') projectId?: string,
    @Query('failOnSeverity') failOnSeverity?: 'critical' | 'high' | 'medium' | 'low',
  ) {
    const yaml = this.integrationsService.generateGithubWorkflowYaml(
      orgId,
      projectId,
      failOnSeverity ?? 'high',
    );
    return ok({ filename: '.github/workflows/chainrelease.yml', yaml });
  }
}

@Module({
  imports: [AuditLogsModule],
  controllers: [IntegrationsController],
  providers: [IntegrationsService],
  exports: [IntegrationsService],
})
export class IntegrationsModule {}
