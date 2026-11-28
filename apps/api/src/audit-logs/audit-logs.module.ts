import { Controller, Get, Inject, Param, Req, UseGuards } from '@nestjs/common';
import { desc, eq } from 'drizzle-orm';
import { auditLogs, type AppDatabase } from '../db';
import { DRIZZLE_DB } from '../database/database.constants';
import { AuthGuard, OrgGuard, RequireApiKeyScopes } from '../common/auth.guard';
import { ok } from '../common/envelope';
import { Injectable, Module } from '@nestjs/common';

const SENSITIVE_KEY_PATTERN =
  /password|secret|private_?key|access_?token|refresh_?token|api_?key|authorization|cookie|bearer/i;

export function sanitizeAuditMetadata(value: unknown, depth = 0): unknown {
  if (depth > 6 || value === null || value === undefined) return value;
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeAuditMetadata(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_PATTERN.test(k)) {
        out[k] = '***';
      } else {
        out[k] = sanitizeAuditMetadata(v, depth + 1);
      }
    }
    return out;
  }
  return value;
}

@Injectable()
export class AuditLogsService {
  constructor(@Inject(DRIZZLE_DB) private readonly db: AppDatabase) {}

  async record(input: {
    organizationId: string;
    actorUserId?: string | null;
    actorApiKeyId?: string | null;
    action: string;
    resourceType: string;
    resourceId?: string | null;
    metadata?: Record<string, unknown>;
    ipAddress?: string | null;
  }): Promise<void> {
    const sanitizedMetadata = (sanitizeAuditMetadata(input.metadata ?? {}) ??
      {}) as Record<string, unknown>;
    await this.db.insert(auditLogs).values({
      organizationId: input.organizationId,
      actorUserId: input.actorUserId ?? null,
      actorApiKeyId: input.actorApiKeyId ?? null,
      action: input.action,
      resourceType: input.resourceType,
      resourceId: input.resourceId ?? null,
      metadata: sanitizedMetadata,
      ipAddress: input.ipAddress ?? null,
    });
  }

  async listByOrg(orgId: string) {
    return this.db
      .select()
      .from(auditLogs)
      .where(eq(auditLogs.organizationId, orgId))
      .orderBy(desc(auditLogs.createdAt))
      .limit(100);
  }
}

@Controller('organizations/:orgId/audit-logs')
@UseGuards(AuthGuard, OrgGuard)
export class AuditLogsController {
  constructor(private readonly auditLogsService: AuditLogsService) {}

  @Get()
  @RequireApiKeyScopes('read')
  async list(@Param('orgId') orgId: string) {
    const rows = await this.auditLogsService.listByOrg(orgId);
    return ok(rows);
  }
}

@Module({
  controllers: [AuditLogsController],
  providers: [AuditLogsService],
  exports: [AuditLogsService],
})
export class AuditLogsModule {}
