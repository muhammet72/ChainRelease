import crypto from 'node:crypto';
import {
  Body,
  Controller,
  Delete,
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
import { sha256Hex } from '@chainrelease/blockchain';
import { createApiKeySchema } from '@chainrelease/shared';
import { and, desc, eq, isNull } from 'drizzle-orm';
import { apiKeys, type AppDatabase } from '../db';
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

function generateSecretKey(): { rawKey: string; keyPrefix: string; keyHash: string } {
  const token = crypto.randomBytes(24).toString('hex');
  const rawKey = `cr_live_${token}`;
  return {
    rawKey,
    keyPrefix: rawKey.slice(0, 16),
    keyHash: sha256Hex(rawKey),
  };
}

@Injectable()
export class ApiKeysService {
  constructor(
    @Inject(DRIZZLE_DB) private readonly db: AppDatabase,
    private readonly auditLogs: AuditLogsService,
  ) {}

  async list(orgId: string) {
    return this.db
      .select({
        id: apiKeys.id,
        name: apiKeys.name,
        keyPrefix: apiKeys.keyPrefix,
        scopes: apiKeys.scopes,
        lastUsedAt: apiKeys.lastUsedAt,
        expiresAt: apiKeys.expiresAt,
        revokedAt: apiKeys.revokedAt,
        createdAt: apiKeys.createdAt,
      })
      .from(apiKeys)
      .where(eq(apiKeys.organizationId, orgId))
      .orderBy(desc(apiKeys.createdAt));
  }

  async create(
    orgId: string,
    actorUserId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(createApiKeySchema, rawInput);
    const { rawKey, keyPrefix, keyHash } = generateSecretKey();
    const expiresAt = input.expiresInDays
      ? new Date(Date.now() + input.expiresInDays * 24 * 60 * 60 * 1000)
      : null;

    const [created] = await this.db
      .insert(apiKeys)
      .values({
        organizationId: orgId,
        createdBy: actorUserId,
        name: input.name,
        keyPrefix,
        keyHash,
        scopes: input.scopes,
        expiresAt,
      })
      .returning({
        id: apiKeys.id,
        name: apiKeys.name,
        keyPrefix: apiKeys.keyPrefix,
        scopes: apiKeys.scopes,
        expiresAt: apiKeys.expiresAt,
        createdAt: apiKeys.createdAt,
      });

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'api_key.created',
      resourceType: 'api_key',
      resourceId: created.id,
      metadata: { name: created.name, keyPrefix },
    });

    return {
      ...created,
      secretKey: rawKey,
    };
  }

  async rotate(
    orgId: string,
    keyId: string,
    actorUserId: string,
    actorApiKeyId?: string | null,
  ) {
    const [existing] = await this.db
      .select()
      .from(apiKeys)
      .where(
        and(
          eq(apiKeys.id, keyId),
          eq(apiKeys.organizationId, orgId),
          isNull(apiKeys.revokedAt),
        ),
      )
      .limit(1);

    if (!existing) {
      throw new AppHttpException('NOT_FOUND', 'Active API key not found', HttpStatus.NOT_FOUND);
    }

    const { rawKey, keyPrefix, keyHash } = generateSecretKey();
    const [updated] = await this.db
      .update(apiKeys)
      .set({ keyPrefix, keyHash })
      .where(eq(apiKeys.id, keyId))
      .returning({
        id: apiKeys.id,
        name: apiKeys.name,
        keyPrefix: apiKeys.keyPrefix,
        scopes: apiKeys.scopes,
        expiresAt: apiKeys.expiresAt,
      });

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'api_key.rotated',
      resourceType: 'api_key',
      resourceId: keyId,
      metadata: { keyPrefix },
    });

    return {
      ...updated,
      secretKey: rawKey,
    };
  }

  async revoke(
    orgId: string,
    keyId: string,
    actorUserId: string,
    actorApiKeyId?: string | null,
  ) {
    const [updated] = await this.db
      .update(apiKeys)
      .set({ revokedAt: new Date() })
      .where(and(eq(apiKeys.id, keyId), eq(apiKeys.organizationId, orgId)))
      .returning({ id: apiKeys.id, revokedAt: apiKeys.revokedAt });

    if (!updated) {
      throw new AppHttpException('NOT_FOUND', 'API key not found', HttpStatus.NOT_FOUND);
    }

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'api_key.revoked',
      resourceType: 'api_key',
      resourceId: keyId,
    });

    return updated;
  }
}

@Controller('organizations/:orgId/api-keys')
@UseGuards(AuthGuard, OrgGuard)
export class ApiKeysController {
  constructor(private readonly apiKeysService: ApiKeysService) {}

  @Get()
  @RequireApiKeyScopes('read')
  async list(@Param('orgId') orgId: string) {
    const items = await this.apiKeysService.list(orgId);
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
    const item = await this.apiKeysService.create(
      orgId,
      req.auth.userId,
      body,
      req.auth.apiKeyId,
    );
    return ok(item);
  }

  @Post(':keyId/rotate')
  @RequireOrgRoles('owner', 'admin')
  @RequireApiKeyScopes('write')
  async rotate(
    @Param('orgId') orgId: string,
    @Param('keyId') keyId: string,
    @Req() req: AuthenticatedRequest,
  ) {
    const item = await this.apiKeysService.rotate(
      orgId,
      keyId,
      req.auth.userId,
      req.auth.apiKeyId,
    );
    return ok(item);
  }

  @Delete(':keyId')
  @RequireOrgRoles('owner', 'admin')
  @RequireApiKeyScopes('write')
  async revoke(
    @Param('orgId') orgId: string,
    @Param('keyId') keyId: string,
    @Req() req: AuthenticatedRequest,
  ) {
    const item = await this.apiKeysService.revoke(
      orgId,
      keyId,
      req.auth.userId,
      req.auth.apiKeyId,
    );
    return ok(item);
  }
}

@Module({
  imports: [AuditLogsModule],
  controllers: [ApiKeysController],
  providers: [ApiKeysService],
  exports: [ApiKeysService],
})
export class ApiKeysModule {}
