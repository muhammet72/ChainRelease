import {
  CanActivate,
  ExecutionContext,
  HttpStatus,
  Inject,
  Injectable,
  SetMetadata,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { getEnv } from '@chainrelease/config';
import { sha256Hex } from '@chainrelease/blockchain';
import type { ApiKeyScope, OrgRole } from '@chainrelease/shared';
import { and, eq, isNull } from 'drizzle-orm';
import type { Request } from 'express';
import jwt from 'jsonwebtoken';
import { apiKeys, organizationMembers, users, type AppDatabase } from '../db';
import { DRIZZLE_DB } from '../database/database.constants';
import { AppHttpException } from './envelope';

export interface AuthContext {
  authType: 'jwt' | 'api_key';
  userId: string;
  email: string;
  fullName: string;
  apiKeyId?: string;
  apiKeyOrgId?: string;
  apiKeyScopes?: string[];
  orgRole?: OrgRole;
}

export interface AuthenticatedRequest extends Request {
  auth: AuthContext;
}

export const ROLES_KEY = 'required_org_roles';
export const RequireOrgRoles = (...roles: OrgRole[]) => SetMetadata(ROLES_KEY, roles);

export const SCOPES_KEY = 'required_api_key_scopes';
export const RequireApiKeyScopes = (...scopes: ApiKeyScope[]) => SetMetadata(SCOPES_KEY, scopes);

@Injectable()
export class AuthGuard implements CanActivate {
  constructor(@Inject(DRIZZLE_DB) private readonly db: AppDatabase) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<AuthenticatedRequest>();
    const authHeader = req.headers.authorization;
    const apiKeyHeader = req.headers['x-api-key'];

    if (typeof apiKeyHeader === 'string' && apiKeyHeader.trim().length > 0) {
      return this.authenticateApiKey(req, apiKeyHeader.trim());
    }

    if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
      const token = authHeader.slice(7).trim();
      return this.authenticateJwt(req, token);
    }

    throw new AppHttpException(
      'UNAUTHORIZED',
      'Missing Authorization Bearer token or X-API-Key header',
      HttpStatus.UNAUTHORIZED,
    );
  }

  private async authenticateJwt(req: AuthenticatedRequest, token: string): Promise<boolean> {
    const env = getEnv();
    try {
      const payload = jwt.verify(token, env.JWT_ACCESS_SECRET) as {
        sub: string;
        email: string;
        type: string;
      };
      if (payload.type !== 'access') {
        throw new Error('Invalid token type');
      }
      const [user] = await this.db
        .select()
        .from(users)
        .where(eq(users.id, payload.sub))
        .limit(1);

      if (!user || !user.isActive) {
        throw new AppHttpException('UNAUTHORIZED', 'Invalid or expired access token', HttpStatus.UNAUTHORIZED);
      }

      req.auth = {
        authType: 'jwt',
        userId: user.id,
        email: user.email,
        fullName: user.fullName,
      };
      return true;
    } catch (err) {
      if (err instanceof AppHttpException) throw err;
      throw new AppHttpException('UNAUTHORIZED', 'Invalid or expired access token', HttpStatus.UNAUTHORIZED);
    }
  }

  private async authenticateApiKey(req: AuthenticatedRequest, rawKey: string): Promise<boolean> {
    const keyHash = sha256Hex(rawKey);
    const [keyRow] = await this.db
      .select()
      .from(apiKeys)
      .where(and(eq(apiKeys.keyHash, keyHash), isNull(apiKeys.revokedAt)))
      .limit(1);

    if (!keyRow) {
      throw new AppHttpException('UNAUTHORIZED', 'Invalid or revoked API key', HttpStatus.UNAUTHORIZED);
    }
    if (keyRow.expiresAt && keyRow.expiresAt.getTime() < Date.now()) {
      throw new AppHttpException('UNAUTHORIZED', 'API key has expired', HttpStatus.UNAUTHORIZED);
    }

    const [creator] = await this.db
      .select()
      .from(users)
      .where(eq(users.id, keyRow.createdBy))
      .limit(1);

    if (!creator || !creator.isActive) {
      throw new AppHttpException('UNAUTHORIZED', 'Invalid or revoked API key', HttpStatus.UNAUTHORIZED);
    }

    await this.db
      .update(apiKeys)
      .set({ lastUsedAt: new Date() })
      .where(eq(apiKeys.id, keyRow.id));

    req.auth = {
      authType: 'api_key',
      userId: keyRow.createdBy,
      email: creator?.email ?? 'api-key@chainrelease.local',
      fullName: creator?.fullName ?? keyRow.name,
      apiKeyId: keyRow.id,
      apiKeyOrgId: keyRow.organizationId,
      apiKeyScopes: keyRow.scopes,
    };
    return true;
  }
}

@Injectable()
export class OrgGuard implements CanActivate {
  constructor(
    @Inject(DRIZZLE_DB) private readonly db: AppDatabase,
    private readonly reflector: Reflector,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<AuthenticatedRequest>();
    const rawOrgId = req.params.orgId;
    const orgId = Array.isArray(rawOrgId) ? rawOrgId[0] : rawOrgId;
    if (!orgId) {
      throw new AppHttpException('BAD_REQUEST', 'Organization ID parameter is required', HttpStatus.BAD_REQUEST);
    }

    if (req.auth.authType === 'api_key') {
      if (req.auth.apiKeyOrgId !== orgId) {
        throw new AppHttpException(
          'FORBIDDEN',
          'API key is not authorized for this organization',
          HttpStatus.FORBIDDEN,
        );
      }

      const requiredScopes = this.reflector.getAllAndOverride<ApiKeyScope[] | undefined>(
        SCOPES_KEY,
        [context.getHandler(), context.getClass()],
      );

      if (!requiredScopes || requiredScopes.length === 0) {
        throw new AppHttpException(
          'FORBIDDEN',
          'API key access is not permitted on this endpoint',
          HttpStatus.FORBIDDEN,
        );
      }

      const keyScopes = Array.isArray(req.auth.apiKeyScopes) ? req.auth.apiKeyScopes : [];
      if (!requiredScopes.every((scope) => keyScopes.includes(scope))) {
        throw new AppHttpException(
          'FORBIDDEN',
          `API key lacks required scope(s): ${requiredScopes.join(', ')}`,
          HttpStatus.FORBIDDEN,
        );
      }
    }

    const [membership] = await this.db
      .select()
      .from(organizationMembers)
      .where(
        and(
          eq(organizationMembers.organizationId, orgId),
          eq(organizationMembers.userId, req.auth.userId),
        ),
      )
      .limit(1);

    if (!membership) {
      throw new AppHttpException(
        'FORBIDDEN',
        'You do not have access to this organization',
        HttpStatus.FORBIDDEN,
      );
    }

    const role = membership.role as OrgRole;
    req.auth.orgRole = role;

    const requiredRoles = this.reflector.getAllAndOverride<OrgRole[] | undefined>(ROLES_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);

    if (requiredRoles && requiredRoles.length > 0 && !requiredRoles.includes(role)) {
      throw new AppHttpException(
        'FORBIDDEN',
        `Action requires one of roles: ${requiredRoles.join(', ')}`,
        HttpStatus.FORBIDDEN,
      );
    }

    return true;
  }
}

@Injectable()
export class PlatformAdminGuard implements CanActivate {
  canActivate(context: ExecutionContext): boolean {
    const req = context.switchToHttp().getRequest<AuthenticatedRequest>();
    if (!req.auth || req.auth.authType !== 'jwt') {
      throw new AppHttpException(
        'FORBIDDEN',
        'Platform admin JWT authentication is required',
        HttpStatus.FORBIDDEN,
      );
    }

    const env = getEnv();
    const allowedEmails = env.PLATFORM_ADMIN_EMAILS
      .split(',')
      .map((email) => email.trim().toLowerCase())
      .filter(Boolean);

    if (!allowedEmails.includes(req.auth.email.toLowerCase())) {
      throw new AppHttpException(
        'FORBIDDEN',
        'Platform admin privileges are required for this operation',
        HttpStatus.FORBIDDEN,
      );
    }

    return true;
  }
}
