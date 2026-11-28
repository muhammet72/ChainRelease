import crypto from 'node:crypto';
import {
  Body,
  Controller,
  Get,
  HttpStatus,
  Inject,
  Injectable,
  Module,
  Post,
  Req,
  UseGuards,
} from '@nestjs/common';
import { getEnv } from '@chainrelease/config';
import { sha256Hex } from '@chainrelease/blockchain';
import { loginSchema, registerSchema } from '@chainrelease/shared';
import bcrypt from 'bcryptjs';
import { and, eq, isNull } from 'drizzle-orm';
import jwt from 'jsonwebtoken';
import {
  organizationMembers,
  organizations,
  refreshTokens,
  users,
  type AppDatabase,
} from '../db';
import { DRIZZLE_DB } from '../database/database.constants';
import { AuthGuard, type AuthenticatedRequest } from '../common/auth.guard';
import { AppHttpException, ok } from '../common/envelope';
import { parseWithZod } from '../common/validation';
import { AuditLogsModule, AuditLogsService } from '../audit-logs/audit-logs.module';

function slugify(input: string): string {
  return input
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
}

const MAX_FAILED_LOGIN_ATTEMPTS = 5;
const LOGIN_LOCKOUT_WINDOW_MS = 15 * 60 * 1000;

@Injectable()
export class AuthService {
  private readonly failedLoginAttempts = new Map<
    string,
    { count: number; firstFailedAt: number; lockedUntil: number }
  >();

  constructor(
    @Inject(DRIZZLE_DB) private readonly db: AppDatabase,
    private readonly auditLogs: AuditLogsService,
  ) {}

  private checkLoginLockout(email: string): void {
    const entry = this.failedLoginAttempts.get(email);
    if (!entry) return;
    const now = Date.now();
    if (entry.lockedUntil > now) {
      throw new AppHttpException(
        'LOGIN_RATE_LIMITED',
        'Too many failed login attempts. Please try again later.',
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }
    if (now - entry.firstFailedAt > LOGIN_LOCKOUT_WINDOW_MS) {
      this.failedLoginAttempts.delete(email);
    }
  }

  private recordFailedLogin(email: string): void {
    const now = Date.now();
    const existing = this.failedLoginAttempts.get(email);
    if (!existing || now - existing.firstFailedAt > LOGIN_LOCKOUT_WINDOW_MS) {
      this.failedLoginAttempts.set(email, { count: 1, firstFailedAt: now, lockedUntil: 0 });
      return;
    }
    const nextCount = existing.count + 1;
    this.failedLoginAttempts.set(email, {
      count: nextCount,
      firstFailedAt: existing.firstFailedAt,
      lockedUntil: nextCount >= MAX_FAILED_LOGIN_ATTEMPTS ? now + LOGIN_LOCKOUT_WINDOW_MS : 0,
    });
  }

  async register(rawInput: unknown) {
    const input = parseWithZod(registerSchema, rawInput);
    const email = input.email.toLowerCase();

    const [existing] = await this.db
      .select()
      .from(users)
      .where(eq(users.email, email))
      .limit(1);

    if (existing) {
      throw new AppHttpException('EMAIL_EXISTS', 'Email is already registered', HttpStatus.CONFLICT);
    }

    const passwordHash = await bcrypt.hash(input.password, 10);
    const [user] = await this.db
      .insert(users)
      .values({
        email,
        passwordHash,
        fullName: input.fullName,
      })
      .returning();

    const orgName = input.organizationName || `${input.fullName}'s Workspace`;
    const baseSlug = slugify(orgName) || 'workspace';
    const uniqueSlug = `${baseSlug}-${crypto.randomBytes(2).toString('hex')}`;

    const [org] = await this.db
      .insert(organizations)
      .values({
        name: orgName,
        slug: uniqueSlug,
      })
      .returning();

    await this.db.insert(organizationMembers).values({
      organizationId: org.id,
      userId: user.id,
      role: 'owner',
    });

    await this.auditLogs.record({
      organizationId: org.id,
      actorUserId: user.id,
      action: 'user.registered',
      resourceType: 'organization',
      resourceId: org.id,
      metadata: { email: user.email },
    });

    const tokens = await this.issueTokens(user.id, user.email);
    return {
      user: {
        id: user.id,
        email: user.email,
        fullName: user.fullName,
      },
      organization: org,
      ...tokens,
    };
  }

  async login(rawInput: unknown) {
    const input = parseWithZod(loginSchema, rawInput);
    const email = input.email.toLowerCase();

    this.checkLoginLockout(email);

    const [user] = await this.db
      .select()
      .from(users)
      .where(eq(users.email, email))
      .limit(1);

    if (!user) {
      this.recordFailedLogin(email);
      throw new AppHttpException('INVALID_CREDENTIALS', 'Invalid email or password', HttpStatus.UNAUTHORIZED);
    }

    const matches = await bcrypt.compare(input.password, user.passwordHash);
    if (!matches || !user.isActive) {
      this.recordFailedLogin(email);
      throw new AppHttpException('INVALID_CREDENTIALS', 'Invalid email or password', HttpStatus.UNAUTHORIZED);
    }

    this.failedLoginAttempts.delete(email);

    const memberships = await this.getUserOrganizations(user.id);
    const tokens = await this.issueTokens(user.id, user.email);

    return {
      user: {
        id: user.id,
        email: user.email,
        fullName: user.fullName,
      },
      organizations: memberships,
      ...tokens,
    };
  }

  async refresh(refreshToken: string) {
    if (!refreshToken) {
      throw new AppHttpException('UNAUTHORIZED', 'Refresh token required', HttpStatus.UNAUTHORIZED);
    }
    const env = getEnv();
    let payload: { sub: string; email: string; type: string };
    try {
      payload = jwt.verify(refreshToken, env.JWT_REFRESH_SECRET) as {
        sub: string;
        email: string;
        type: string;
      };
      if (payload.type !== 'refresh') {
        throw new Error('Wrong token type');
      }
    } catch {
      throw new AppHttpException('UNAUTHORIZED', 'Invalid or expired refresh token', HttpStatus.UNAUTHORIZED);
    }

    const tokenHash = sha256Hex(refreshToken);
    const [stored] = await this.db
      .select()
      .from(refreshTokens)
      .where(and(eq(refreshTokens.tokenHash, tokenHash), isNull(refreshTokens.revokedAt)))
      .limit(1);

    if (!stored || stored.expiresAt.getTime() < Date.now()) {
      throw new AppHttpException('UNAUTHORIZED', 'Invalid or expired refresh token', HttpStatus.UNAUTHORIZED);
    }

    const [user] = await this.db
      .select()
      .from(users)
      .where(eq(users.id, payload.sub))
      .limit(1);

    if (!user || !user.isActive) {
      await this.revokeAllUserRefreshTokens(payload.sub);
      throw new AppHttpException('UNAUTHORIZED', 'Invalid or expired refresh token', HttpStatus.UNAUTHORIZED);
    }

    await this.db
      .update(refreshTokens)
      .set({ revokedAt: new Date() })
      .where(eq(refreshTokens.id, stored.id));

    return this.issueTokens(user.id, user.email);
  }

  async revokeAllUserRefreshTokens(userId: string): Promise<void> {
    await this.db
      .update(refreshTokens)
      .set({ revokedAt: new Date() })
      .where(and(eq(refreshTokens.userId, userId), isNull(refreshTokens.revokedAt)));
  }

  async logout(refreshToken?: string) {
    if (refreshToken) {
      const tokenHash = sha256Hex(refreshToken);
      await this.db
        .update(refreshTokens)
        .set({ revokedAt: new Date() })
        .where(eq(refreshTokens.tokenHash, tokenHash));
    }
    return { loggedOut: true };
  }

  async getUserOrganizations(userId: string) {
    const rows = await this.db
      .select({
        id: organizations.id,
        name: organizations.name,
        slug: organizations.slug,
        planTier: organizations.planTier,
        role: organizationMembers.role,
        createdAt: organizations.createdAt,
      })
      .from(organizationMembers)
      .innerJoin(organizations, eq(organizationMembers.organizationId, organizations.id))
      .where(eq(organizationMembers.userId, userId));

    return rows;
  }

  private async issueTokens(userId: string, email: string) {
    const env = getEnv();
    const accessToken = jwt.sign(
      { sub: userId, email, type: 'access' },
      env.JWT_ACCESS_SECRET,
      { expiresIn: env.JWT_ACCESS_TTL as jwt.SignOptions['expiresIn'] },
    );

    const refreshToken = jwt.sign(
      { sub: userId, email, type: 'refresh', jti: crypto.randomUUID() },
      env.JWT_REFRESH_SECRET,
      { expiresIn: env.JWT_REFRESH_TTL as jwt.SignOptions['expiresIn'] },
    );

    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);
    await this.db.insert(refreshTokens).values({
      userId,
      tokenHash: sha256Hex(refreshToken),
      expiresAt,
    });

    return { accessToken, refreshToken };
  }
}

@Controller('auth')
export class AuthController {
  constructor(private readonly authService: AuthService) {}

  @Post('register')
  async register(@Body() body: unknown) {
    const data = await this.authService.register(body);
    return ok(data);
  }

  @Post('login')
  async login(@Body() body: unknown) {
    const data = await this.authService.login(body);
    return ok(data);
  }

  @Post('refresh')
  async refresh(@Body() body: { refreshToken?: string }) {
    const data = await this.authService.refresh(body?.refreshToken ?? '');
    return ok(data);
  }

  @Post('logout')
  async logout(@Body() body: { refreshToken?: string }) {
    const data = await this.authService.logout(body?.refreshToken);
    return ok(data);
  }

  @Get('me')
  @UseGuards(AuthGuard)
  async me(@Req() req: AuthenticatedRequest) {
    const orgs = await this.authService.getUserOrganizations(req.auth.userId);
    return ok({
      user: {
        id: req.auth.userId,
        email: req.auth.email,
        fullName: req.auth.fullName,
      },
      organizations: orgs,
    });
  }
}

@Module({
  imports: [AuditLogsModule],
  controllers: [AuthController],
  providers: [AuthService],
  exports: [AuthService],
})
export class AuthModule {}
