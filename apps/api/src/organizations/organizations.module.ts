import crypto from 'node:crypto';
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
  Req,
  UseGuards,
} from '@nestjs/common';
import {
  addOrgMemberSchema,
  createOrganizationSchema,
  updateOrgMemberRoleSchema,
} from '@chainrelease/shared';
import { and, desc, eq } from 'drizzle-orm';
import {
  contracts,
  monitoringEvents,
  notifications,
  organizationMembers,
  organizations,
  projects,
  releases,
  securityFindings,
  securityScans,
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

function slugify(input: string): string {
  return input
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
}

@Injectable()
export class OrganizationsService {
  constructor(
    @Inject(DRIZZLE_DB) private readonly db: AppDatabase,
    private readonly auditLogs: AuditLogsService,
  ) {}

  async listForUser(userId: string) {
    return this.db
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
  }

  async create(userId: string, rawInput: unknown) {
    const input = parseWithZod(createOrganizationSchema, rawInput);
    const baseSlug = input.slug || slugify(input.name) || 'org';
    const slug = `${baseSlug}-${crypto.randomBytes(2).toString('hex')}`;

    const [org] = await this.db
      .insert(organizations)
      .values({ name: input.name, slug })
      .returning();

    await this.db.insert(organizationMembers).values({
      organizationId: org.id,
      userId,
      role: 'owner',
    });

    await this.auditLogs.record({
      organizationId: org.id,
      actorUserId: userId,
      action: 'organization.created',
      resourceType: 'organization',
      resourceId: org.id,
      metadata: { name: org.name, slug: org.slug },
    });

    return { ...org, role: 'owner' };
  }

  async getOverview(orgId: string) {
    const [org] = await this.db
      .select()
      .from(organizations)
      .where(eq(organizations.id, orgId))
      .limit(1);

    if (!org) {
      throw new AppHttpException('NOT_FOUND', 'Organization not found', HttpStatus.NOT_FOUND);
    }

    const [orgProjects, orgContracts, orgScans, orgFindings, orgReleases, orgEvents, orgNotifs] =
      await Promise.all([
        this.db.select().from(projects).where(eq(projects.organizationId, orgId)),
        this.db.select().from(contracts).where(eq(contracts.organizationId, orgId)),
        this.db
          .select()
          .from(securityScans)
          .where(eq(securityScans.organizationId, orgId))
          .orderBy(desc(securityScans.createdAt)),
        this.db
          .select()
          .from(securityFindings)
          .where(eq(securityFindings.organizationId, orgId)),
        this.db
          .select()
          .from(releases)
          .where(eq(releases.organizationId, orgId))
          .orderBy(desc(releases.createdAt)),
        this.db
          .select()
          .from(monitoringEvents)
          .where(eq(monitoringEvents.organizationId, orgId))
          .orderBy(desc(monitoringEvents.detectedAt)),
        this.db
          .select()
          .from(notifications)
          .where(and(eq(notifications.organizationId, orgId), eq(notifications.isRead, false))),
      ]);

    const findingsBySeverity = {
      critical: orgFindings.filter((f) => f.severity === 'critical').length,
      high: orgFindings.filter((f) => f.severity === 'high').length,
      medium: orgFindings.filter((f) => f.severity === 'medium').length,
      low: orgFindings.filter((f) => f.severity === 'low').length,
      informational: orgFindings.filter((f) => f.severity === 'informational').length,
      verified: orgFindings.filter((f) => f.verificationTier === 'verified').length,
      heuristic: orgFindings.filter((f) => f.verificationTier === 'heuristic').length,
    };

    return {
      organization: org,
      kpis: {
        activeProjects: orgProjects.length,
        monitoredContracts: orgContracts.length,
        verifiedContracts: orgContracts.filter((c) => c.verificationStatus === 'verified').length,
        proxyContracts: orgContracts.filter((c) => c.isProxy).length,
        totalScans: orgScans.length,
        totalFindings: orgFindings.length,
        findingsBySeverity,
        pendingReleases: orgReleases.filter(
          (r) => r.status === 'draft' || r.status === 'pending_approval',
        ).length,
        onchainReleases: orgReleases.filter((r) => r.status === 'registered_onchain').length,
        monitoringAlerts: orgEvents.filter((e) => !e.isExpectedChange).length,
        unreadNotifications: orgNotifs.length,
      },
      recentReleases: orgReleases.slice(0, 5),
      recentEvents: orgEvents.slice(0, 5),
      recentScans: orgScans.slice(0, 5),
    };
  }

  async listMembers(orgId: string) {
    return this.db
      .select({
        id: organizationMembers.id,
        userId: users.id,
        email: users.email,
        fullName: users.fullName,
        role: organizationMembers.role,
        createdAt: organizationMembers.createdAt,
      })
      .from(organizationMembers)
      .innerJoin(users, eq(organizationMembers.userId, users.id))
      .where(eq(organizationMembers.organizationId, orgId));
  }

  async addMember(
    orgId: string,
    actorUserId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(addOrgMemberSchema, rawInput);
    const [user] = await this.db
      .select()
      .from(users)
      .where(eq(users.email, input.email.toLowerCase()))
      .limit(1);

    if (!user) {
      throw new AppHttpException(
        'USER_NOT_FOUND',
        `No registered user found with email ${input.email}`,
        HttpStatus.NOT_FOUND,
      );
    }

    const [existing] = await this.db
      .select()
      .from(organizationMembers)
      .where(
        and(
          eq(organizationMembers.organizationId, orgId),
          eq(organizationMembers.userId, user.id),
        ),
      )
      .limit(1);

    if (existing) {
      throw new AppHttpException('ALREADY_MEMBER', 'User is already a member', HttpStatus.CONFLICT);
    }

    const [member] = await this.db
      .insert(organizationMembers)
      .values({
        organizationId: orgId,
        userId: user.id,
        role: input.role,
      })
      .returning();

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'organization.member_added',
      resourceType: 'organization_member',
      resourceId: member.id,
      metadata: { targetEmail: user.email, role: input.role },
    });

    return {
      ...member,
      email: user.email,
      fullName: user.fullName,
    };
  }

  async updateMemberRole(
    orgId: string,
    memberId: string,
    actorUserId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(updateOrgMemberRoleSchema, rawInput);
    const [updated] = await this.db
      .update(organizationMembers)
      .set({ role: input.role })
      .where(
        and(
          eq(organizationMembers.id, memberId),
          eq(organizationMembers.organizationId, orgId),
        ),
      )
      .returning();

    if (!updated) {
      throw new AppHttpException('NOT_FOUND', 'Member not found', HttpStatus.NOT_FOUND);
    }

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'organization.member_role_updated',
      resourceType: 'organization_member',
      resourceId: memberId,
      metadata: { role: input.role },
    });

    return updated;
  }
}

@Controller('organizations')
@UseGuards(AuthGuard)
export class OrganizationsController {
  constructor(private readonly orgService: OrganizationsService) {}

  @Get()
  async list(@Req() req: AuthenticatedRequest) {
    const orgs = await this.orgService.listForUser(req.auth.userId);
    return ok(orgs);
  }

  @Post()
  async create(@Req() req: AuthenticatedRequest, @Body() body: unknown) {
    const org = await this.orgService.create(req.auth.userId, body);
    return ok(org);
  }

  @Get(':orgId')
  @UseGuards(OrgGuard)
  @RequireApiKeyScopes('read')
  async overview(@Param('orgId') orgId: string) {
    const data = await this.orgService.getOverview(orgId);
    return ok(data);
  }

  @Get(':orgId/members')
  @UseGuards(OrgGuard)
  @RequireApiKeyScopes('read')
  async listMembers(@Param('orgId') orgId: string) {
    const members = await this.orgService.listMembers(orgId);
    return ok(members);
  }

  @Post(':orgId/members')
  @UseGuards(OrgGuard)
  @RequireOrgRoles('owner', 'admin')
  @RequireApiKeyScopes('write')
  async addMember(
    @Param('orgId') orgId: string,
    @Req() req: AuthenticatedRequest,
    @Body() body: unknown,
  ) {
    const member = await this.orgService.addMember(
      orgId,
      req.auth.userId,
      body,
      req.auth.apiKeyId,
    );
    return ok(member);
  }

  @Patch(':orgId/members/:memberId')
  @UseGuards(OrgGuard)
  @RequireOrgRoles('owner', 'admin')
  @RequireApiKeyScopes('write')
  async updateMember(
    @Param('orgId') orgId: string,
    @Param('memberId') memberId: string,
    @Req() req: AuthenticatedRequest,
    @Body() body: unknown,
  ) {
    const updated = await this.orgService.updateMemberRole(
      orgId,
      memberId,
      req.auth.userId,
      body,
      req.auth.apiKeyId,
    );
    return ok(updated);
  }
}

@Module({
  imports: [AuditLogsModule],
  controllers: [OrganizationsController],
  providers: [OrganizationsService],
  exports: [OrganizationsService],
})
export class OrganizationsModule {}
