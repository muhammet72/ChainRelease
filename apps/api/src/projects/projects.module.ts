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
  Patch,
  Post,
  Req,
  UseGuards,
} from '@nestjs/common';
import { deriveOnchainProjectId } from '@chainrelease/blockchain';
import { createProjectSchema } from '@chainrelease/shared';
import { and, desc, eq } from 'drizzle-orm';
import { z } from 'zod';
import { projects, type AppDatabase } from '../db';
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

const updateProjectSchema = createProjectSchema.partial();

@Injectable()
export class ProjectsService {
  constructor(
    @Inject(DRIZZLE_DB) private readonly db: AppDatabase,
    private readonly auditLogs: AuditLogsService,
  ) {}

  async list(orgId: string) {
    return this.db
      .select()
      .from(projects)
      .where(eq(projects.organizationId, orgId))
      .orderBy(desc(projects.createdAt));
  }

  async create(
    orgId: string,
    actorUserId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(createProjectSchema, rawInput);
    const slug = input.slug || slugify(input.name) || 'project';

    const [existing] = await this.db
      .select()
      .from(projects)
      .where(and(eq(projects.organizationId, orgId), eq(projects.slug, slug)))
      .limit(1);

    if (existing) {
      throw new AppHttpException(
        'PROJECT_SLUG_EXISTS',
        `Project with slug '${slug}' already exists in this organization`,
        HttpStatus.CONFLICT,
      );
    }

    const onchainProjectId = deriveOnchainProjectId(orgId, slug);

    const [created] = await this.db
      .insert(projects)
      .values({
        organizationId: orgId,
        name: input.name,
        slug,
        description: input.description ?? null,
        repoUrl: input.repoUrl || null,
        defaultChainId: input.defaultChainId,
        onchainProjectId,
      })
      .returning();

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'project.created',
      resourceType: 'project',
      resourceId: created.id,
      metadata: { name: created.name, slug: created.slug, onchainProjectId },
    });

    return created;
  }

  async getById(orgId: string, projectId: string) {
    const [project] = await this.db
      .select()
      .from(projects)
      .where(and(eq(projects.id, projectId), eq(projects.organizationId, orgId)))
      .limit(1);

    if (!project) {
      throw new AppHttpException('NOT_FOUND', 'Project not found', HttpStatus.NOT_FOUND);
    }
    return project;
  }

  async update(
    orgId: string,
    projectId: string,
    actorUserId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(updateProjectSchema, rawInput);
    await this.getById(orgId, projectId);

    const [updated] = await this.db
      .update(projects)
      .set({
        ...(input.name !== undefined ? { name: input.name } : {}),
        ...(input.description !== undefined ? { description: input.description } : {}),
        ...(input.repoUrl !== undefined ? { repoUrl: input.repoUrl || null } : {}),
        ...(input.defaultChainId !== undefined ? { defaultChainId: input.defaultChainId } : {}),
        updatedAt: new Date(),
      })
      .where(and(eq(projects.id, projectId), eq(projects.organizationId, orgId)))
      .returning();

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'project.updated',
      resourceType: 'project',
      resourceId: projectId,
      metadata: input,
    });

    return updated;
  }

  async remove(
    orgId: string,
    projectId: string,
    actorUserId: string,
    actorApiKeyId?: string | null,
  ) {
    await this.getById(orgId, projectId);
    await this.db
      .delete(projects)
      .where(and(eq(projects.id, projectId), eq(projects.organizationId, orgId)));

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'project.deleted',
      resourceType: 'project',
      resourceId: projectId,
    });

    return { deleted: true, id: projectId };
  }
}

@Controller('organizations/:orgId/projects')
@UseGuards(AuthGuard, OrgGuard)
export class ProjectsController {
  constructor(private readonly projectsService: ProjectsService) {}

  @Get()
  @RequireApiKeyScopes('read')
  async list(@Param('orgId') orgId: string) {
    const items = await this.projectsService.list(orgId);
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
    const item = await this.projectsService.create(
      orgId,
      req.auth.userId,
      body,
      req.auth.apiKeyId,
    );
    return ok(item);
  }

  @Get(':projectId')
  @RequireApiKeyScopes('read')
  async getOne(@Param('orgId') orgId: string, @Param('projectId') projectId: string) {
    const item = await this.projectsService.getById(orgId, projectId);
    return ok(item);
  }

  @Patch(':projectId')
  @RequireOrgRoles('owner', 'admin', 'developer')
  @RequireApiKeyScopes('write')
  async update(
    @Param('orgId') orgId: string,
    @Param('projectId') projectId: string,
    @Req() req: AuthenticatedRequest,
    @Body() body: unknown,
  ) {
    const item = await this.projectsService.update(
      orgId,
      projectId,
      req.auth.userId,
      body,
      req.auth.apiKeyId,
    );
    return ok(item);
  }

  @Delete(':projectId')
  @RequireOrgRoles('owner', 'admin')
  @RequireApiKeyScopes('write')
  async remove(
    @Param('orgId') orgId: string,
    @Param('projectId') projectId: string,
    @Req() req: AuthenticatedRequest,
  ) {
    const res = await this.projectsService.remove(
      orgId,
      projectId,
      req.auth.userId,
      req.auth.apiKeyId,
    );
    return ok(res);
  }
}

@Module({
  imports: [AuditLogsModule],
  controllers: [ProjectsController],
  providers: [ProjectsService],
  exports: [ProjectsService],
})
export class ProjectsModule {}
