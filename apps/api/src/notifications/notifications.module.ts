import {
  Controller,
  Get,
  Inject,
  Injectable,
  Module,
  Param,
  Patch,
  Post,
  UseGuards,
} from '@nestjs/common';
import { and, desc, eq } from 'drizzle-orm';
import { notifications, type AppDatabase } from '../db';
import { DRIZZLE_DB } from '../database/database.constants';
import { AuthGuard, OrgGuard, RequireApiKeyScopes } from '../common/auth.guard';
import { ok } from '../common/envelope';

@Injectable()
export class NotificationsService {
  constructor(@Inject(DRIZZLE_DB) private readonly db: AppDatabase) {}

  async create(input: {
    organizationId: string;
    userId?: string | null;
    severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
    channel?: 'in_app' | 'webhook';
    title: string;
    message: string;
    resourceType?: string;
    resourceId?: string;
  }) {
    const [row] = await this.db
      .insert(notifications)
      .values({
        organizationId: input.organizationId,
        userId: input.userId ?? null,
        severity: input.severity,
        channel: input.channel ?? 'in_app',
        title: input.title,
        message: input.message,
        resourceType: input.resourceType ?? null,
        resourceId: input.resourceId ?? null,
      })
      .returning();
    return row;
  }

  async listByOrg(orgId: string) {
    return this.db
      .select()
      .from(notifications)
      .where(eq(notifications.organizationId, orgId))
      .orderBy(desc(notifications.createdAt))
      .limit(100);
  }

  async markRead(orgId: string, notificationId: string) {
    const [row] = await this.db
      .update(notifications)
      .set({ isRead: true, readAt: new Date() })
      .where(
        and(
          eq(notifications.id, notificationId),
          eq(notifications.organizationId, orgId),
        ),
      )
      .returning();
    return row ?? null;
  }

  async markAllRead(orgId: string) {
    await this.db
      .update(notifications)
      .set({ isRead: true, readAt: new Date() })
      .where(and(eq(notifications.organizationId, orgId), eq(notifications.isRead, false)));
    return { markedRead: true };
  }
}

@Controller('organizations/:orgId/notifications')
@UseGuards(AuthGuard, OrgGuard)
export class NotificationsController {
  constructor(private readonly notificationsService: NotificationsService) {}

  @Get()
  @RequireApiKeyScopes('read')
  async list(@Param('orgId') orgId: string) {
    const items = await this.notificationsService.listByOrg(orgId);
    return ok(items);
  }

  @Patch(':notificationId/read')
  @RequireApiKeyScopes('write')
  async markRead(
    @Param('orgId') orgId: string,
    @Param('notificationId') notificationId: string,
  ) {
    const item = await this.notificationsService.markRead(orgId, notificationId);
    return ok(item);
  }

  @Post('read-all')
  @RequireApiKeyScopes('write')
  async markAllRead(@Param('orgId') orgId: string) {
    const res = await this.notificationsService.markAllRead(orgId);
    return ok(res);
  }
}

@Module({
  controllers: [NotificationsController],
  providers: [NotificationsService],
  exports: [NotificationsService],
})
export class NotificationsModule {}
