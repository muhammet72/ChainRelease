import { Controller, Get, Inject } from '@nestjs/common';
import { DB_CONNECTION } from './database/database.constants';
import type { DatabaseConnection } from './db';
import { ok } from './common/envelope';
import { QueueService } from './queue/queue.module';

@Controller('health')
export class HealthController {
  constructor(
    @Inject(DB_CONNECTION) private readonly conn: DatabaseConnection,
    private readonly queueService: QueueService,
  ) {}

  @Get()
  async health() {
    return ok({
      status: 'ok',
      service: 'chainrelease-api',
      databaseDriver: this.conn.driver,
      queueDriver: this.queueService.getQueueBackendStatus(),
      uptimeSeconds: Math.floor(process.uptime()),
    });
  }
}
