import { Module } from '@nestjs/common';
import { AnalysisModule } from './analysis/analysis.module';
import { ApiKeysModule } from './api-keys/api-keys.module';
import { AuditLogsModule } from './audit-logs/audit-logs.module';
import { AuthModule } from './auth/auth.module';
import { BlockchainModule } from './blockchain/blockchain.module';
import { ContractsModule } from './contracts/contracts.module';
import { DatabaseModule } from './database/database.module';
import { HealthController } from './health.controller';
import { IntegrationsModule } from './integrations/integrations.module';
import { MonitoringModule } from './monitoring/monitoring.module';
import { NotificationsModule } from './notifications/notifications.module';
import { OrganizationsModule } from './organizations/organizations.module';
import { ProjectsModule } from './projects/projects.module';
import { QueueModule } from './queue/queue.module';
import { ReleasesModule } from './releases/releases.module';
import { UsersModule } from './users/users.module';
import { VerificationModule } from './verification/verification.module';

@Module({
  imports: [
    DatabaseModule,
    QueueModule,
    AuditLogsModule,
    NotificationsModule,
    AuthModule,
    UsersModule,
    OrganizationsModule,
    ProjectsModule,
    ContractsModule,
    VerificationModule,
    AnalysisModule,
    ReleasesModule,
    BlockchainModule,
    MonitoringModule,
    ApiKeysModule,
    IntegrationsModule,
  ],
  controllers: [HealthController],
})
export class AppModule {}
