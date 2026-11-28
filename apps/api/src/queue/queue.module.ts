import {
  Global,
  HttpStatus,
  Inject,
  Injectable,
  Module,
  OnModuleDestroy,
} from '@nestjs/common';
import { getEnv } from '@chainrelease/config';
import {
  analyzeSoliditySecurity,
  deliverExternalNotification,
} from '@chainrelease/blockchain';
import { Queue } from 'bullmq';
import { and, eq } from 'drizzle-orm';
import IORedis from 'ioredis';
import {
  contractVersions,
  contracts,
  notifications,
  securityFindings,
  securityScans,
  type AppDatabase,
} from '../db';
import { DRIZZLE_DB } from '../database/database.constants';
import { AppHttpException } from '../common/envelope';
import { NotificationsModule, NotificationsService } from '../notifications/notifications.module';

export interface SecurityScanJobData {
  scanId: string;
  organizationId: string;
  contractId: string;
  contractVersionId: string;
}

export interface MonitoringJobData {
  organizationId: string;
  contractId?: string;
  ruleId?: string;
  blockNumber?: number;
  triggeredAt?: string;
}

export interface NotificationJobData {
  organizationId: string;
  userId?: string | null;
  severity?: 'critical' | 'high' | 'medium' | 'low' | 'info';
  channel?: 'in_app' | 'webhook';
  title: string;
  message: string;
  resourceType?: string | null;
  resourceId?: string | null;
  integrationId?: string;
  integrationType?: 'webhook' | 'slack';
  targetUrl?: string;
  secret?: string;
  event?: string;
  deliveryId?: string;
}

const DEFAULT_JOB_OPTIONS = {
  attempts: 3,
  backoff: { type: 'exponential' as const, delay: 1000 },
  removeOnComplete: 100,
  removeOnFail: 200,
};

@Injectable()
export class QueueService implements OnModuleDestroy {
  private redisClient: IORedis | null = null;
  private scanQueue: Queue<SecurityScanJobData> | null = null;
  private monitoringQueue: Queue<MonitoringJobData> | null = null;
  private notificationQueue: Queue<NotificationJobData> | null = null;
  private redisConnected = false;
  private readonly pendingJobs = new Set<Promise<void>>();

  constructor(
    @Inject(DRIZZLE_DB) private readonly db: AppDatabase,
    private readonly notifications: NotificationsService,
  ) {
    this.tryInitBullMq();
  }

  private tryInitBullMq(): void {
    const env = getEnv();
    if (env.USE_EXTERNAL_WORKER !== 'true') {
      this.redisConnected = false;
      return;
    }

    try {
      const client = new IORedis(env.REDIS_URL, {
        maxRetriesPerRequest: null,
        lazyConnect: true,
        retryStrategy: (times) => Math.min(times * 250, 5000),
      });
      client.on('error', () => {
        this.redisConnected = false;
      });
      client.on('close', () => {
        this.redisConnected = false;
      });
      client.on('ready', () => {
        this.redisConnected = true;
      });
      this.redisClient = client;

      const bullConnection = client as unknown as NonNullable<
        ConstructorParameters<typeof Queue>[1]
      >['connection'];

      client
        .connect()
        .then(() => {
          this.redisConnected = true;
          this.scanQueue = new Queue<SecurityScanJobData>('security-scans', {
            connection: bullConnection,
          });
          this.monitoringQueue = new Queue<MonitoringJobData>('blockchain-monitoring', {
            connection: bullConnection,
          });
          this.notificationQueue = new Queue<NotificationJobData>('notifications', {
            connection: bullConnection,
          });
          this.scheduleRecurringMonitoring().catch(() => undefined);
        })
        .catch(() => {
          this.redisConnected = false;
        });
    } catch {
      this.redisConnected = false;
    }
  }

  getQueueBackendStatus(): 'bullmq_redis' | 'bullmq_redis_disconnected' | 'async_in_process_worker' {
    const env = getEnv();
    if (env.USE_EXTERNAL_WORKER === 'true') {
      return this.redisConnected && this.scanQueue ? 'bullmq_redis' : 'bullmq_redis_disconnected';
    }
    return 'async_in_process_worker';
  }

  isRedisConnected(): boolean {
    return this.redisConnected;
  }

  /**
   * Enqueues a security scan asynchronously so HTTP handlers return 202 Accepted immediately.
   */
  async enqueueSecurityScan(job: SecurityScanJobData): Promise<void> {
    const env = getEnv();
    if (env.USE_EXTERNAL_WORKER === 'true') {
      if (!this.redisConnected || !this.scanQueue) {
        await this.db
          .update(securityScans)
          .set({
            status: 'failed',
            errorMessage: 'External worker queue (Redis) is unavailable',
            completedAt: new Date(),
          })
          .where(eq(securityScans.id, job.scanId));

        throw new AppHttpException(
          'QUEUE_UNAVAILABLE',
          'External worker queue (Redis) is unavailable',
          HttpStatus.SERVICE_UNAVAILABLE,
        );
      }

      try {
        await this.scanQueue.add('run-scan', job, {
          ...DEFAULT_JOB_OPTIONS,
          jobId: `scan:${job.scanId}`,
        });
        return;
      } catch (err) {
        this.redisConnected = false;
        await this.db
          .update(securityScans)
          .set({
            status: 'failed',
            errorMessage:
              err instanceof Error ? err.message : 'Failed to enqueue job on Redis queue',
            completedAt: new Date(),
          })
          .where(eq(securityScans.id, job.scanId));

        throw new AppHttpException(
          'QUEUE_UNAVAILABLE',
          'External worker queue (Redis) is unavailable',
          HttpStatus.SERVICE_UNAVAILABLE,
        );
      }
    }

    // Non-blocking async dispatch executing the exact same scan processor off the request turn
    const runPromise = new Promise<void>((resolve) => {
      setImmediate(async () => {
        try {
          await this.processSecurityScanJob(job);
        } finally {
          resolve();
        }
      });
    });
    this.pendingJobs.add(runPromise);
    runPromise.finally(() => this.pendingJobs.delete(runPromise));
  }

  async scheduleRecurringMonitoring(intervalMs = 60_000): Promise<void> {
    const env = getEnv();
    if (env.USE_EXTERNAL_WORKER !== 'true' || !this.redisConnected || !this.monitoringQueue) {
      return;
    }
    await this.monitoringQueue.add(
      'recurring-blockchain-monitoring',
      { organizationId: '*', triggeredAt: new Date().toISOString() },
      {
        ...DEFAULT_JOB_OPTIONS,
        jobId: 'recurring-blockchain-monitoring',
        repeat: { every: intervalMs },
      },
    );
  }

  async enqueueMonitoring(job: MonitoringJobData, jobId?: string): Promise<void> {
    const env = getEnv();
    if (env.USE_EXTERNAL_WORKER !== 'true') return;
    if (!this.redisConnected || !this.monitoringQueue) {
      throw new AppHttpException(
        'QUEUE_UNAVAILABLE',
        'External worker queue (Redis) is unavailable',
        HttpStatus.SERVICE_UNAVAILABLE,
      );
    }
    await this.monitoringQueue.add('run-monitoring', job, {
      ...DEFAULT_JOB_OPTIONS,
      ...(jobId ? { jobId } : {}),
    });
  }

  async enqueueNotification(job: NotificationJobData, jobId?: string): Promise<void> {
    const env = getEnv();
    if (env.USE_EXTERNAL_WORKER !== 'true') {
      if (job.targetUrl && job.integrationType) {
        const allowLocalhost = env.NODE_ENV !== 'production' && env.ALLOW_LOCALHOST_RPC !== 'false';
        await deliverExternalNotification({
          type: job.integrationType,
          targetUrl: job.targetUrl,
          secret: job.secret,
          deliveryId: job.deliveryId,
          payload: {
            event: job.event ?? 'chainrelease.notification',
            organizationId: job.organizationId,
            severity: job.severity ?? 'info',
            title: job.title,
            message: job.message,
            resourceType: job.resourceType ?? null,
            resourceId: job.resourceId ?? null,
            timestamp: new Date().toISOString(),
          },
          validationOptions: { nodeEnv: env.NODE_ENV, allowLocalhost },
        });
        return;
      }
      await this.notifications.create({
        organizationId: job.organizationId,
        userId: job.userId ?? undefined,
        severity: job.severity ?? 'info',
        channel: job.channel ?? 'in_app',
        title: job.title,
        message: job.message,
        resourceType: job.resourceType ?? undefined,
        resourceId: job.resourceId ?? undefined,
      });
      return;
    }
    if (!this.redisConnected || !this.notificationQueue) {
      throw new AppHttpException(
        'QUEUE_UNAVAILABLE',
        'External worker queue (Redis) is unavailable',
        HttpStatus.SERVICE_UNAVAILABLE,
      );
    }
    await this.notificationQueue.add('send-notification', job, {
      ...DEFAULT_JOB_OPTIONS,
      ...(jobId ? { jobId } : {}),
    });
  }

  async drainPendingJobs(): Promise<void> {
    if (this.pendingJobs.size > 0) {
      await Promise.all(Array.from(this.pendingJobs));
    }
  }

  async processSecurityScanJob(job: SecurityScanJobData): Promise<void> {
    const env = getEnv();

    // Idempotency guard: never re-run or duplicate findings for an already completed scan
    const [existingScan] = await this.db
      .select({ status: securityScans.status })
      .from(securityScans)
      .where(eq(securityScans.id, job.scanId))
      .limit(1);

    if (existingScan?.status === 'completed') {
      return;
    }

    await this.db
      .update(securityScans)
      .set({ status: 'running', startedAt: new Date() })
      .where(eq(securityScans.id, job.scanId));

    try {
      const [contract] = await this.db
        .select()
        .from(contracts)
        .where(eq(contracts.id, job.contractId))
        .limit(1);

      const [versionRow] = await this.db
        .select()
        .from(contractVersions)
        .where(eq(contractVersions.id, job.contractVersionId))
        .limit(1);

      if (!contract || !versionRow) {
        throw new Error('Contract or version record missing for scan');
      }

      const result = await analyzeSoliditySecurity({
        sourceCode: versionRow.sourceCode,
        contractName: contract.name,
        compilerVersion: versionRow.compilerVersion,
        slitherBin: env.SLITHER_BIN,
      });

      await this.db.delete(securityFindings).where(eq(securityFindings.scanId, job.scanId));

      if (result.findings.length > 0) {
        await this.db.insert(securityFindings).values(
          result.findings.map((f) => ({
            organizationId: job.organizationId,
            scanId: job.scanId,
            findingCode: f.findingCode,
            title: f.title,
            severity: f.severity,
            confidence: f.confidence,
            verificationTier: f.verificationTier,
            category: f.category,
            description: f.description,
            affectedContract: f.affectedContract,
            affectedFunction: f.affectedFunction,
            lineStart: f.lineStart,
            lineEnd: f.lineEnd,
            evidence: f.evidence,
            remediation: f.remediation,
            analysisTool: f.analysisTool,
          })),
        );
      }

      await this.db
        .update(securityScans)
        .set({
          status: 'completed',
          toolsUsed: result.toolsUsed,
          summary: result.summary as unknown as Record<string, number>,
          disclaimer: result.disclaimer,
          completedAt: new Date(),
          errorMessage: null,
        })
        .where(eq(securityScans.id, job.scanId));

      if (result.summary.critical > 0 || result.summary.high > 0) {
        const [existingNotif] = await this.db
          .select({ id: notifications.id })
          .from(notifications)
          .where(
            and(
              eq(notifications.organizationId, job.organizationId),
              eq(notifications.resourceType, 'security_scan'),
              eq(notifications.resourceId, job.scanId),
            ),
          )
          .limit(1);

        if (!existingNotif) {
          await this.notifications.create({
            organizationId: job.organizationId,
            severity: result.summary.critical > 0 ? 'critical' : 'high',
            title: `Security scan flagged ${result.summary.critical} critical / ${result.summary.high} high findings`,
            message: `Contract ${contract.name} v${versionRow.version} analysis completed (${result.summary.verifiedCount} verified, ${result.summary.heuristicCount} heuristic).`,
            resourceType: 'security_scan',
            resourceId: job.scanId,
          });
        }
      }
    } catch (err) {
      await this.db
        .update(securityScans)
        .set({
          status: 'failed',
          errorMessage: err instanceof Error ? err.message : 'Security scan execution failed',
          completedAt: new Date(),
        })
        .where(eq(securityScans.id, job.scanId));
    }
  }

  async onModuleDestroy(): Promise<void> {
    await this.drainPendingJobs();
    await Promise.all([
      this.scanQueue?.close().catch(() => undefined),
      this.monitoringQueue?.close().catch(() => undefined),
      this.notificationQueue?.close().catch(() => undefined),
    ]);
    if (this.redisClient) {
      this.redisClient.disconnect();
    }
  }
}

@Global()
@Module({
  imports: [NotificationsModule],
  providers: [QueueService],
  exports: [QueueService],
})
export class QueueModule {}
