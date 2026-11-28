import fs from 'node:fs';
import { Queue, Worker } from 'bullmq';
import IORedis from 'ioredis';
import { getEnv } from '@chainrelease/config';
import { Pool } from 'pg';
import {
  processMonitoringJob,
  processNotificationJob,
  processSecurityScanJob,
  routeToDeadLetterQueue,
  type DeadLetterJobData,
  type MonitoringJobData,
  type NotificationJobData,
  type SecurityScanJobData,
  type WorkerHealthStatus,
} from './processors';

const QUEUE_NAMES = ['security-scans', 'blockchain-monitoring', 'notifications'];

async function startWorker(): Promise<void> {
  const env = getEnv();
  const startedAt = Date.now();
  let shuttingDown = false;
  let redisConnected = false;
  let dbConnected = false;

  console.log(`[chainrelease-worker] Connecting to Redis at ${env.REDIS_URL}`);

  const connection = new IORedis(env.REDIS_URL, {
    maxRetriesPerRequest: null,
    retryStrategy: (times) => Math.min(times * 250, 5000),
  });

  const HEALTH_MARKER = '/tmp/worker-healthy';
  const syncHealthMarker = () => {
    try {
      if (!shuttingDown && redisConnected && dbConnected) {
        fs.writeFileSync(HEALTH_MARKER, new Date().toISOString());
      } else if (fs.existsSync(HEALTH_MARKER)) {
        fs.unlinkSync(HEALTH_MARKER);
      }
    } catch {
      // ignore marker I/O errors
    }
  };

  connection.on('ready', () => {
    redisConnected = true;
    syncHealthMarker();
  });
  connection.on('close', () => {
    redisConnected = false;
    syncHealthMarker();
  });
  connection.on('error', (err) => {
    redisConnected = false;
    syncHealthMarker();
    console.error('[chainrelease-worker] Redis error:', err.message);
  });

  const pool = new Pool({
    connectionString: env.DATABASE_URL,
    max: 10,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 5_000,
  });
  pool.on('error', (err) => {
    console.error('[chainrelease-worker] Unexpected idle PostgreSQL pool error:', err.message);
  });

  await pool.query('SELECT 1');
  dbConnected = true;
  syncHealthMarker();

  const bullConnection = connection as unknown as NonNullable<
    ConstructorParameters<typeof Worker>[2]
  >['connection'];

  const deadLetterQueue = new Queue<DeadLetterJobData>('dead-letter-queue', {
    connection: bullConnection,
  });

  const scanWorker = new Worker<SecurityScanJobData>(
    'security-scans',
    async (job) =>
      processSecurityScanJob(pool, job.data, {
        slitherBin: env.SLITHER_BIN,
        attempt: job.attemptsMade + 1,
        maxAttempts: job.opts.attempts ?? 1,
      }),
    { connection: bullConnection, concurrency: 2 },
  );

  const monitoringWorker = new Worker<MonitoringJobData>(
    'blockchain-monitoring',
    async (job) => processMonitoringJob(pool, job.data),
    { connection: bullConnection, concurrency: 2 },
  );

  const notificationWorker = new Worker<NotificationJobData>(
    'notifications',
    async (job) => processNotificationJob(pool, job.data),
    { connection: bullConnection, concurrency: 4 },
  );

  const workers = [scanWorker, monitoringWorker, notificationWorker];
  for (const w of workers) {
    w.on('completed', (job) => {
      console.log(`[chainrelease-worker:${w.name}] Completed job ${job.id}`);
    });
    w.on('failed', (job, err) => {
      const attemptsMade = job?.attemptsMade ?? 0;
      const maxAttempts = job?.opts.attempts ?? 1;
      console.error(
        `[chainrelease-worker:${w.name}] Failed job ${job?.id} (attempt ${attemptsMade}/${maxAttempts}):`,
        err.message,
      );
      if (job && attemptsMade >= maxAttempts) {
        routeToDeadLetterQueue(
          {
            add: async (name, data) => {
              await deadLetterQueue.add(name, data, { removeOnComplete: 500, removeOnFail: 500 });
            },
          },
          {
            sourceQueue: w.name,
            jobId: String(job.id ?? 'unknown'),
            jobName: job.name,
            payload: job.data,
            error: err.message,
            attemptsMade,
            failedAt: new Date().toISOString(),
          },
        ).catch((dlqErr) => {
          console.error('[chainrelease-worker] Failed to enqueue DLQ record:', dlqErr);
        });
      }
    });
  }

  const getHealth = (): WorkerHealthStatus => ({
    status: shuttingDown ? 'shutting_down' : redisConnected && dbConnected ? 'healthy' : 'degraded',
    redisConnected,
    dbConnected,
    queues: QUEUE_NAMES,
    uptimeSeconds: Math.floor((Date.now() - startedAt) / 1000),
  });

  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    syncHealthMarker();
    console.log('[chainrelease-worker] Graceful shutdown initiated...');
    await Promise.all(workers.map((w) => w.close().catch(() => undefined)));
    await deadLetterQueue.close().catch(() => undefined);
    await pool.end().catch(() => undefined);
    dbConnected = false;
    await connection.quit().catch(() => {
      connection.disconnect();
    });
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  console.log('[chainrelease-worker] Worker ready:', JSON.stringify(getHealth()));
}

startWorker().catch((err) => {
  console.error('[chainrelease-worker] Fatal startup error:', err);
  process.exit(1);
});
