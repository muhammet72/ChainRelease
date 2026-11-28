import {
  analyzeSoliditySecurity,
  deliverExternalNotification,
  fetchContractMonitoringLogs,
} from '@chainrelease/blockchain';

export interface QueryExecutor {
  query: (sql: string, params?: unknown[]) => Promise<{ rows: Array<Record<string, unknown>> }>;
}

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

export interface ScanProcessorOptions {
  slitherBin?: string;
  attempt?: number;
  maxAttempts?: number;
}

export async function processSecurityScanJob(
  db: QueryExecutor,
  jobData: SecurityScanJobData,
  options: ScanProcessorOptions = {},
): Promise<{ status: 'completed' | 'skipped'; findingsCount?: number; notificationCreated?: boolean }> {
  const { scanId, organizationId, contractId, contractVersionId } = jobData;
  const attempt = options.attempt ?? 1;
  const maxAttempts = options.maxAttempts ?? 1;

  // Idempotency check: if already completed, do not re-analyze or duplicate findings/notifications
  const existingScan = await db.query(`SELECT status FROM security_scans WHERE id = $1`, [scanId]);
  if (existingScan.rows[0]?.status === 'completed') {
    return { status: 'skipped' };
  }

  await db.query(`UPDATE security_scans SET status = 'running', started_at = NOW() WHERE id = $1`, [
    scanId,
  ]);

  try {
    const contractRes = await db.query(`SELECT name FROM contracts WHERE id = $1`, [contractId]);
    const verRes = await db.query(
      `SELECT version, source_code, compiler_version FROM contract_versions WHERE id = $1`,
      [contractVersionId],
    );

    const contractName = contractRes.rows[0]?.name as string | undefined;
    const versionRow = verRes.rows[0] as
      | { version: string; source_code: string; compiler_version: string }
      | undefined;

    if (!contractName || !versionRow) {
      throw new Error('Contract or version record missing');
    }

    const result = await analyzeSoliditySecurity({
      sourceCode: versionRow.source_code,
      contractName,
      compilerVersion: versionRow.compiler_version,
      slitherBin: options.slitherBin ?? 'slither',
    });

    // Clear any partial findings from an earlier failed attempt before inserting
    await db.query(`DELETE FROM security_findings WHERE scan_id = $1`, [scanId]);

    for (const f of result.findings) {
      await db.query(
        `INSERT INTO security_findings (
          organization_id, scan_id, finding_code, title, severity, confidence,
          verification_tier, category, description, affected_contract, affected_function,
          line_start, line_end, evidence, remediation, analysis_tool
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
        [
          organizationId,
          scanId,
          f.findingCode,
          f.title,
          f.severity,
          f.confidence,
          f.verificationTier,
          f.category,
          f.description,
          f.affectedContract,
          f.affectedFunction,
          f.lineStart,
          f.lineEnd,
          f.evidence,
          f.remediation,
          f.analysisTool,
        ],
      );
    }

    await db.query(
      `UPDATE security_scans SET status = 'completed', tools_used = $1::jsonb, summary = $2::jsonb, disclaimer = $3, completed_at = NOW(), error_message = NULL WHERE id = $4`,
      [
        JSON.stringify(result.toolsUsed),
        JSON.stringify(result.summary),
        result.disclaimer,
        scanId,
      ],
    );

    let notificationCreated = false;
    if (result.summary.critical > 0 || result.summary.high > 0) {
      const existingNotif = await db.query(
        `SELECT id FROM notifications WHERE organization_id = $1 AND resource_type = 'security_scan' AND resource_id = $2 LIMIT 1`,
        [organizationId, scanId],
      );

      if (existingNotif.rows.length === 0) {
        await db.query(
          `INSERT INTO notifications (
            organization_id, severity, channel, title, message, resource_type, resource_id
          ) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
          [
            organizationId,
            result.summary.critical > 0 ? 'critical' : 'high',
            'in_app',
            `Security scan flagged ${result.summary.critical} critical / ${result.summary.high} high findings`,
            `Contract ${contractName} v${versionRow.version} analysis completed (${result.summary.verifiedCount} verified, ${result.summary.heuristicCount} heuristic).`,
            'security_scan',
            scanId,
          ],
        );
        notificationCreated = true;
      }
    }

    return {
      status: 'completed',
      findingsCount: result.findings.length,
      notificationCreated,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Worker failed';
    if (attempt >= maxAttempts) {
      await db.query(
        `UPDATE security_scans SET status = 'failed', error_message = $1, completed_at = NOW() WHERE id = $2`,
        [message, scanId],
      );
    } else {
      await db.query(
        `UPDATE security_scans SET status = 'queued', error_message = $1 WHERE id = $2`,
        [message, scanId],
      );
    }
    throw err;
  }
}

export async function processMonitoringJob(
  db: QueryExecutor,
  jobData: MonitoringJobData,
): Promise<{ processedRules: number; eventsRecorded: number }> {
  const params: unknown[] = [];
  let sql = `
    SELECT mr.id, mr.organization_id, mr.contract_id, mr.chain_id, mr.rule_type, mr.last_checked_block,
           mr.config, c.address AS contract_address, c.name AS contract_name, ch.rpc_url
    FROM monitoring_rules mr
    INNER JOIN contracts c ON c.id = mr.contract_id
    INNER JOIN chains ch ON ch.chain_id = mr.chain_id
    WHERE mr.is_enabled = true
  `;
  if (jobData.organizationId && jobData.organizationId !== '*') {
    params.push(jobData.organizationId);
    sql += ` AND mr.organization_id = $${params.length}`;
  }
  if (jobData.contractId) {
    params.push(jobData.contractId);
    sql += ` AND mr.contract_id = $${params.length}`;
  }

  const res = await db.query(sql, params);
  let eventsRecorded = 0;

  for (const row of res.rows) {
    const ruleId = String(row.id);
    const orgId = String(row.organization_id);
    const contractId = String(row.contract_id);
    const chainId = Number(row.chain_id);
    const ruleType = String(row.rule_type);
    const lastCheckedBlock = Number(row.last_checked_block ?? 0);
    const contractAddress = String(row.contract_address ?? '');
    const contractName = String(row.contract_name ?? 'Contract');
    const rpcUrl = row.rpc_url ? String(row.rpc_url) : '';
    const ruleCfg = (
      typeof row.config === 'string' ? JSON.parse(row.config) : (row.config ?? {})
    ) as Record<string, unknown>;
    const lastBlockHash =
      typeof ruleCfg.lastBlockHash === 'string' ? ruleCfg.lastBlockHash : null;
    const confirmations = Number(ruleCfg.confirmations ?? 0);
    const customEventSignatures = Array.isArray(ruleCfg.eventSignatures)
      ? ruleCfg.eventSignatures.filter((s): s is string => typeof s === 'string')
      : [];

    if (!rpcUrl || !contractAddress) {
      if (typeof jobData.blockNumber === 'number' && jobData.ruleId === ruleId) {
        await db.query(
          `UPDATE monitoring_rules SET last_checked_block = GREATEST(last_checked_block, $1) WHERE id = $2 AND organization_id = $3`,
          [jobData.blockNumber, ruleId, orgId],
        );
      }
      continue;
    }

    let logs;
    try {
      logs = await fetchContractMonitoringLogs({
        rpcUrl,
        contractAddress,
        lastCheckedBlock,
        lastCheckedBlockHash: lastBlockHash,
        confirmations: Number.isFinite(confirmations) ? confirmations : 0,
        customEventSignatures,
      });
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : 'RPC monitoring failure';
      const failedCfg = {
        ...ruleCfg,
        lastError: errMsg,
        lastPolledAt: new Date().toISOString(),
        consecutiveFailures: Number(ruleCfg.consecutiveFailures ?? 0) + 1,
      };
      await db.query(
        `UPDATE monitoring_rules SET config = $1::jsonb WHERE id = $2 AND organization_id = $3`,
        [JSON.stringify(failedCfg), ruleId, orgId],
      );
      // Rethrow so BullMQ retry/backoff triggers automatically
      throw err;
    }

    for (const ev of logs.events) {
      if (ev.ruleType !== ruleType) continue;
      const dup = await db.query(
        `SELECT id FROM monitoring_events WHERE chain_id = $1 AND tx_hash = $2 AND log_index = $3 LIMIT 1`,
        [chainId, ev.txHash, ev.logIndex],
      );
      if (dup.rows.length > 0) continue;

      const severity = ev.ruleType === 'proxy_upgrade' ? 'critical' : 'high';
      const title = `On-chain ${ev.eventName} detected on ${contractName}`;
      const description = `Tx ${ev.txHash} by ${ev.actorAddress} at block ${ev.blockNumber}.`;

      await db.query(
        `INSERT INTO monitoring_events (
          organization_id, contract_id, rule_id, chain_id, event_type, severity,
          is_expected_change, title, description, tx_hash, block_number, log_index, actor_address, payload
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::jsonb)`,
        [
          orgId,
          contractId,
          ruleId,
          chainId,
          ev.ruleType,
          severity,
          false,
          title,
          description,
          ev.txHash,
          ev.blockNumber,
          ev.logIndex,
          ev.actorAddress,
          JSON.stringify(ev),
        ],
      );
      eventsRecorded += 1;

      await db.query(
        `INSERT INTO notifications (
          organization_id, severity, channel, title, message, resource_type, resource_id
        ) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
        [orgId, severity, 'in_app', title, description, 'monitoring_event', ev.txHash],
      );
    }

    const nextCfg = {
      ...ruleCfg,
      ...(logs.toBlockHash ? { lastBlockHash: logs.toBlockHash } : {}),
      lastPolledAt: new Date().toISOString(),
      lastError: null,
      consecutiveFailures: 0,
      reorgCount: Number(ruleCfg.reorgCount ?? 0) + (logs.reorgDetected ? 1 : 0),
    };
    await db.query(
      `UPDATE monitoring_rules SET last_checked_block = GREATEST(last_checked_block, $1), config = $2::jsonb WHERE id = $3 AND organization_id = $4`,
      [logs.toBlock, JSON.stringify(nextCfg), ruleId, orgId],
    );
  }

  return { processedRules: res.rows.length, eventsRecorded };
}

export async function processNotificationJob(
  db: QueryExecutor,
  jobData: NotificationJobData,
): Promise<{ created: boolean; skipped?: boolean; delivered?: boolean }> {
  if (jobData.targetUrl && jobData.integrationType) {
    const res = await deliverExternalNotification({
      type: jobData.integrationType,
      targetUrl: jobData.targetUrl,
      secret: jobData.secret,
      deliveryId: jobData.deliveryId,
      payload: {
        event: jobData.event ?? 'chainrelease.notification',
        organizationId: jobData.organizationId,
        severity: jobData.severity ?? 'info',
        title: jobData.title,
        message: jobData.message,
        resourceType: jobData.resourceType ?? null,
        resourceId: jobData.resourceId ?? null,
        timestamp: new Date().toISOString(),
      },
    });
    if (res.delivered && jobData.integrationId) {
      await db.query(`UPDATE integrations SET last_triggered_at = NOW() WHERE id = $1`, [
        jobData.integrationId,
      ]);
    }
    if (jobData.integrationId) {
      await db.query(
        `INSERT INTO audit_logs (organization_id, action, resource_type, resource_id, metadata)
         VALUES ($1, $2, 'integration', $3, $4::jsonb)`,
        [
          jobData.organizationId,
          res.delivered ? 'integration.delivery_succeeded' : 'integration.delivery_failed',
          jobData.integrationId,
          JSON.stringify({
            type: jobData.integrationType,
            event: jobData.event ?? 'chainrelease.notification',
            deliveryId: res.deliveryId,
            attempts: res.attempts,
            statusCode: res.statusCode ?? null,
            responseSnippet: res.responseSnippet ?? null,
            durationMs: res.durationMs,
            error: res.error ?? null,
          }),
        ],
      );
    }
    return { created: false, delivered: res.delivered };
  }

  if (jobData.resourceType && jobData.resourceId) {
    const existing = await db.query(
      `SELECT id FROM notifications WHERE organization_id = $1 AND resource_type = $2 AND resource_id = $3 LIMIT 1`,
      [jobData.organizationId, jobData.resourceType, jobData.resourceId],
    );
    if (existing.rows.length > 0) {
      return { created: false, skipped: true };
    }
  }

  await db.query(
    `INSERT INTO notifications (
      organization_id, user_id, severity, channel, title, message, resource_type, resource_id
    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
    [
      jobData.organizationId,
      jobData.userId ?? null,
      jobData.severity ?? 'info',
      jobData.channel ?? 'in_app',
      jobData.title,
      jobData.message,
      jobData.resourceType ?? null,
      jobData.resourceId ?? null,
    ],
  );

  return { created: true };
}

export interface DeadLetterJobData {
  sourceQueue: string;
  jobId: string;
  jobName: string;
  payload: unknown;
  error: string;
  attemptsMade: number;
  failedAt: string;
}

export interface DeadLetterQueueSink {
  add: (name: string, data: DeadLetterJobData) => Promise<unknown>;
}

const DLQ_SENSITIVE_KEY = /secret|password|private_?key|token|api_?key/i;

function sanitizeDlqPayload(value: unknown, depth = 0): unknown {
  if (depth > 5 || value === null || value === undefined) return value;
  if (Array.isArray(value)) return value.map((item) => sanitizeDlqPayload(item, depth + 1));
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = DLQ_SENSITIVE_KEY.test(k) ? '***' : sanitizeDlqPayload(v, depth + 1);
    }
    return out;
  }
  return value;
}

export async function routeToDeadLetterQueue(
  dlq: DeadLetterQueueSink,
  entry: DeadLetterJobData,
): Promise<DeadLetterJobData> {
  const sanitized: DeadLetterJobData = {
    ...entry,
    payload: sanitizeDlqPayload(entry.payload),
  };
  await dlq.add(`dlq:${entry.sourceQueue}:${entry.jobId}`, sanitized);
  return sanitized;
}

export interface WorkerHealthStatus {
  status: 'healthy' | 'degraded' | 'shutting_down';
  redisConnected: boolean;
  dbConnected: boolean;
  queues: string[];
  uptimeSeconds: number;
}
