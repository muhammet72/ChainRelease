import { describe, expect, it } from 'vitest';
import {
  processMonitoringJob,
  processNotificationJob,
  processSecurityScanJob,
  routeToDeadLetterQueue,
  type DeadLetterJobData,
  type QueryExecutor,
} from '../src/processors';

const VULNERABLE_SRC = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
contract VulnerableVault {
    address public owner;
    mapping(address => uint256) public balances;
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "Insufficient");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "Fail");
        balances[msg.sender] -= amount;
    }
}`;

function createMockDb(): {
  db: QueryExecutor;
  scans: Map<string, { status: string; error_message: string | null }>;
  findings: Array<Record<string, unknown>>;
  notifications: Array<Record<string, unknown>>;
  rules: Array<{ id: string; organization_id: string; contract_id: string; is_enabled: boolean; last_checked_block: number }>;
} {
  const scans = new Map<string, { status: string; error_message: string | null }>([
    ['scan-1', { status: 'queued', error_message: null }],
    ['scan-missing', { status: 'queued', error_message: null }],
  ]);
  const findings: Array<Record<string, unknown>> = [];
  const notifications: Array<Record<string, unknown>> = [];
  const rules = [
    { id: 'rule-1', organization_id: 'org-1', contract_id: 'contract-1', is_enabled: true, last_checked_block: 100 },
  ];

  const db: QueryExecutor = {
    async query(sql: string, params: unknown[] = []) {
      if (sql.startsWith('SELECT status FROM security_scans')) {
        const s = scans.get(String(params[0]));
        return { rows: s ? [{ status: s.status }] : [] };
      }
      if (sql.startsWith("UPDATE security_scans SET status = 'running'")) {
        const s = scans.get(String(params[0]));
        if (s) s.status = 'running';
        return { rows: [] };
      }
      if (sql.startsWith("UPDATE security_scans SET status = 'completed'")) {
        const s = scans.get(String(params[3]));
        if (s) {
          s.status = 'completed';
          s.error_message = null;
        }
        return { rows: [] };
      }
      if (sql.startsWith("UPDATE security_scans SET status = 'failed'")) {
        const s = scans.get(String(params[1]));
        if (s) {
          s.status = 'failed';
          s.error_message = String(params[0]);
        }
        return { rows: [] };
      }
      if (sql.startsWith("UPDATE security_scans SET status = 'queued'")) {
        const s = scans.get(String(params[1]));
        if (s) {
          s.status = 'queued';
          s.error_message = String(params[0]);
        }
        return { rows: [] };
      }
      if (sql.startsWith('SELECT name FROM contracts')) {
        return { rows: params[0] === 'contract-1' ? [{ name: 'VulnerableVault' }] : [] };
      }
      if (sql.startsWith('SELECT version, source_code, compiler_version FROM contract_versions')) {
        return {
          rows:
            params[0] === 'ver-1'
              ? [{ version: '1.0.0', source_code: VULNERABLE_SRC, compiler_version: '0.8.24' }]
              : [],
        };
      }
      if (sql.startsWith('DELETE FROM security_findings')) {
        for (let i = findings.length - 1; i >= 0; i -= 1) {
          if (findings[i].scanId === params[0]) findings.splice(i, 1);
        }
        return { rows: [] };
      }
      if (sql.startsWith('INSERT INTO security_findings')) {
        findings.push({ scanId: params[1], findingCode: params[2], severity: params[4] });
        return { rows: [] };
      }
      if (sql.startsWith('SELECT id FROM notifications')) {
        const match = notifications.find(
          (n) =>
            n.organizationId === params[0] &&
            n.resourceType === params[1] &&
            n.resourceId === params[2],
        );
        return { rows: match ? [{ id: match.id }] : [] };
      }
      if (sql.startsWith('INSERT INTO notifications')) {
        const hasUserId = sql.includes('user_id');
        notifications.push(
          hasUserId
            ? {
                id: `notif-${notifications.length + 1}`,
                organizationId: params[0],
                severity: params[2],
                title: params[4],
                resourceType: params[6],
                resourceId: params[7],
              }
            : {
                id: `notif-${notifications.length + 1}`,
                organizationId: params[0],
                severity: params[1],
                title: params[3],
                resourceType: params[5],
                resourceId: params[6],
              },
        );
        return { rows: [] };
      }
      if (sql.includes('FROM monitoring_rules')) {
        const matched = rules.filter(
          (r) =>
            r.organization_id === params[0] &&
            r.is_enabled &&
            (params[1] ? r.contract_id === params[1] : true),
        );
        return {
          rows: matched.map((r) => ({
            id: r.id,
            organization_id: r.organization_id,
            contract_id: r.contract_id,
            chain_id: 31337,
            rule_type: 'proxy_upgrade',
            last_checked_block: r.last_checked_block,
            contract_address: '',
            contract_name: 'Vault',
            rpc_url: '',
          })),
        };
      }
      if (sql.startsWith('UPDATE monitoring_rules')) {
        const rule = rules.find((r) => r.id === params[1] && r.organization_id === params[2]);
        if (rule) {
          rule.last_checked_block = Math.max(rule.last_checked_block, Number(params[0]));
        }
        return { rows: [] };
      }
      return { rows: [] };
    },
  };

  return { db, scans, findings, notifications, rules };
}

describe('External Worker Processors (Security Scans, Monitoring, Notifications)', () => {
  it('completes security scan, creates notification for critical/high findings, and is idempotent on duplicate jobs', async () => {
    const { db, scans, findings, notifications } = createMockDb();

    const first = await processSecurityScanJob(db, {
      scanId: 'scan-1',
      organizationId: 'org-1',
      contractId: 'contract-1',
      contractVersionId: 'ver-1',
    });

    expect(first.status).toBe('completed');
    expect(first.findingsCount).toBeGreaterThan(0);
    expect(first.notificationCreated).toBe(true);
    expect(scans.get('scan-1')?.status).toBe('completed');
    expect(notifications).toHaveLength(1);

    const initialFindingsCount = findings.length;

    // Duplicate delivery of the exact same job -> skipped, zero duplicate findings/notifications
    const duplicate = await processSecurityScanJob(db, {
      scanId: 'scan-1',
      organizationId: 'org-1',
      contractId: 'contract-1',
      contractVersionId: 'ver-1',
    });

    expect(duplicate.status).toBe('skipped');
    expect(findings).toHaveLength(initialFindingsCount);
    expect(notifications).toHaveLength(1);
  });

  it('keeps scan queued on retryable attempt and marks failed on final attempt', async () => {
    const { db, scans } = createMockDb();

    await expect(
      processSecurityScanJob(
        db,
        {
          scanId: 'scan-missing',
          organizationId: 'org-1',
          contractId: 'missing-contract',
          contractVersionId: 'missing-ver',
        },
        { attempt: 1, maxAttempts: 3 },
      ),
    ).rejects.toThrow('Contract or version record missing');
    expect(scans.get('scan-missing')?.status).toBe('queued');

    await expect(
      processSecurityScanJob(
        db,
        {
          scanId: 'scan-missing',
          organizationId: 'org-1',
          contractId: 'missing-contract',
          contractVersionId: 'missing-ver',
        },
        { attempt: 3, maxAttempts: 3 },
      ),
    ).rejects.toThrow('Contract or version record missing');
    expect(scans.get('scan-missing')?.status).toBe('failed');
  });

  it('processes monitoring and notification jobs idempotently', async () => {
    const { db, rules, notifications } = createMockDb();

    const monRes = await processMonitoringJob(db, {
      organizationId: 'org-1',
      contractId: 'contract-1',
      ruleId: 'rule-1',
      blockNumber: 250,
    });
    expect(monRes.processedRules).toBe(1);
    expect(rules[0].last_checked_block).toBe(250);

    const notif1 = await processNotificationJob(db, {
      organizationId: 'org-1',
      severity: 'high',
      title: 'Test Alert',
      message: 'Alert body',
      resourceType: 'release',
      resourceId: 'rel-1',
    });
    expect(notif1.created).toBe(true);

    const notif2 = await processNotificationJob(db, {
      organizationId: 'org-1',
      severity: 'high',
      title: 'Test Alert',
      message: 'Alert body',
      resourceType: 'release',
      resourceId: 'rel-1',
    });
    expect(notif2.created).toBe(false);
    expect(notif2.skipped).toBe(true);
    expect(notifications).toHaveLength(1);
  });

  it('routes exhausted jobs to dead-letter-queue with sensitive payload fields redacted', async () => {
    const dlqRecords: Array<{ name: string; data: DeadLetterJobData }> = [];
    const sink = {
      add: async (name: string, data: DeadLetterJobData) => {
        dlqRecords.push({ name, data });
      },
    };

    const recorded = await routeToDeadLetterQueue(sink, {
      sourceQueue: 'notifications',
      jobId: 'job-42',
      jobName: 'send-notification',
      payload: {
        organizationId: 'org-1',
        targetUrl: 'https://hooks.example.com/alert',
        secret: 'super_secret_hmac_key',
        nested: { apiKey: 'cr_live_secret_123', safe: 'ok' },
      },
      error: 'HTTP 503 Service Unavailable',
      attemptsMade: 3,
      failedAt: new Date().toISOString(),
    });

    expect(dlqRecords).toHaveLength(1);
    expect(dlqRecords[0].name).toBe('dlq:notifications:job-42');
    expect((recorded.payload as Record<string, unknown>).secret).toBe('***');
    expect(
      ((recorded.payload as Record<string, unknown>).nested as Record<string, unknown>).apiKey,
    ).toBe('***');
    expect(
      ((recorded.payload as Record<string, unknown>).nested as Record<string, unknown>).safe,
    ).toBe('ok');
  });
});
