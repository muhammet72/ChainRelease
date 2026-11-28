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
import { getEnv } from '@chainrelease/config';
import {
  RpcUrlValidationError,
  fetchContractMonitoringLogs,
  inspectContractProxyAndRpc,
  validateRpcUrl,
} from '@chainrelease/blockchain';
import { createMonitoringRuleSchema, pollMonitoringSchema } from '@chainrelease/shared';
import { and, desc, eq, inArray } from 'drizzle-orm';
import { getAddress } from 'viem';
import { z } from 'zod';
import {
  chains,
  contracts,
  monitoringEvents,
  monitoringRules,
  releases,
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
import { NotificationsModule, NotificationsService } from '../notifications/notifications.module';

const updateRuleStatusSchema = z.object({
  isEnabled: z.boolean(),
});

@Injectable()
export class MonitoringService {
  constructor(
    @Inject(DRIZZLE_DB) private readonly db: AppDatabase,
    private readonly auditLogs: AuditLogsService,
    private readonly notifications: NotificationsService,
  ) {}

  async listRules(orgId: string) {
    return this.db
      .select()
      .from(monitoringRules)
      .where(eq(monitoringRules.organizationId, orgId))
      .orderBy(desc(monitoringRules.createdAt));
  }

  async createRule(
    orgId: string,
    actorUserId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(createMonitoringRuleSchema, rawInput);
    const [contract] = await this.db
      .select()
      .from(contracts)
      .where(and(eq(contracts.id, input.contractId), eq(contracts.organizationId, orgId)))
      .limit(1);

    if (!contract) {
      throw new AppHttpException('NOT_FOUND', 'Contract not found', HttpStatus.NOT_FOUND);
    }

    const [rule] = await this.db
      .insert(monitoringRules)
      .values({
        organizationId: orgId,
        contractId: contract.id,
        chainId: contract.chainId,
        ruleType: input.ruleType,
        name: input.name,
        isEnabled: input.isEnabled,
        config: input.config,
      })
      .returning();

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: 'monitoring_rule.created',
      resourceType: 'monitoring_rule',
      resourceId: rule.id,
      metadata: { contractId: contract.id, ruleType: input.ruleType },
    });

    return rule;
  }

  async setRuleEnabled(
    orgId: string,
    ruleId: string,
    actorUserId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(updateRuleStatusSchema, rawInput);
    const [updated] = await this.db
      .update(monitoringRules)
      .set({ isEnabled: input.isEnabled })
      .where(and(eq(monitoringRules.id, ruleId), eq(monitoringRules.organizationId, orgId)))
      .returning();

    if (!updated) {
      throw new AppHttpException('NOT_FOUND', 'Monitoring rule not found', HttpStatus.NOT_FOUND);
    }

    await this.auditLogs.record({
      organizationId: orgId,
      actorUserId,
      actorApiKeyId,
      action: input.isEnabled ? 'monitoring_rule.enabled' : 'monitoring_rule.disabled',
      resourceType: 'monitoring_rule',
      resourceId: ruleId,
    });

    return updated;
  }

  async listEvents(orgId: string) {
    return this.db
      .select()
      .from(monitoringEvents)
      .where(eq(monitoringEvents.organizationId, orgId))
      .orderBy(desc(monitoringEvents.detectedAt))
      .limit(100);
  }

  async listAlerts(orgId: string) {
    return this.db
      .select()
      .from(monitoringEvents)
      .where(
        and(
          eq(monitoringEvents.organizationId, orgId),
          inArray(monitoringEvents.severity, ['critical', 'high']),
        ),
      )
      .orderBy(desc(monitoringEvents.detectedAt))
      .limit(100);
  }

  async getHistory(orgId: string) {
    const [rules, events] = await Promise.all([
      this.listRules(orgId),
      this.listEvents(orgId),
    ]);
    return {
      rules: rules.map((r) => {
        const cfg = (r.config ?? {}) as Record<string, unknown>;
        return {
          ruleId: r.id,
          contractId: r.contractId,
          chainId: r.chainId,
          ruleType: r.ruleType,
          name: r.name,
          isEnabled: r.isEnabled,
          lastCheckedBlock: r.lastCheckedBlock,
          lastBlockHash: (cfg.lastBlockHash as string | undefined) ?? null,
          lastPolledAt: (cfg.lastPolledAt as string | undefined) ?? null,
          lastError: (cfg.lastError as string | undefined) ?? null,
          consecutiveFailures: Number(cfg.consecutiveFailures ?? 0),
          reorgCount: Number(cfg.reorgCount ?? 0),
        };
      }),
      recentEvents: events,
    };
  }

  async pollAndEvaluate(
    orgId: string,
    actorUserId: string,
    rawInput: unknown,
    actorApiKeyId?: string | null,
  ) {
    const input = parseWithZod(pollMonitoringSchema, rawInput ?? {});
    const env = getEnv();
    const allowLocalhost = env.NODE_ENV !== 'production' && env.ALLOW_LOCALHOST_RPC !== 'false';

    const ruleConditions = [
      eq(monitoringRules.organizationId, orgId),
      eq(monitoringRules.isEnabled, true),
    ];
    if (input.contractId) {
      ruleConditions.push(eq(monitoringRules.contractId, input.contractId));
    }

    const enabledRules = await this.db
      .select()
      .from(monitoringRules)
      .where(and(...ruleConditions));

    const rulesByContract = new Map<string, Array<typeof monitoringRules.$inferSelect>>();
    for (const rule of enabledRules) {
      const list = rulesByContract.get(rule.contractId) ?? [];
      list.push(rule);
      rulesByContract.set(rule.contractId, list);
    }

    const createdEvents: Array<typeof monitoringEvents.$inferSelect> = [];
    let deduplicatedCount = 0;
    const pollResults: Array<{
      contractId: string;
      rpcReachable: boolean;
      fromBlock?: number;
      toBlock?: number;
      eventsFound?: number;
      error?: string;
    }> = [];

    for (const [contractId, contractRules] of rulesByContract.entries()) {
      const [contract] = await this.db
        .select()
        .from(contracts)
        .where(and(eq(contracts.id, contractId), eq(contracts.organizationId, orgId)))
        .limit(1);

      if (!contract) continue;

      const [chainRow] = await this.db
        .select()
        .from(chains)
        .where(eq(chains.chainId, contract.chainId))
        .limit(1);

      const rpcUrl = chainRow?.rpcUrl;
      if (!rpcUrl) {
        pollResults.push({
          contractId,
          rpcReachable: false,
          error: `No RPC URL configured for chain ${contract.chainId}`,
        });
        continue;
      }

      try {
        await validateRpcUrl(rpcUrl, { nodeEnv: env.NODE_ENV, allowLocalhost });
      } catch (err) {
        pollResults.push({
          contractId,
          rpcReachable: false,
          error: err instanceof RpcUrlValidationError ? err.message : 'Invalid RPC URL',
        });
        continue;
      }

      const startBlock = Math.min(...contractRules.map((r) => r.lastCheckedBlock));
      const matchingBlockRule = contractRules.find((r) => r.lastCheckedBlock === startBlock);
      const lastCheckedBlockHash =
        ((matchingBlockRule?.config ?? {}) as Record<string, unknown>).lastBlockHash as
          | string
          | undefined;

      // Aggregate per-rule custom event signatures and confirmation depth
      const ruleCustomSigs = contractRules.flatMap((r) => {
        const sigs = (r.config as Record<string, unknown>)?.eventSignatures;
        return Array.isArray(sigs) ? sigs.filter((s): s is string => typeof s === 'string') : [];
      });
      const customEventSignatures = [
        ...new Set([...(input.customEventSignatures ?? []), ...ruleCustomSigs]),
      ];
      const ruleConfirmations = contractRules.reduce((maxConf, r) => {
        const c = Number((r.config as Record<string, unknown>)?.confirmations ?? 0);
        return Number.isFinite(c) && c > maxConf ? c : maxConf;
      }, 0);
      const confirmations = input.confirmations ?? ruleConfirmations;

      let logsResult;
      try {
        logsResult = await fetchContractMonitoringLogs({
          rpcUrl,
          contractAddress: contract.address,
          lastCheckedBlock: startBlock,
          lastCheckedBlockHash: lastCheckedBlockHash ?? null,
          confirmations,
          maxBlockRange: input.maxBlockRange,
          reorgLookbackBlocks: input.reorgLookbackBlocks,
          customEventSignatures,
          validationOptions: { nodeEnv: env.NODE_ENV, allowLocalhost },
        });
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : 'RPC eth_getLogs failed';
        // Preserve lastCheckedBlock on RPC failure so recovery resumes cleanly, while recording failure metadata
        for (const rule of contractRules) {
          const prevCfg = (rule.config ?? {}) as Record<string, unknown>;
          await this.db
            .update(monitoringRules)
            .set({
              config: {
                ...prevCfg,
                lastError: errMsg,
                lastPolledAt: new Date().toISOString(),
                consecutiveFailures: Number(prevCfg.consecutiveFailures ?? 0) + 1,
              },
            })
            .where(eq(monitoringRules.id, rule.id));
        }
        pollResults.push({
          contractId,
          rpcReachable: false,
          error: errMsg,
        });
        continue;
      }

      const ruleByType = new Map(contractRules.map((r) => [r.ruleType, r]));
      let currentKnownImpl = contract.implementationAddress;

      for (const ev of logsResult.events) {
        const matchedRule = ruleByType.get(ev.ruleType);
        if (!matchedRule) {
          continue;
        }

        const [duplicate] = await this.db
          .select()
          .from(monitoringEvents)
          .where(
            and(
              eq(monitoringEvents.chainId, contract.chainId),
              eq(monitoringEvents.txHash, ev.txHash),
              eq(monitoringEvents.logIndex, ev.logIndex),
            ),
          )
          .limit(1);

        if (duplicate) {
          deduplicatedCount += 1;
          continue;
        }

        let isExpectedChange = false;
        let severity: 'critical' | 'high' | 'medium' | 'low' | 'info' = 'high';
        let title = `On-chain ${ev.eventName} detected on ${contract.name}`;
        let description = `Transaction ${ev.txHash} executed by ${ev.actorAddress} at block ${ev.blockNumber}.`;

        if (ev.ruleType === 'proxy_upgrade' && ev.newImplementation) {
          const normalizedNewImpl = getAddress(ev.newImplementation);
          const approvedReleases = await this.db
            .select()
            .from(releases)
            .where(
              and(
                eq(releases.contractId, contract.id),
                inArray(releases.status, ['approved', 'registered_onchain']),
              ),
            );

          const matchingRelease = approvedReleases.find((r) => {
            const manifestImpl = (r.manifest as Record<string, unknown>).implementationAddress;
            return (
              typeof manifestImpl === 'string' &&
              manifestImpl.toLowerCase() === normalizedNewImpl.toLowerCase()
            );
          });

          if (matchingRelease) {
            isExpectedChange = true;
            severity = 'low';
            title = `Verified proxy upgrade to approved release v${matchingRelease.version}`;
            description = `Implementation updated to ${normalizedNewImpl} matching approved release manifest ${matchingRelease.manifestHash.slice(0, 14)}...`;
          } else {
            isExpectedChange = false;
            severity = 'critical';
            title = `CRITICAL: Unapproved proxy implementation change on ${contract.name}`;
            description = `Proxy implementation changed to ${normalizedNewImpl} in tx ${ev.txHash}, which does NOT match any approved ChainRelease manifest!`;
          }

          await this.db
            .update(contracts)
            .set({
              isProxy: true,
              implementationAddress: normalizedNewImpl,
              updatedAt: new Date(),
            })
            .where(eq(contracts.id, contract.id));
          currentKnownImpl = normalizedNewImpl;
        } else if (ev.ruleType === 'ownership_transfer') {
          severity = 'high';
          title = `Ownership transfer detected on ${contract.name}`;
          description = `Ownership transferred from ${ev.previousOwner ?? ev.actorAddress} to ${ev.newOwner ?? 'unknown'} in tx ${ev.txHash} (block ${ev.blockNumber}).`;
        } else if (ev.ruleType === 'role_change') {
          severity = 'high';
          title = `${ev.eventName} detected on ${contract.name}`;
          description = `Role ${ev.roleHex ?? 'unknown'} updated for ${ev.accountAddress ?? 'unknown'} by ${ev.actorAddress} in tx ${ev.txHash} (block ${ev.blockNumber}).`;
        }

        const [inserted] = await this.db
          .insert(monitoringEvents)
          .values({
            organizationId: orgId,
            contractId: contract.id,
            ruleId: matchedRule.id,
            chainId: contract.chainId,
            eventType: ev.ruleType,
            severity,
            isExpectedChange,
            title,
            description,
            txHash: ev.txHash,
            blockNumber: ev.blockNumber,
            logIndex: ev.logIndex,
            actorAddress: getAddress(ev.actorAddress),
            payload: ev as unknown as Record<string, unknown>,
          })
          .returning();

        createdEvents.push(inserted);

        if (severity === 'critical' || severity === 'high') {
          await this.notifications.create({
            organizationId: orgId,
            severity,
            title,
            message: description,
            resourceType: 'monitoring_event',
            resourceId: inserted.id,
          });
        }

        await this.auditLogs.record({
          organizationId: orgId,
          actorUserId,
          actorApiKeyId,
          action: 'monitoring.event_recorded',
          resourceType: 'monitoring_event',
          resourceId: inserted.id,
          metadata: {
            eventType: ev.ruleType,
            eventName: ev.eventName,
            txHash: ev.txHash,
            blockNumber: ev.blockNumber,
            isExpectedChange,
            severity,
          },
        });
      }

      // Slot-level proxy implementation change detection (catches silent or beacon upgrades even without Upgraded log)
      const proxyRule = ruleByType.get('proxy_upgrade');
      if (proxyRule && contract.isProxy) {
        try {
          const inspection = await inspectContractProxyAndRpc({
            address: contract.address,
            rpcUrl,
            inspectRpc: true,
          });
          if (
            inspection.rpcReachable &&
            inspection.implementationAddress &&
            currentKnownImpl &&
            inspection.implementationAddress.toLowerCase() !==
              currentKnownImpl.toLowerCase()
          ) {
            const normalizedNewImpl = getAddress(inspection.implementationAddress);
            const syntheticSlotKey = `slot:${logsResult.toBlock}:${normalizedNewImpl.toLowerCase()}`;
            const [dupSlot] = await this.db
              .select()
              .from(monitoringEvents)
              .where(
                and(
                  eq(monitoringEvents.chainId, contract.chainId),
                  eq(monitoringEvents.txHash, syntheticSlotKey),
                  eq(monitoringEvents.logIndex, 0),
                ),
              )
              .limit(1);

            if (!dupSlot) {
              const [slotEv] = await this.db
                .insert(monitoringEvents)
                .values({
                  organizationId: orgId,
                  contractId: contract.id,
                  ruleId: proxyRule.id,
                  chainId: contract.chainId,
                  eventType: 'proxy_upgrade',
                  severity: 'critical',
                  isExpectedChange: false,
                  title: `CRITICAL: Proxy implementation slot changed on ${contract.name}`,
                  description: `On-chain ${inspection.proxyType} implementation slot changed from ${contract.implementationAddress} to ${normalizedNewImpl} at block ${logsResult.toBlock}.`,
                  txHash: syntheticSlotKey,
                  blockNumber: logsResult.toBlock,
                  logIndex: 0,
                  actorAddress: getAddress(contract.address),
                  payload: {
                    detectionMethod: 'rpc_slot_inspection',
                    proxyType: inspection.proxyType,
                    previousImplementation: contract.implementationAddress,
                    newImplementation: normalizedNewImpl,
                    blockNumber: logsResult.toBlock,
                  },
                })
                .returning();
              createdEvents.push(slotEv);
              await this.db
                .update(contracts)
                .set({
                  implementationAddress: normalizedNewImpl,
                  updatedAt: new Date(),
                })
                .where(eq(contracts.id, contract.id));
            }
          }
        } catch {
          // Non-fatal if node does not serve storage slots
        }
      }

      const polledAt = new Date().toISOString();
      for (const rule of contractRules) {
        const prevCfg = (rule.config ?? {}) as Record<string, unknown>;
        const nextBlock = Math.max(rule.lastCheckedBlock, logsResult.toBlock);
        await this.db
          .update(monitoringRules)
          .set({
            lastCheckedBlock: nextBlock,
            config: {
              ...prevCfg,
              ...(logsResult.toBlockHash ? { lastBlockHash: logsResult.toBlockHash } : {}),
              lastPolledAt: polledAt,
              lastError: null,
              consecutiveFailures: 0,
              reorgCount:
                Number(prevCfg.reorgCount ?? 0) + (logsResult.reorgDetected ? 1 : 0),
            },
          })
          .where(eq(monitoringRules.id, rule.id));
      }

      pollResults.push({
        contractId,
        rpcReachable: true,
        fromBlock: logsResult.fromBlock,
        toBlock: logsResult.toBlock,
        eventsFound: logsResult.events.length,
      });
    }

    return {
      polledContracts: rulesByContract.size,
      deduplicated: deduplicatedCount > 0 && createdEvents.length === 0,
      deduplicatedCount,
      pollResults,
      events: createdEvents,
    };
  }
}

@Controller('organizations/:orgId/monitoring')
@UseGuards(AuthGuard, OrgGuard)
export class MonitoringController {
  constructor(private readonly monitoringService: MonitoringService) {}

  @Get('rules')
  @RequireApiKeyScopes('read')
  async listRules(@Param('orgId') orgId: string) {
    const items = await this.monitoringService.listRules(orgId);
    return ok(items);
  }

  @Post('rules')
  @RequireOrgRoles('owner', 'admin', 'developer', 'reviewer')
  @RequireApiKeyScopes('monitor')
  async createRule(
    @Param('orgId') orgId: string,
    @Req() req: AuthenticatedRequest,
    @Body() body: unknown,
  ) {
    const item = await this.monitoringService.createRule(
      orgId,
      req.auth.userId,
      body,
      req.auth.apiKeyId,
    );
    return ok(item);
  }

  @Patch('rules/:ruleId')
  @RequireOrgRoles('owner', 'admin', 'developer', 'reviewer')
  @RequireApiKeyScopes('monitor')
  async setRuleEnabled(
    @Param('orgId') orgId: string,
    @Param('ruleId') ruleId: string,
    @Req() req: AuthenticatedRequest,
    @Body() body: unknown,
  ) {
    const item = await this.monitoringService.setRuleEnabled(
      orgId,
      ruleId,
      req.auth.userId,
      body,
      req.auth.apiKeyId,
    );
    return ok(item);
  }

  @Get('events')
  @RequireApiKeyScopes('read')
  async listEvents(@Param('orgId') orgId: string) {
    const items = await this.monitoringService.listEvents(orgId);
    return ok(items);
  }

  @Get('alerts')
  @RequireApiKeyScopes('read')
  async listAlerts(@Param('orgId') orgId: string) {
    const items = await this.monitoringService.listAlerts(orgId);
    return ok(items);
  }

  @Get('history')
  @RequireApiKeyScopes('read')
  async history(@Param('orgId') orgId: string) {
    const item = await this.monitoringService.getHistory(orgId);
    return ok(item);
  }

  @Post('poll')
  @RequireOrgRoles('owner', 'admin', 'developer', 'reviewer')
  @RequireApiKeyScopes('monitor')
  async poll(
    @Param('orgId') orgId: string,
    @Req() req: AuthenticatedRequest,
    @Body() body: unknown,
  ) {
    const res = await this.monitoringService.pollAndEvaluate(
      orgId,
      req.auth.userId,
      body,
      req.auth.apiKeyId,
    );
    return ok(res);
  }
}

@Module({
  imports: [AuditLogsModule, NotificationsModule],
  controllers: [MonitoringController],
  providers: [MonitoringService],
  exports: [MonitoringService],
})
export class MonitoringModule {}
