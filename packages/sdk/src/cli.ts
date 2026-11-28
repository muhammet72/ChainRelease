#!/usr/bin/env node
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ChainReleaseClient } from './index';

export interface CliConfig {
  apiUrl: string;
  apiKey?: string;
  orgId?: string;
}

export interface CliIo {
  stdout: (msg: string) => void;
  stderr: (msg: string) => void;
  configPath?: string;
}

function defaultConfigPath(): string {
  return (
    process.env.CHAINRELEASE_CONFIG_PATH ||
    path.join(os.homedir(), '.config', 'chainrelease', 'config.json')
  );
}

export function maskSecret(secret?: string): string {
  if (!secret) return '(not set)';
  if (secret.length <= 10) return '***';
  return `${secret.slice(0, 6)}...${secret.slice(-4)}`;
}

export function loadCliConfig(configPath = defaultConfigPath()): CliConfig {
  let fileCfg: Partial<CliConfig> = {};
  if (fs.existsSync(configPath)) {
    try {
      fileCfg = JSON.parse(fs.readFileSync(configPath, 'utf8')) as Partial<CliConfig>;
    } catch {
      fileCfg = {};
    }
  }
  return {
    apiUrl: process.env.CHAINRELEASE_API_URL || fileCfg.apiUrl || 'http://localhost:4000/api/v1',
    apiKey: process.env.CHAINRELEASE_API_KEY || fileCfg.apiKey,
    orgId: process.env.CHAINRELEASE_ORG_ID || fileCfg.orgId,
  };
}

export function saveCliConfig(cfg: CliConfig, configPath = defaultConfigPath()): void {
  fs.mkdirSync(path.dirname(configPath), { recursive: true, mode: 0o700 });
  fs.writeFileSync(configPath, `${JSON.stringify(cfg, null, 2)}\n`, { mode: 0o600 });
  try {
    fs.chmodSync(configPath, 0o600);
  } catch {
    // Non-POSIX filesystems may ignore chmod
  }
}

function parseFlags(args: string[]): { positional: string[]; flags: Record<string, string | boolean> } {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = args[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(a);
    }
  }
  return { positional, flags };
}

function requireFlag(flags: Record<string, string | boolean>, name: string): string {
  const val = flags[name];
  if (typeof val !== 'string' || !val.trim()) {
    throw new Error(`Missing required flag --${name}`);
  }
  return val.trim();
}

export async function runCli(
  argv: string[],
  io: CliIo = {
    stdout: (m) => console.log(m),
    stderr: (m) => console.error(m),
  },
): Promise<number> {
  const { positional, flags } = parseFlags(argv);
  const [group, action] = positional;
  const cfgPath = io.configPath ?? defaultConfigPath();

  if (!group || group === 'help' || flags.help) {
    io.stdout(
      [
        'ChainRelease CLI v1.0',
        'Commands:',
        '  auth configure --api-url <url> --api-key <key> --org <orgId>',
        '  auth status',
        '  projects list | create --name <name> [--chain-id <id>] | delete --id <id>',
        '  contracts list | upload --project <id> --name <name> --address <addr> --version <ver> --file <path> [--chain-id <id>]',
        '  scan trigger --contract <id> [--wait] | findings --scan <id> | gate --scan <id> [--fail-on <severity>]',
        '  releases list | create --contract <id> --version-id <id> --version <ver> | submit --id <id> | approve --id <id> --decision <approved|rejected> | revoke --id <id> --reason <text> | verify --id <id>',
        '  verify contract --contract <id> [--use-rpc] [--deployed-bytecode <hex>]',
        '  monitoring rules | add-rule --contract <id> --type <type> --name <name> | poll [--contract <id>] | history | events',
      ].join('\n'),
    );
    return 0;
  }

  try {
    if (group === 'auth' && action === 'configure') {
      const existing = loadCliConfig(cfgPath);
      const next: CliConfig = {
        apiUrl: typeof flags['api-url'] === 'string' ? flags['api-url'] : existing.apiUrl,
        apiKey: typeof flags['api-key'] === 'string' ? flags['api-key'] : existing.apiKey,
        orgId: typeof flags.org === 'string' ? flags.org : existing.orgId,
      };
      saveCliConfig(next, cfgPath);
      io.stdout(
        JSON.stringify(
          {
            saved: true,
            configPath: cfgPath,
            apiUrl: next.apiUrl,
            orgId: next.orgId ?? null,
            apiKey: maskSecret(next.apiKey),
          },
          null,
          2,
        ),
      );
      return 0;
    }

    const cfg = loadCliConfig(cfgPath);
    const apiUrl = typeof flags['api-url'] === 'string' ? flags['api-url'] : cfg.apiUrl;
    const apiKey = typeof flags['api-key'] === 'string' ? flags['api-key'] : cfg.apiKey;
    const orgId = typeof flags.org === 'string' ? flags.org : cfg.orgId;
    const client = new ChainReleaseClient({ baseUrl: apiUrl, apiKey });

    if (group === 'auth' && action === 'status') {
      const health = await client.health();
      io.stdout(
        JSON.stringify(
          {
            apiUrl,
            orgId: orgId ?? null,
            apiKey: maskSecret(apiKey),
            health,
          },
          null,
          2,
        ),
      );
      return 0;
    }

    if (!orgId) {
      throw new Error('Organization ID is required (pass --org or set CHAINRELEASE_ORG_ID)');
    }

    if (group === 'projects') {
      if (action === 'list') {
        io.stdout(JSON.stringify(await client.listProjects(orgId), null, 2));
        return 0;
      }
      if (action === 'create') {
        const res = await client.createProject(orgId, {
          name: requireFlag(flags, 'name'),
          defaultChainId: typeof flags['chain-id'] === 'string' ? Number(flags['chain-id']) : 31337,
          ...(typeof flags.description === 'string' ? { description: flags.description } : {}),
        });
        io.stdout(JSON.stringify(res, null, 2));
        return 0;
      }
      if (action === 'delete') {
        io.stdout(JSON.stringify(await client.deleteProject(orgId, requireFlag(flags, 'id')), null, 2));
        return 0;
      }
    }

    if (group === 'contracts') {
      if (action === 'list') {
        io.stdout(JSON.stringify(await client.listContracts(orgId), null, 2));
        return 0;
      }
      if (action === 'upload') {
        const filePath = requireFlag(flags, 'file');
        const sourceCode = fs.readFileSync(filePath, 'utf8');
        const res = await client.registerContract(orgId, {
          projectId: requireFlag(flags, 'project'),
          chainId: typeof flags['chain-id'] === 'string' ? Number(flags['chain-id']) : 31337,
          name: requireFlag(flags, 'name'),
          address: requireFlag(flags, 'address'),
          version: requireFlag(flags, 'version'),
          sourceCode,
          ...(typeof flags.compiler === 'string' ? { compilerVersion: flags.compiler } : {}),
        });
        io.stdout(JSON.stringify(res, null, 2));
        return 0;
      }
    }

    if (group === 'scan') {
      if (action === 'trigger') {
        const created = await client.triggerSecurityScan(
          orgId,
          requireFlag(flags, 'contract'),
          typeof flags['version-id'] === 'string' ? flags['version-id'] : undefined,
        );
        if (flags.wait) {
          const finalScan = await client.waitForScan(orgId, String(created.id));
          io.stdout(JSON.stringify(finalScan, null, 2));
          return finalScan.status === 'failed' ? 1 : 0;
        }
        io.stdout(JSON.stringify(created, null, 2));
        return 0;
      }
      if (action === 'findings') {
        io.stdout(JSON.stringify(await client.getScan(orgId, requireFlag(flags, 'scan')), null, 2));
        return 0;
      }
      if (action === 'gate') {
        const gate = await client.evaluateCiGate(orgId, {
          scanId: requireFlag(flags, 'scan'),
          failOnSeverity: (typeof flags['fail-on'] === 'string'
            ? flags['fail-on']
            : 'high') as 'critical' | 'high' | 'medium' | 'low',
          failOnScanError: true,
        });
        io.stdout(JSON.stringify(gate, null, 2));
        return gate.passed ? 0 : gate.exitCode || 1;
      }
    }

    if (group === 'releases') {
      if (action === 'list') {
        io.stdout(JSON.stringify(await client.listReleases(orgId), null, 2));
        return 0;
      }
      if (action === 'create') {
        const res = await client.createRelease(orgId, {
          contractId: requireFlag(flags, 'contract'),
          contractVersionId: requireFlag(flags, 'version-id'),
          version: requireFlag(flags, 'version'),
        });
        io.stdout(JSON.stringify(res, null, 2));
        return 0;
      }
      if (action === 'submit') {
        io.stdout(JSON.stringify(await client.submitRelease(orgId, requireFlag(flags, 'id')), null, 2));
        return 0;
      }
      if (action === 'approve') {
        const res = await client.approveRelease(orgId, requireFlag(flags, 'id'), {
          decision: requireFlag(flags, 'decision') as 'approved' | 'rejected',
          ...(typeof flags.comment === 'string' ? { comment: flags.comment } : {}),
        });
        io.stdout(JSON.stringify(res, null, 2));
        return 0;
      }
      if (action === 'revoke') {
        const res = await client.revokeRelease(orgId, requireFlag(flags, 'id'), {
          reason: requireFlag(flags, 'reason'),
        });
        io.stdout(JSON.stringify(res, null, 2));
        return 0;
      }
      if (action === 'verify') {
        io.stdout(JSON.stringify(await client.verifyOnchain(orgId, requireFlag(flags, 'id')), null, 2));
        return 0;
      }
    }

    if (group === 'verify' && action === 'contract') {
      const res = await client.verifyContract(orgId, requireFlag(flags, 'contract'), {
        useRpc: Boolean(flags['use-rpc']),
        ...(typeof flags['deployed-bytecode'] === 'string'
          ? { deployedBytecode: flags['deployed-bytecode'] }
          : {}),
      });
      io.stdout(JSON.stringify(res, null, 2));
      return 0;
    }

    if (group === 'monitoring') {
      if (action === 'rules') {
        io.stdout(JSON.stringify(await client.listMonitoringRules(orgId), null, 2));
        return 0;
      }
      if (action === 'add-rule') {
        const res = await client.createMonitoringRule(orgId, {
          contractId: requireFlag(flags, 'contract'),
          ruleType: requireFlag(flags, 'type') as 'proxy_upgrade',
          name: requireFlag(flags, 'name'),
          isEnabled: true,
        });
        io.stdout(JSON.stringify(res, null, 2));
        return 0;
      }
      if (action === 'poll') {
        const res = await client.pollMonitoring(orgId, {
          ...(typeof flags.contract === 'string' ? { contractId: flags.contract } : {}),
        });
        io.stdout(JSON.stringify(res, null, 2));
        return 0;
      }
      if (action === 'history') {
        io.stdout(JSON.stringify(await client.getMonitoringHistory(orgId), null, 2));
        return 0;
      }
      if (action === 'events') {
        io.stdout(JSON.stringify(await client.listMonitoringEvents(orgId), null, 2));
        return 0;
      }
    }

    throw new Error(`Unknown command: ${positional.join(' ')}`);
  } catch (err) {
    io.stderr(err instanceof Error ? err.message : String(err));
    return 1;
  }
}

if (typeof require !== 'undefined' && require.main === module) {
  runCli(process.argv.slice(2)).then((code) => process.exit(code));
}
