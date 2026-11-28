import 'reflect-metadata';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import type { INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { ChainReleaseApiError, ChainReleaseClient, runCli } from '@chainrelease/sdk';
import { eq } from 'drizzle-orm';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const cjsRequire = createRequire(import.meta.url);
const { AppModule } = cjsRequire('../dist/app.module.js');
const { ApiExceptionFilter } = cjsRequire('../dist/common/envelope.js');
const { DRIZZLE_DB } = cjsRequire('../dist/database/database.constants.js');
const { apiKeys } = cjsRequire('../dist/db/schema.js');
const { resetEnvCache } = cjsRequire('@chainrelease/config');

const SAFE_SOL = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract CliVault {
    uint256 public count;
    function inc() external { count += 1; }
}`;

const VULN_SOL = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract CliVuln {
    address public owner;
    constructor() { owner = msg.sender; }
    function sweep(address payable to) external {
        require(tx.origin == owner, "owner");
        (bool ok, ) = to.call{value: address(this).balance}("");
        require(ok);
    }
}`;

describe('Task 17 — Live TypeScript SDK & ChainRelease CLI Integration Against Real API', () => {
  let app: INestApplication;
  let baseUrl = '';
  let orgId = '';
  let fullApiKey = '';
  let readOnlyApiKey = '';
  let expiredApiKey = '';
  let tmpDir = '';

  beforeAll(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'chainrelease-sdk-cli-e2e-'));

    process.env.DATABASE_URL = 'memory://';
    process.env.REDIS_URL = '';
    process.env.USE_EXTERNAL_WORKER = 'false';
    process.env.NODE_ENV = 'test';
    resetEnvCache();

    app = await NestFactory.create(AppModule, { logger: false });
    app.setGlobalPrefix('api/v1');
    app.useGlobalFilters(new ApiExceptionFilter());
    await app.listen(0, '127.0.0.1');

    const addr = app.getHttpServer().address() as { port: number };
    baseUrl = `http://127.0.0.1:${addr.port}/api/v1`;

    const server = app.getHttpServer();
    const reg = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'sdk-owner@chainrelease.dev',
        password: 'StrongPassword123!',
        fullName: 'SDK Owner',
        organizationName: 'SDK Integration Org',
      })
      .expect(201);
    const ownerToken = reg.body.data.accessToken as string;
    orgId = reg.body.data.organization.id as string;

    const fullKeyRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/api-keys`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ name: 'Full CI Key', scopes: ['read', 'write', 'scan', 'release', 'monitor'] })
      .expect(201);
    fullApiKey = fullKeyRes.body.data.secretKey;

    const readKeyRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/api-keys`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ name: 'Read Key', scopes: ['read'] })
      .expect(201);
    readOnlyApiKey = readKeyRes.body.data.secretKey;

    const expKeyRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/api-keys`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ name: 'Expired Key', scopes: ['read'], expiresInDays: 1 })
      .expect(201);
    expiredApiKey = expKeyRes.body.data.secretKey;

    // Force expiration in DB to test real expired-key rejection
    const db = app.get(DRIZZLE_DB);
    await db
      .update(apiKeys)
      .set({ expiresAt: new Date(Date.now() - 60_000) })
      .where(eq(apiKeys.id, expKeyRes.body.data.id));
  }, 60_000);

  afterAll(async () => {
    if (app) await app.close();
    if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('executes full SDK and CLI workflows against live API and enforces auth/scope/expired-key errors', async () => {
    // 1. Invalid & expired keys rejected with 401; read-only key blocked on write with 403
    const badClient = new ChainReleaseClient({ baseUrl, apiKey: 'cr_live_invalid' });
    await expect(badClient.listProjects(orgId)).rejects.toMatchObject({
      name: 'ChainReleaseApiError',
      status: 401,
    });

    const expiredClient = new ChainReleaseClient({ baseUrl, apiKey: expiredApiKey });
    await expect(expiredClient.listProjects(orgId)).rejects.toMatchObject({
      name: 'ChainReleaseApiError',
      status: 401,
    });

    const readClient = new ChainReleaseClient({ baseUrl, apiKey: readOnlyApiKey });
    await expect(readClient.createProject(orgId, { name: 'Blocked' })).rejects.toMatchObject({
      name: 'ChainReleaseApiError',
      status: 403,
    });

    // 2. CLI auth configure + status + project CRUD + contract upload + scan + gate + release + monitoring
    const cfgPath = path.join(tmpDir, 'cli-config.json');
    const execCli = async (args: string[]) => {
      const out: string[] = [];
      const err: string[] = [];
      const code = await runCli(args, {
        stdout: (m) => out.push(m),
        stderr: (m) => err.push(m),
        configPath: cfgPath,
      });
      return { code, stdout: out.join('\n'), stderr: err.join('\n') };
    };

    const cfgRes = await execCli([
      'auth',
      'configure',
      '--api-url',
      baseUrl,
      '--api-key',
      fullApiKey,
      '--org',
      orgId,
    ]);
    expect(cfgRes.code).toBe(0);
    expect(cfgRes.stdout).not.toContain(fullApiKey);

    const statusRes = await execCli(['auth', 'status']);
    expect(statusRes.code).toBe(0);
    expect(JSON.parse(statusRes.stdout).health.status).toBe('ok');

    // Create project via CLI
    const projRes = await execCli(['projects', 'create', '--name', 'CLI Protocol', '--chain-id', '31337']);
    expect(projRes.code).toBe(0);
    const projectId = JSON.parse(projRes.stdout).id as string;

    // Upload safe contract from disk via CLI
    const safePath = path.join(tmpDir, 'CliVault.sol');
    fs.writeFileSync(safePath, SAFE_SOL);
    const uploadSafe = await execCli([
      'contracts',
      'upload',
      '--project',
      projectId,
      '--name',
      'CliVault',
      '--address',
      '0x1111111111111111111111111111111111111111',
      '--version',
      '1.0.0',
      '--file',
      safePath,
    ]);
    expect(uploadSafe.code).toBe(0);
    const safeContractData = JSON.parse(uploadSafe.stdout);
    const safeContractId = safeContractData.contract.id as string;
    const safeVersionId = safeContractData.version.id as string;

    // Scan trigger --wait + findings + CI gate (passes -> exit 0)
    const scanSafe = await execCli(['scan', 'trigger', '--contract', safeContractId, '--wait']);
    expect(scanSafe.code).toBe(0);
    const safeScanId = JSON.parse(scanSafe.stdout).id as string;

    const findingsSafe = await execCli(['scan', 'findings', '--scan', safeScanId]);
    expect(findingsSafe.code).toBe(0);

    const gatePass = await execCli(['scan', 'gate', '--scan', safeScanId, '--fail-on', 'high']);
    expect(gatePass.code).toBe(0);
    expect(JSON.parse(gatePass.stdout).passed).toBe(true);

    // Upload vulnerable contract + scan + CI gate (fails -> exit 1)
    const vulnPath = path.join(tmpDir, 'CliVuln.sol');
    fs.writeFileSync(vulnPath, VULN_SOL);
    const uploadVuln = await execCli([
      'contracts',
      'upload',
      '--project',
      projectId,
      '--name',
      'CliVuln',
      '--address',
      '0x2222222222222222222222222222222222222222',
      '--version',
      '1.0.0',
      '--file',
      vulnPath,
    ]);
    expect(uploadVuln.code).toBe(0);
    const vulnContractId = JSON.parse(uploadVuln.stdout).contract.id as string;
    const scanVuln = await execCli(['scan', 'trigger', '--contract', vulnContractId, '--wait']);
    const vulnScanId = JSON.parse(scanVuln.stdout).id as string;
    const gateFail = await execCli(['scan', 'gate', '--scan', vulnScanId, '--fail-on', 'high']);
    expect(gateFail.code).toBe(1);
    expect(JSON.parse(gateFail.stdout).passed).toBe(false);

    // Releases create + submit + verify via CLI
    const relCreate = await execCli([
      'releases',
      'create',
      '--contract',
      safeContractId,
      '--version-id',
      safeVersionId,
      '--version',
      '1.0.0',
    ]);
    expect(relCreate.code).toBe(0);
    const releaseId = JSON.parse(relCreate.stdout).id as string;
    expect((await execCli(['releases', 'submit', '--id', releaseId])).code).toBe(0);
    expect((await execCli(['releases', 'verify', '--id', releaseId])).code).toBe(0);

    // Monitoring add-rule + rules + history via CLI
    const addRule = await execCli([
      'monitoring',
      'add-rule',
      '--contract',
      safeContractId,
      '--type',
      'proxy_upgrade',
      '--name',
      'CLI Proxy Rule',
    ]);
    expect(addRule.code).toBe(0);
    const rulesRes = await execCli(['monitoring', 'rules']);
    expect(JSON.parse(rulesRes.stdout)).toHaveLength(1);
    expect((await execCli(['monitoring', 'history'])).code).toBe(0);

    // SDK GitHub Actions workflow & contract verification methods
    const client = new ChainReleaseClient({ baseUrl, apiKey: fullApiKey });
    const gh = await client.getGithubWorkflow(orgId, { projectId, failOnSeverity: 'high' });
    expect(gh.yaml).toContain('integrations/ci-gate');
    expect(gh.yaml).not.toContain('|| true');
    expect(ChainReleaseApiError).toBeDefined();
  }, 60_000);
});
