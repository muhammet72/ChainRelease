import 'reflect-metadata';
import { createRequire } from 'node:module';
import type { INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { createZipBuffer } from '@chainrelease/blockchain';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const require = createRequire(import.meta.url);
const { AppModule } = require('../dist/app.module.js');
const { ApiExceptionFilter } = require('../dist/common/envelope.js');

const MULTI_FILE_PROJECT: Record<string, string> = {
  'foundry.toml': `
[profile.default]
src = "src"
solc_version = "0.8.24"
optimizer = true
optimizer_runs = 200
remappings = ["@ifaces/=interfaces/"]
`,
  'interfaces/ICounter.sol': `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
interface ICounter {
    function increment() external;
}`,
  'src/ProjectCounter.sol': `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import "@ifaces/ICounter.sol";
import "@openzeppelin/contracts/access/Ownable.sol";
contract ProjectCounter is Ownable, ICounter {
    uint256 public count;
    constructor() Ownable(msg.sender) {}
    function increment() external override onlyOwner {
        count += 1;
    }
}`,
};

describe('Multi-File & ZIP Project Upload API E2E (Task 03)', () => {
  let app: INestApplication;
  let token = '';
  let orgId = '';
  let projectId = '';

  beforeAll(async () => {
    process.env.DATABASE_URL = 'memory://';
    process.env.NODE_ENV = 'test';
    process.env.USE_EXTERNAL_WORKER = 'false';

    app = await NestFactory.create(AppModule, { logger: false });
    app.setGlobalPrefix('api/v1');
    app.useGlobalFilters(new ApiExceptionFilter());
    await app.init();

    const server = app.getHttpServer();
    const regRes = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'proj-upload@chainrelease.io',
        password: 'StrongPassword123!',
        fullName: 'Project Upload Owner',
        organizationName: 'Project Upload Org',
      })
      .expect(201);

    token = regRes.body.data.accessToken;
    orgId = regRes.body.data.organization.id;

    const projRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/projects`)
      .set('Authorization', `Bearer ${token}`)
      .send({ name: 'MultiFile Protocol', defaultChainId: 31337 })
      .expect(201);
    projectId = projRes.body.data.id;
  }, 60_000);

  afterAll(async () => {
    if (app) {
      await app.close();
    }
  });

  it('registers multi-file project, ZIP archive project, and rejects malicious Zip Slip archive', async () => {
    const server = app.getHttpServer();

    // 1. Multi-file JSON upload
    const multiRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts`)
      .set('Authorization', `Bearer ${token}`)
      .send({
        projectId,
        chainId: 31337,
        name: 'ProjectCounter',
        address: '0x7000000000000000000000000000000000000001',
        version: '1.0.0',
        entryFile: 'src/ProjectCounter.sol',
        files: MULTI_FILE_PROJECT,
      })
      .expect(201);

    const manifest1 = multiRes.body.data.version.compilerSettings.chainreleaseBuildManifest;
    expect(manifest1).toBeDefined();
    expect(manifest1.project.layout).toBe('foundry');
    expect(manifest1.buildManifestHash).toMatch(/^0x[a-f0-9]{64}$/);

    // 2. Safe ZIP base64 upload
    const zipBase64 = createZipBuffer(MULTI_FILE_PROJECT).toString('base64');
    const zipRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts`)
      .set('Authorization', `Bearer ${token}`)
      .send({
        projectId,
        chainId: 31337,
        name: 'ProjectCounter',
        address: '0x7000000000000000000000000000000000000002',
        version: '1.0.0',
        entryFile: 'src/ProjectCounter.sol',
        projectZipBase64: zipBase64,
      })
      .expect(201);

    const manifest2 = zipRes.body.data.version.compilerSettings.chainreleaseBuildManifest;
    expect(manifest2.buildManifestHash).toBe(manifest1.buildManifestHash);

    // 3. Malicious Zip Slip upload rejected cleanly with 400
    const maliciousZipBase64 = createZipBuffer({
      '../../etc/passwd': 'root:x:0:0',
    }).toString('base64');

    const badRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts`)
      .set('Authorization', `Bearer ${token}`)
      .send({
        projectId,
        chainId: 31337,
        name: 'Evil',
        address: '0x7000000000000000000000000000000000000003',
        version: '1.0.0',
        projectZipBase64: maliciousZipBase64,
      })
      .expect(400);

    expect(badRes.body.error.code).toBe('COMPILATION_ERROR');
    expect(badRes.body.error.message).toMatch(/path traversal/i);
  }, 60_000);
});
