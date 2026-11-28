import 'reflect-metadata';
import { createRequire } from 'node:module';
import type { INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const require = createRequire(import.meta.url);
const { AppModule } = require('../dist/app.module.js');
const { ApiExceptionFilter } = require('../dist/common/envelope.js');

const V1_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract TreasuryImpl {
    address public owner;
    uint256 public limit;
    uint256[50] private __gap;
    bool private _initialized;
    modifier initializer() { require(!_initialized, "init"); _initialized = true; _; }
    modifier onlyOwner() { require(msg.sender == owner, "owner"); _; }
    function _disableInitializers() internal { _initialized = true; }
    constructor() { _disableInitializers(); }
    function initialize(address _owner, uint256 _limit) external initializer { owner = _owner; limit = _limit; }
    function _authorizeUpgrade(address) internal onlyOwner {}
}`;

const SAFE_V2_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract TreasuryImpl {
    address public owner;
    uint256 public limit;
    address public guardian;
    uint256[49] private __gap;
    bool private _initialized;
    modifier initializer() { require(!_initialized, "init"); _initialized = true; _; }
    modifier onlyOwner() { require(msg.sender == owner, "owner"); _; }
    function _disableInitializers() internal { _initialized = true; }
    constructor() { _disableInitializers(); }
    function initialize(address _owner, uint256 _limit) external initializer { owner = _owner; limit = _limit; }
    function _authorizeUpgrade(address) internal onlyOwner {}
}`;

const UNSAFE_V3_SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract TreasuryImpl {
    uint256 public limit;
    address public owner;
    address public guardian;
    uint256[49] private __gap;
    bool private _initialized;
    function initialize(address _owner, uint256 _limit) external { owner = _owner; limit = _limit; }
    function _authorizeUpgrade(address) internal {}
}`;

describe('Task 09 — Proxy Upgrade Validation & Upgrade History API E2E', () => {
  let app: INestApplication;

  beforeAll(async () => {
    const { resetEnvCache } = await import('@chainrelease/config');
    process.env.DATABASE_URL = 'memory://';
    process.env.REDIS_URL = '';
    process.env.USE_EXTERNAL_WORKER = 'false';
    process.env.JWT_ACCESS_SECRET = 'test-access-secret-1234567890';
    process.env.JWT_REFRESH_SECRET = 'test-refresh-secret-1234567890';
    process.env.NODE_ENV = 'test';
    resetEnvCache();

    app = await NestFactory.create(AppModule, { logger: false });
    app.setGlobalPrefix('api/v1');
    app.useGlobalFilters(new ApiExceptionFilter());
    await app.init();
  }, 60_000);

  afterAll(async () => {
    if (app) {
      await app.close();
    }
  });

  it('validates safe vs unsafe proxy upgrades and persists upgrade history in proxy_upgrades', async () => {
    const server = app.getHttpServer();

    const reg = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: 'proxy-admin@chainrelease.dev',
        password: 'StrongPassword123!',
        fullName: 'Proxy Admin',
        organizationName: 'Proxy Org',
      })
      .expect(201);

    const token = reg.body.data.accessToken as string;
    const orgId = reg.body.data.organization.id as string;

    const projRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/projects`)
      .set('Authorization', `Bearer ${token}`)
      .send({ name: 'Treasury Protocol', defaultChainId: 31337 })
      .expect(201);
    const projectId = projRes.body.data.id as string;

    const contractRes = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts`)
      .set('Authorization', `Bearer ${token}`)
      .send({
        projectId,
        chainId: 31337,
        name: 'TreasuryImpl',
        address: '0x1111111111111111111111111111111111111111',
        version: '1.0.0',
        sourceCode: V1_SRC,
        compilerVersion: '0.8.24',
      })
      .expect(201);
    const contractId = contractRes.body.data.contract.id as string;
    const v1Id = contractRes.body.data.version.id as string;

    const v2Res = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts/${contractId}/versions`)
      .set('Authorization', `Bearer ${token}`)
      .send({
        version: '2.0.0',
        sourceCode: SAFE_V2_SRC,
        compilerVersion: '0.8.24',
      })
      .expect(201);
    const v2Id = v2Res.body.data.id as string;

    // Safe V1 -> V2 check
    const safeCheck = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts/${contractId}/verify/proxy-upgrade`)
      .set('Authorization', `Bearer ${token}`)
      .send({ baselineVersionId: v1Id, targetVersionId: v2Id })
      .expect(201);

    expect(safeCheck.body.data.report.compatible).toBe(true);
    expect(safeCheck.body.data.upgradeRecord.compatible).toBe(true);
    expect(safeCheck.body.data.upgradeRecord.evidenceHash).toMatch(/^[a-f0-9]{64}$/);

    // Unsafe V2 -> V3 check (reordered owner/limit + unprotected initialize + unprotected _authorizeUpgrade)
    const v3Res = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts/${contractId}/versions`)
      .set('Authorization', `Bearer ${token}`)
      .send({
        version: '3.0.0',
        sourceCode: UNSAFE_V3_SRC,
        compilerVersion: '0.8.24',
      })
      .expect(201);
    const v3Id = v3Res.body.data.id as string;

    const unsafeCheck = await request(server)
      .post(`/api/v1/organizations/${orgId}/contracts/${contractId}/verify/proxy-upgrade`)
      .set('Authorization', `Bearer ${token}`)
      .send({ baselineVersionId: v2Id, targetVersionId: v3Id })
      .expect(201);

    expect(unsafeCheck.body.data.report.compatible).toBe(false);
    expect(unsafeCheck.body.data.report.riskClassification).toBe('potentially_dangerous');
    expect(unsafeCheck.body.data.upgradeRecord.compatible).toBe(false);

    // Fetch persisted upgrade history
    const historyRes = await request(server)
      .get(`/api/v1/organizations/${orgId}/contracts/${contractId}/verify/upgrade-history`)
      .set('Authorization', `Bearer ${token}`)
      .expect(200);

    expect(historyRes.body.data.length).toBe(2);
    expect(historyRes.body.data[0].targetVersionId).toBe(v3Id);
    expect(historyRes.body.data[0].compatible).toBe(false);
    expect(historyRes.body.data[1].targetVersionId).toBe(v2Id);
    expect(historyRes.body.data[1].compatible).toBe(true);
  }, 90_000);
});
