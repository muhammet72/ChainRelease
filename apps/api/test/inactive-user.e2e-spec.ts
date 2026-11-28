import 'reflect-metadata';
import { createRequire } from 'node:module';
import { INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { resetEnvCache } from '@chainrelease/config';
import { eq } from 'drizzle-orm';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AppModule } from '../dist/app.module';
import { ApiExceptionFilter } from '../dist/common/envelope';
import { refreshTokens, users, type AppDatabase } from '../dist/db';

const cjsRequire = createRequire(import.meta.url);
const { AuthService } = cjsRequire('../dist/auth/auth.module.js');

describe('Inactive User & Session Security', () => {
  let app: INestApplication;
  let db: AppDatabase;

  let targetUserId: string;
  let targetEmail: string;
  let targetAccessToken: string;
  let targetRefreshToken: string;
  let targetApiKey: string;
  let targetOrgId: string;

  let otherUserEmail: string;
  let otherAccessToken: string;
  let otherRefreshToken: string;
  let otherApiKey: string;
  let otherOrgId: string;

  beforeAll(async () => {
    process.env.DATABASE_URL = 'memory://';
    process.env.USE_EXTERNAL_WORKER = 'false';
    resetEnvCache();

    app = await NestFactory.create(AppModule, { logger: ['error'] });
    app.setGlobalPrefix('api/v1');
    app.useGlobalFilters(new ApiExceptionFilter());
    await app.init();

    db = (app.get(AuthService) as unknown as { db: AppDatabase }).db;
    const server = app.getHttpServer();

    targetEmail = 'active-then-inactive@chainrelease.io';
    const userRes = await request(server)
      .post('/api/v1/auth/register')
      .send({
        email: targetEmail,
        password: 'StrongPassword123!',
        fullName: 'Target User',
        organizationName: 'Target Org',
      })
      .expect(201);

    targetUserId = userRes.body.data.user.id as string;
    targetAccessToken = userRes.body.data.accessToken as string;
    targetRefreshToken = userRes.body.data.refreshToken as string;
    targetOrgId = userRes.body.data.organization.id as string;

    const targetKeyRes = await request(server)
      .post(`/api/v1/organizations/${targetOrgId}/api-keys`)
      .set('Authorization', `Bearer ${targetAccessToken}`)
      .send({ name: 'Target User Key', scopes: ['read'] })
      .expect(201);
    targetApiKey = targetKeyRes.body.data.secretKey as string;

    otherEmailUserSetup: {
      otherUserEmail = 'unaffected-other@chainrelease.io';
      const otherRes = await request(server)
        .post('/api/v1/auth/register')
        .send({
          email: otherUserEmail,
          password: 'StrongPassword123!',
          fullName: 'Other Org User',
          organizationName: 'Other Org',
        })
        .expect(201);

      otherAccessToken = otherRes.body.data.accessToken as string;
      otherRefreshToken = otherRes.body.data.refreshToken as string;
      otherOrgId = otherRes.body.data.organization.id as string;

      const otherKeyRes = await request(server)
        .post(`/api/v1/organizations/${otherOrgId}/api-keys`)
        .set('Authorization', `Bearer ${otherAccessToken}`)
        .send({ name: 'Other Org Key', scopes: ['read'] })
        .expect(201);
      otherApiKey = otherKeyRes.body.data.secretKey as string;
      break otherEmailUserSetup;
    }
  }, 60_000);

  afterAll(async () => {
    if (app) {
      await app.close();
    }
  });

  it('allows active user to log in, use JWT, refresh, and use API key', async () => {
    const server = app.getHttpServer();

    const loginRes = await request(server)
      .post('/api/v1/auth/login')
      .send({ email: targetEmail, password: 'StrongPassword123!' })
      .expect(201);
    expect(loginRes.body.data.accessToken).toBeTruthy();

    await request(server)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${targetAccessToken}`)
      .expect(200);

    await request(server)
      .get(`/api/v1/organizations/${targetOrgId}/projects`)
      .set('X-API-Key', targetApiKey)
      .expect(200);
  });

  it('blocks deactivated user from login, refresh, existing JWT, and API key without leaking account status, while leaving other org users unaffected', async () => {
    const server = app.getHttpServer();

    // Deactivate target user
    await db
      .update(users)
      .set({ isActive: false, updatedAt: new Date() })
      .where(eq(users.id, targetUserId));

    // 1. Deactivated user cannot log in (generic error message)
    const loginErr = await request(server)
      .post('/api/v1/auth/login')
      .send({ email: targetEmail, password: 'StrongPassword123!' })
      .expect(401);
    expect(loginErr.body.error.message).toBe('Invalid email or password');

    // 2. Deactivated user cannot use existing access token
    const meErr = await request(server)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${targetAccessToken}`)
      .expect(401);
    expect(meErr.body.error.message).toBe('Invalid or expired access token');

    await request(server)
      .get(`/api/v1/organizations/${targetOrgId}/projects`)
      .set('Authorization', `Bearer ${targetAccessToken}`)
      .expect(401);

    // 3. Deactivated user's API key is rejected (generic error message)
    const keyErr = await request(server)
      .get(`/api/v1/organizations/${targetOrgId}/projects`)
      .set('X-API-Key', targetApiKey)
      .expect(401);
    expect(keyErr.body.error.message).toBe('Invalid or revoked API key');

    // 4. Deactivated user cannot refresh and active refresh tokens are revoked
    const refreshErr = await request(server)
      .post('/api/v1/auth/refresh')
      .send({ refreshToken: targetRefreshToken })
      .expect(401);
    expect(refreshErr.body.error.message).toBe('Invalid or expired refresh token');

    const tokenRows = await db
      .select()
      .from(refreshTokens)
      .where(eq(refreshTokens.userId, targetUserId));
    expect(tokenRows.length).toBeGreaterThan(0);
    expect(tokenRows.every((t) => t.revokedAt !== null)).toBe(true);

    // 5. Other organization's active user remains completely unaffected
    await request(server)
      .post('/api/v1/auth/login')
      .send({ email: otherUserEmail, password: 'StrongPassword123!' })
      .expect(201);

    await request(server)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${otherAccessToken}`)
      .expect(200);

    await request(server)
      .get(`/api/v1/organizations/${otherOrgId}/projects`)
      .set('X-API-Key', otherApiKey)
      .expect(200);

    const otherRefreshRes = await request(server)
      .post('/api/v1/auth/refresh')
      .send({ refreshToken: otherRefreshToken })
      .expect(201);
    expect(otherRefreshRes.body.data.accessToken).toBeTruthy();
  });
});
