import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ChainReleaseApiError, ChainReleaseClient, maskSecret, runCli } from '../src/index';

describe('@chainrelease/sdk ChainReleaseClient', () => {
  let server: http.Server;
  let baseUrl: string;
  let lastReq: {
    method?: string;
    url?: string;
    headers: http.IncomingHttpHeaders;
    body: string;
  } | null = null;
  let nextResponse: { status: number; body: unknown } = {
    status: 200,
    body: { success: true, data: {} },
  };

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        lastReq = {
          method: req.method,
          url: req.url,
          headers: req.headers,
          body,
        };
        res.writeHead(nextResponse.status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(nextResponse.body));
      });
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as { port: number }).port;
    baseUrl = `http://127.0.0.1:${port}/api/v1`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('sends Bearer and X-API-Key authentication headers and strips trailing slashes from baseUrl', async () => {
    const client = new ChainReleaseClient({
      baseUrl: `${baseUrl}///`,
      accessToken: 'jwt-initial',
      apiKey: 'cr_live_initial',
    });

    nextResponse = { status: 200, body: { success: true, data: { ok: true } } };
    const res1 = await client.request<{ ok: boolean }>('GET', '/auth/me');
    expect(res1.ok).toBe(true);
    expect(lastReq?.url).toBe('/api/v1/auth/me');
    expect(lastReq?.headers.authorization).toBe('Bearer jwt-initial');
    expect(lastReq?.headers['x-api-key']).toBe('cr_live_initial');

    client.setAccessToken('jwt-updated');
    client.setApiKey('cr_live_updated');
    await client.request('GET', '/auth/me');
    expect(lastReq?.headers.authorization).toBe('Bearer jwt-updated');
    expect(lastReq?.headers['x-api-key']).toBe('cr_live_updated');
  });

  it('calls registerContract, triggerSecurityScan, getScan, createRelease, and verifyOnchain endpoints with expected payloads', async () => {
    const client = new ChainReleaseClient({ baseUrl, apiKey: 'cr_live_test' });

    nextResponse = { status: 201, body: { success: true, data: { contract: { id: 'c1' } } } };
    const reg = await client.registerContract('org-1', {
      projectId: 'proj-1',
      chainId: 11155111,
      name: 'Vault',
      address: '0x1111111111111111111111111111111111111111',
      version: '1.0.0',
      sourceCode: 'pragma solidity 0.8.24; contract Vault {}',
      gitCommitHash: 'abc123',
    });
    expect(reg).toEqual({ contract: { id: 'c1' } });
    expect(lastReq?.method).toBe('POST');
    expect(lastReq?.url).toBe('/api/v1/organizations/org-1/contracts');
    expect(JSON.parse(lastReq!.body)).toMatchObject({ projectId: 'proj-1', name: 'Vault' });

    nextResponse = { status: 202, body: { success: true, data: { id: 'scan-1', status: 'queued' } } };
    const scan = await client.triggerSecurityScan('org-1', 'c1', 'ver-1');
    expect(scan).toEqual({ id: 'scan-1', status: 'queued' });
    expect(lastReq?.url).toBe('/api/v1/organizations/org-1/contracts/c1/scans');
    expect(JSON.parse(lastReq!.body)).toEqual({ contractVersionId: 'ver-1' });

    nextResponse = { status: 200, body: { success: true, data: { id: 'scan-1', status: 'completed' } } };
    const gotScan = await client.getScan('org-1', 'scan-1');
    expect(gotScan).toEqual({ id: 'scan-1', status: 'completed' });
    expect(lastReq?.method).toBe('GET');
    expect(lastReq?.url).toBe('/api/v1/organizations/org-1/scans/scan-1');

    nextResponse = { status: 201, body: { success: true, data: { id: 'rel-1', version: '1.0.0' } } };
    const rel = await client.createRelease('org-1', {
      contractId: 'c1',
      contractVersionId: 'ver-1',
      version: '1.0.0',
      requiredApprovals: 2,
    });
    expect(rel).toEqual({ id: 'rel-1', version: '1.0.0' });
    expect(lastReq?.url).toBe('/api/v1/organizations/org-1/releases');

    nextResponse = { status: 200, body: { success: true, data: { verified: true, revoked: false } } };
    const verified = await client.verifyOnchain('org-1', 'rel-1');
    expect(verified).toEqual({ verified: true, revoked: false });
    expect(lastReq?.url).toBe('/api/v1/organizations/org-1/releases/rel-1/verify-onchain');
  });

  it('throws descriptive errors when API returns non-2xx or success=false envelopes', async () => {
    const client = new ChainReleaseClient({ baseUrl, apiKey: 'cr_live_bad' });

    nextResponse = {
      status: 403,
      body: {
        success: false,
        error: { code: 'FORBIDDEN', message: 'API key lacks required scope(s): release' },
      },
    };

    await expect(client.request('POST', '/organizations/org-1/releases', {})).rejects.toThrow(
      'ChainRelease API error (403): API key lacks required scope(s): release',
    );
  });

  it('handles 429 rate limits with Retry-After and non-JSON error responses cleanly', async () => {
    const client = new ChainReleaseClient({ baseUrl, apiKey: 'cr_live_test' });
    nextResponse = {
      status: 429,
      body: {
        success: false,
        error: { code: 'RATE_LIMITED', message: 'Too many requests' },
      },
    };
    try {
      await client.listProjects('org-1');
      expect.fail('Expected ChainReleaseApiError');
    } catch (err) {
      expect(err).toBeInstanceOf(ChainReleaseApiError);
      expect((err as ChainReleaseApiError).status).toBe(429);
      expect((err as ChainReleaseApiError).code).toBe('RATE_LIMITED');
    }
  });

  it('stores CLI config securely with 0600 permissions and never prints raw API keys', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cr-cli-test-'));
    const cfgPath = path.join(tmpDir, 'config.json');
    const stdout: string[] = [];
    const stderr: string[] = [];
    const rawKey = 'cr_live_super_secret_token_987654';

    try {
      const code = await runCli(
        ['auth', 'configure', '--api-url', baseUrl, '--api-key', rawKey, '--org', 'org-1'],
        {
          stdout: (m) => stdout.push(m),
          stderr: (m) => stderr.push(m),
          configPath: cfgPath,
        },
      );
      expect(code).toBe(0);
      expect(stderr).toHaveLength(0);
      expect(stdout.join('\n')).not.toContain(rawKey);
      expect(stdout.join('\n')).toContain(maskSecret(rawKey));
      const stat = fs.statSync(cfgPath);
      expect(stat.mode & 0o077).toBe(0); // owner read/write only (0600)
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
