import http from 'node:http';
import { encodeAbiParameters, keccak256, stringToBytes } from 'viem';
import { describe, expect, it } from 'vitest';
import {
  RpcUrlValidationError,
  computeReleaseKey,
  deliverExternalNotification,
  signWebhookPayload,
  verifyWebhookSignature,
} from '../src';

describe('ReleaseKey Parity & Webhook/Slack Delivery Security', () => {
  it('computes releaseKey matching ReleaseRegistry.sol abi.encode formula', () => {
    const projectId = ('0x' + '11'.repeat(32)) as `0x${string}`;
    const contractId = ('0x' + '22'.repeat(32)) as `0x${string}`;
    const version = '1.2.3';

    const expected = keccak256(
      encodeAbiParameters(
        [{ type: 'bytes32' }, { type: 'bytes32' }, { type: 'bytes32' }],
        [projectId, contractId, keccak256(stringToBytes(version))],
      ),
    );
    expect(computeReleaseKey(projectId, contractId, version)).toBe(expected);
  });

  it('signs and verifies webhook HMAC-SHA256 payloads', () => {
    const body = JSON.stringify({ event: 'release.approved', version: '1.0.0' });
    const sig = signWebhookPayload(body, 'top-secret');
    expect(sig.startsWith('sha256=')).toBe(true);
    expect(verifyWebhookSignature(body, 'top-secret', sig)).toBe(true);
    expect(verifyWebhookSignature(body + ' ', 'top-secret', sig)).toBe(false);
    expect(verifyWebhookSignature(body, 'wrong-secret', sig)).toBe(false);
  });

  it('delivers signed webhook & Slack payloads, retries on 500, and blocks SSRF targets', async () => {
    const received: Array<{ path: string; body: string; sig?: string }> = [];
    let failFirstWebhook = true;

    const server = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        if (req.url === '/webhook' && failFirstWebhook) {
          failFirstWebhook = false;
          res.writeHead(500);
          res.end('temporary error');
          return;
        }
        received.push({
          path: req.url ?? '',
          body,
          sig: req.headers['x-chainrelease-signature'] as string | undefined,
        });
        res.writeHead(200);
        res.end('ok');
      });
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as { port: number }).port;

    try {
      const payload = {
        event: 'monitoring.alert',
        organizationId: 'org-1',
        severity: 'critical',
        title: 'Proxy Upgraded',
        message: 'Unapproved upgrade detected',
        timestamp: new Date().toISOString(),
      };

      const webhookRes = await deliverExternalNotification({
        type: 'webhook',
        targetUrl: `http://127.0.0.1:${port}/webhook`,
        secret: 'whsec_test_123',
        payload,
        retryDelayMs: 50,
        validationOptions: { nodeEnv: 'test', allowLocalhost: true },
      });
      expect(webhookRes.delivered).toBe(true);
      expect(webhookRes.attempts).toBe(2);

      const whEntry = received.find((r) => r.path === '/webhook');
      expect(whEntry?.sig).toBeTruthy();
      expect(verifyWebhookSignature(whEntry!.body, 'whsec_test_123', whEntry!.sig!)).toBe(true);

      const slackRes = await deliverExternalNotification({
        type: 'slack',
        targetUrl: `http://127.0.0.1:${port}/slack`,
        payload,
        validationOptions: { nodeEnv: 'test', allowLocalhost: true },
      });
      expect(slackRes.delivered).toBe(true);
      const slackEntry = received.find((r) => r.path === '/slack');
      expect(JSON.parse(slackEntry!.body).text).toContain('*[CRITICAL]* Proxy Upgraded');

      await expect(
        deliverExternalNotification({
          type: 'webhook',
          targetUrl: 'http://169.254.169.254/latest/meta-data/',
          payload,
          validationOptions: { nodeEnv: 'test', allowLocalhost: true },
        }),
      ).rejects.toThrow(RpcUrlValidationError);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
