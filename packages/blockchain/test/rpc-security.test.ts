import http from 'node:http';
import { describe, expect, it } from 'vitest';
import {
  RpcUrlValidationError,
  createSafeRpcFetch,
  isBlockedIpAddress,
  validateRpcUrl,
} from '../src/rpc-security';

const publicDns = async () => [{ address: '93.184.216.34', family: 4 }];

describe('RPC URL Validation & SSRF Protection', () => {
  it('accepts a valid public HTTPS RPC URL', async () => {
    const res = await validateRpcUrl('https://rpc.sepolia.org/v1', {
      nodeEnv: 'production',
      dnsLookup: publicDns,
    });
    expect(res.hostname).toBe('rpc.sepolia.org');
    expect(res.resolvedAddresses).toEqual(['93.184.216.34']);
    expect(res.isLocalhost).toBe(false);
  });

  it('rejects private, link-local, metadata, reserved, multicast, and loopback IPs', async () => {
    const blockedAlways = [
      'https://10.0.0.1/rpc',
      'https://172.16.0.1/rpc',
      'https://192.168.1.1/rpc',
      'https://169.254.169.254/latest/meta-data/',
      'https://100.64.0.1/rpc',
      'https://0.0.0.0/rpc',
      'https://224.0.0.1/rpc',
      'https://240.0.0.1/rpc',
      'https://[fe80::1]/rpc',
      'https://[fc00::1]/rpc',
      'https://[fd12:3456::1]/rpc',
      'https://[ff02::1]/rpc',
      'https://[::ffff:127.0.0.1]/rpc',
      'https://[::ffff:169.254.169.254]/rpc',
      'https://metadata.google.internal/computeMetadata/v1/',
    ];

    for (const url of blockedAlways) {
      await expect(validateRpcUrl(url, { nodeEnv: 'development' })).rejects.toThrow(
        RpcUrlValidationError,
      );
      await expect(validateRpcUrl(url, { nodeEnv: 'production' })).rejects.toThrow(
        RpcUrlValidationError,
      );
    }

    // Loopback IPs rejected in production even if allowLocalhost is passed
    await expect(
      validateRpcUrl('https://127.0.0.1:8545', { nodeEnv: 'production', allowLocalhost: true }),
    ).rejects.toThrow(RpcUrlValidationError);
    await expect(
      validateRpcUrl('https://[::1]:8545', { nodeEnv: 'production', allowLocalhost: true }),
    ).rejects.toThrow(RpcUrlValidationError);
    await expect(
      validateRpcUrl('http://localhost:8545', { nodeEnv: 'production', allowLocalhost: true }),
    ).rejects.toThrow(RpcUrlValidationError);
  });

  it('allows localhost only in non-production when allowLocalhost is enabled', async () => {
    const devRes = await validateRpcUrl('http://127.0.0.1:8545', {
      nodeEnv: 'development',
      allowLocalhost: true,
    });
    expect(devRes.isLocalhost).toBe(true);

    await expect(
      validateRpcUrl('http://127.0.0.1:8545', { nodeEnv: 'development', allowLocalhost: false }),
    ).rejects.toThrow(RpcUrlValidationError);
  });

  it('rejects DNS names resolving to private, loopback, or metadata IPs', async () => {
    for (const badIp of ['127.0.0.1', '10.0.0.1', '192.168.1.1', '169.254.169.254', '::1']) {
      await expect(
        validateRpcUrl('https://rebind.evil.example/rpc', {
          nodeEnv: 'development',
          dnsLookup: async () => [{ address: badIp, family: badIp.includes(':') ? 6 : 4 }],
        }),
      ).rejects.toThrow(RpcUrlValidationError);
    }
  });

  it('rejects invalid URLs, unsupported protocols, embedded credentials, and HTTP in production', async () => {
    const invalidInputs = [
      'not-a-url',
      'ftp://rpc.example.com',
      'file:///etc/passwd',
      'ws://rpc.example.com',
      'javascript:alert(1)',
      'https://user:pass@rpc.example.com',
      'https://token@rpc.example.com',
    ];

    for (const input of invalidInputs) {
      await expect(
        validateRpcUrl(input, { nodeEnv: 'development', dnsLookup: publicDns }),
      ).rejects.toThrow(RpcUrlValidationError);
    }

    await expect(
      validateRpcUrl('http://rpc.example.com', { nodeEnv: 'production', dnsLookup: publicDns }),
    ).rejects.toThrow(RpcUrlValidationError);
  });

  it('blocks HTTP 3xx redirects in createSafeRpcFetch to prevent redirect-based SSRF', async () => {
    const server = http.createServer((_req, res) => {
      res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
      res.end();
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;

    try {
      const safeFetch = createSafeRpcFetch({ nodeEnv: 'test', allowLocalhost: true });
      await expect(safeFetch(`http://127.0.0.1:${port}/rpc`, { method: 'POST', body: '{}' })).rejects.toThrow(
        /redirect/i,
      );
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('correctly classifies IPv4 and IPv6 addresses in isBlockedIpAddress', () => {
    expect(isBlockedIpAddress('127.0.0.1', false)).toBe(true);
    expect(isBlockedIpAddress('127.0.0.1', true)).toBe(false);
    expect(isBlockedIpAddress('10.0.0.1', true)).toBe(true);
    expect(isBlockedIpAddress('192.168.1.1', true)).toBe(true);
    expect(isBlockedIpAddress('169.254.169.254', true)).toBe(true);
    expect(isBlockedIpAddress('::1', false)).toBe(true);
    expect(isBlockedIpAddress('::1', true)).toBe(false);
    expect(isBlockedIpAddress('93.184.216.34', false)).toBe(false);
  });
});
