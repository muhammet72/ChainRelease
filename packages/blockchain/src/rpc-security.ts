import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';

export class RpcUrlValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RpcUrlValidationError';
  }
}

export interface DnsLookupResult {
  address: string;
  family: number;
}

export interface RpcUrlValidationOptions {
  nodeEnv?: string;
  allowLocalhost?: boolean;
  dnsLookup?: (hostname: string) => Promise<DnsLookupResult[]>;
}

export interface ValidatedRpcUrl {
  normalizedUrl: string;
  hostname: string;
  resolvedAddresses: string[];
  isLocalhost: boolean;
}

const BLOCKED_HOSTNAMES = new Set([
  'metadata.google.internal',
  'metadata.goog',
  '169.254.169.254',
]);

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map((p) => Number(p));
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

function inIpv4Cidr(ipInt: number, base: string, prefixLen: number): boolean {
  const baseInt = ipv4ToInt(base);
  const mask = prefixLen === 0 ? 0 : (~((1 << (32 - prefixLen)) - 1) >>> 0);
  return (ipInt & mask) === (baseInt & mask);
}

function isLoopbackIpv4(ip: string): boolean {
  if (!net.isIPv4(ip)) return false;
  return inIpv4Cidr(ipv4ToInt(ip), '127.0.0.0', 8);
}

function extractMappedIpv4(ipv6: string): string | null {
  const lower = ipv6.toLowerCase();
  if (!lower.startsWith('::ffff:')) return null;
  const tail = lower.slice(7);
  if (net.isIPv4(tail)) {
    return tail;
  }
  const hexParts = tail.split(':');
  if (hexParts.length === 2) {
    const hi = parseInt(hexParts[0], 16);
    const lo = parseInt(hexParts[1], 16);
    if (!Number.isNaN(hi) && !Number.isNaN(lo) && hi <= 0xffff && lo <= 0xffff) {
      return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    }
  }
  return null;
}

function expandIpv6(ip: string): number[] | null {
  const zoneIdx = ip.indexOf('%');
  const clean = zoneIdx >= 0 ? ip.slice(0, zoneIdx) : ip;
  const halves = clean.split('::');
  if (halves.length > 2) return null;

  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves[1] ? halves[1].split(':').filter(Boolean) : [];

  const expandPart = (part: string): number[] => {
    if (part.includes('.')) {
      const ipInt = ipv4ToInt(part);
      return [(ipInt >>> 16) & 0xffff, ipInt & 0xffff];
    }
    return [parseInt(part, 16)];
  };

  const leftNums = left.flatMap(expandPart);
  const rightNums = right.flatMap(expandPart);
  const missing = 8 - (leftNums.length + rightNums.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (missing < 0) return null;

  const groups = [...leftNums, ...Array<number>(missing).fill(0), ...rightNums];
  if (groups.length !== 8 || groups.some((g) => Number.isNaN(g) || g < 0 || g > 0xffff)) {
    return null;
  }
  return groups;
}

export function isBlockedIpAddress(rawIp: string, allowLoopback = false): boolean {
  const ip = rawIp.replace(/^\[|\]$/g, '').split('%')[0];

  if (net.isIPv4(ip)) {
    const ipInt = ipv4ToInt(ip);
    if (isLoopbackIpv4(ip)) {
      return !allowLoopback;
    }
    if (
      inIpv4Cidr(ipInt, '0.0.0.0', 8) || // Unspecified / current network
      inIpv4Cidr(ipInt, '10.0.0.0', 8) || // RFC1918 Private
      inIpv4Cidr(ipInt, '100.64.0.0', 10) || // CGNAT RFC6598
      inIpv4Cidr(ipInt, '169.254.0.0', 16) || // Link-local & cloud metadata
      inIpv4Cidr(ipInt, '172.16.0.0', 12) || // RFC1918 Private
      inIpv4Cidr(ipInt, '192.0.0.0', 24) || // IETF Protocol Assignments
      inIpv4Cidr(ipInt, '192.0.2.0', 24) || // TEST-NET-1
      inIpv4Cidr(ipInt, '192.168.0.0', 16) || // RFC1918 Private
      inIpv4Cidr(ipInt, '198.18.0.0', 15) || // Benchmarking
      inIpv4Cidr(ipInt, '198.51.100.0', 24) || // TEST-NET-2
      inIpv4Cidr(ipInt, '203.0.113.0', 24) || // TEST-NET-3
      inIpv4Cidr(ipInt, '224.0.0.0', 4) || // Multicast
      inIpv4Cidr(ipInt, '240.0.0.0', 4) // Reserved / Broadcast
    ) {
      return true;
    }
    return false;
  }

  if (net.isIPv6(ip)) {
    const mappedV4 = extractMappedIpv4(ip);
    if (mappedV4) {
      return isBlockedIpAddress(mappedV4, false);
    }

    const groups = expandIpv6(ip);
    if (!groups) return true;

    const isUnspecified = groups.every((g) => g === 0);
    if (isUnspecified) return true;

    const isLoopbackV6 = groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
    if (isLoopbackV6) {
      return !allowLoopback;
    }

    // fc00::/7 (Unique Local Address)
    if ((groups[0] & 0xfe00) === 0xfc00) return true;
    // fe80::/10 (Link-local)
    if ((groups[0] & 0xffc0) === 0xfe80) return true;
    // ff00::/8 (Multicast)
    if ((groups[0] & 0xff00) === 0xff00) return true;
    // 2001:db8::/32 (Documentation)
    if (groups[0] === 0x2001 && groups[1] === 0x0db8) return true;
    // 64:ff9b::/96 (NAT64)
    if (
      groups[0] === 0x0064 &&
      groups[1] === 0xff9b &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0
    ) {
      return true;
    }

    return false;
  }

  return true;
}

async function defaultDnsLookup(hostname: string): Promise<DnsLookupResult[]> {
  return dns.lookup(hostname, { all: true });
}

export async function validateRpcUrl(
  rawUrl: string,
  options: RpcUrlValidationOptions = {},
): Promise<ValidatedRpcUrl> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new RpcUrlValidationError('Invalid RPC URL format');
  }

  if (parsed.username || parsed.password) {
    throw new RpcUrlValidationError('RPC URL must not contain embedded credentials');
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new RpcUrlValidationError(
      `Unsupported RPC URL protocol '${parsed.protocol}'; only HTTPS (or HTTP in dev/test) is allowed`,
    );
  }

  const nodeEnv = options.nodeEnv ?? process.env.NODE_ENV ?? 'development';
  const isProduction = nodeEnv === 'production';

  if (isProduction && parsed.protocol !== 'https:') {
    throw new RpcUrlValidationError('Production RPC URLs must use HTTPS');
  }

  // Localhost exception is strictly forbidden in production regardless of flags
  const allowLoopback = !isProduction && (options.allowLocalhost ?? true);

  const rawHostname = parsed.hostname.toLowerCase();
  const hostname = rawHostname.replace(/^\[|\]$/g, '');
  if (!hostname) {
    throw new RpcUrlValidationError('RPC URL hostname is required');
  }

  if (BLOCKED_HOSTNAMES.has(hostname) || hostname.endsWith('.internal')) {
    throw new RpcUrlValidationError(`Blocked internal/metadata hostname '${hostname}'`);
  }

  if (hostname === 'localhost' || hostname.endsWith('.localhost')) {
    if (!allowLoopback) {
      throw new RpcUrlValidationError('Localhost RPC URLs are not allowed in this environment');
    }
    return {
      normalizedUrl: parsed.toString(),
      hostname,
      resolvedAddresses: ['127.0.0.1'],
      isLocalhost: true,
    };
  }

  if (net.isIP(hostname) !== 0) {
    if (isBlockedIpAddress(hostname, allowLoopback)) {
      throw new RpcUrlValidationError(`RPC URL targets a blocked or private IP address (${hostname})`);
    }
    const isLoopback = isLoopbackIpv4(hostname) || hostname === '::1';
    return {
      normalizedUrl: parsed.toString(),
      hostname,
      resolvedAddresses: [hostname],
      isLocalhost: isLoopback,
    };
  }

  const lookup = options.dnsLookup ?? defaultDnsLookup;
  let records: DnsLookupResult[];
  try {
    records = await lookup(hostname);
  } catch {
    throw new RpcUrlValidationError(`Failed to resolve RPC hostname '${hostname}'`);
  }

  if (!records || records.length === 0) {
    throw new RpcUrlValidationError(`RPC hostname '${hostname}' resolved to no IP addresses`);
  }

  // Never allow a non-localhost domain name to resolve to loopback, private, link-local, or reserved IPs
  for (const record of records) {
    if (isBlockedIpAddress(record.address, false)) {
      throw new RpcUrlValidationError(
        `RPC hostname '${hostname}' resolved to a blocked IP address (${record.address})`,
      );
    }
  }

  return {
    normalizedUrl: parsed.toString(),
    hostname,
    resolvedAddresses: records.map((r) => r.address),
    isLocalhost: false,
  };
}

/**
 * Creates a fetch implementation for viem HTTP transports that:
 * 1. Re-validates the RPC URL and DNS resolution right before connecting.
 * 2. Pins the TCP connection to the validated resolved IP (preventing DNS rebinding / TOCTOU).
 * 3. Rejects HTTP 3xx redirects (preventing redirect-based SSRF).
 */
export function createSafeRpcFetch(options: RpcUrlValidationOptions = {}): typeof fetch {
  return async (
    input: Parameters<typeof fetch>[0],
    init?: Parameters<typeof fetch>[1],
  ): Promise<Response> => {
    const urlStr =
      typeof input === 'string'
        ? input
        : input instanceof URL
          ? input.toString()
          : (input as { url: string }).url;
    const validated = await validateRpcUrl(urlStr, options);
    const parsed = new URL(validated.normalizedUrl);
    const targetIp = validated.resolvedAddresses[0];
    const isHttps = parsed.protocol === 'https:';
    const port = parsed.port ? Number(parsed.port) : isHttps ? 443 : 80;

    const headers: Record<string, string> = {};
    if (init?.headers) {
      const h = new Headers(init.headers);
      h.forEach((value, key) => {
        headers[key] = value;
      });
    }
    headers.host = parsed.host;

    const bodyBuffer =
      init?.body === undefined || init?.body === null
        ? undefined
        : typeof init.body === 'string'
          ? Buffer.from(init.body)
          : init.body instanceof Uint8Array
            ? Buffer.from(init.body)
            : Buffer.from(String(init.body));

    return new Promise<Response>((resolve, reject) => {
      const transport = isHttps ? https : http;
      const req = transport.request(
        {
          host: targetIp,
          port,
          path: `${parsed.pathname}${parsed.search}`,
          method: init?.method ?? 'GET',
          headers,
          ...(isHttps ? { servername: parsed.hostname } : {}),
        },
        (res) => {
          const status = res.statusCode ?? 500;
          if (status >= 300 && status < 400) {
            res.resume();
            reject(new RpcUrlValidationError(`RPC endpoint attempted HTTP redirect (${status}), which is blocked`));
            return;
          }

          const chunks: Buffer[] = [];
          res.on('data', (chunk: Buffer) => chunks.push(chunk));
          res.on('end', () => {
            const responseHeaders = new Headers();
            for (const [k, v] of Object.entries(res.headers)) {
              if (Array.isArray(v)) {
                v.forEach((item) => responseHeaders.append(k, item));
              } else if (typeof v === 'string') {
                responseHeaders.set(k, v);
              }
            }
            resolve(
              new Response(Buffer.concat(chunks), {
                status,
                statusText: res.statusMessage ?? '',
                headers: responseHeaders,
              }),
            );
          });
        },
      );

      req.on('error', reject);
      if (init?.signal) {
        if (init.signal.aborted) {
          req.destroy(new Error('Request aborted'));
          return;
        }
        init.signal.addEventListener('abort', () => req.destroy(new Error('Request aborted')), {
          once: true,
        });
      }

      if (bodyBuffer) {
        req.write(bodyBuffer);
      }
      req.end();
    });
  };
}
