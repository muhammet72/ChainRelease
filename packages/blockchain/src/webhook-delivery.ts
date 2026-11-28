import crypto from 'node:crypto';
import { createSafeRpcFetch, validateRpcUrl, type RpcUrlValidationOptions } from './rpc-security';

export const DEFAULT_MAX_WEBHOOK_PAYLOAD_BYTES = 65_536; // 64 KB
const MAX_RESPONSE_SNIPPET_CHARS = 512;

export interface WebhookNotificationPayload {
  event: string;
  organizationId: string;
  severity: string;
  title: string;
  message: string;
  resourceType?: string | null;
  resourceId?: string | null;
  timestamp: string;
}

export interface DeliverIntegrationOptions {
  type: 'webhook' | 'slack';
  targetUrl: string;
  secret?: string;
  deliveryId?: string;
  payload: WebhookNotificationPayload;
  timeoutMs?: number;
  maxAttempts?: number;
  retryDelayMs?: number;
  maxPayloadBytes?: number;
  validationOptions?: RpcUrlValidationOptions;
}

export interface DeliveryResult {
  delivered: boolean;
  deliveryId: string;
  attempts: number;
  statusCode?: number;
  responseSnippet?: string;
  durationMs: number;
  error?: string;
}

export function signWebhookPayload(payloadJson: string, secret: string): string {
  const digest = crypto.createHmac('sha256', secret).update(payloadJson, 'utf8').digest('hex');
  return `sha256=${digest}`;
}

export function verifyWebhookSignature(
  payloadJson: string,
  secret: string,
  signatureHeader: string,
): boolean {
  if (!secret || !signatureHeader || !signatureHeader.startsWith('sha256=')) return false;
  const expected = signWebhookPayload(payloadJson, secret);
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(signatureHeader, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

async function readSafeResponseSnippet(response: Response): Promise<string | undefined> {
  try {
    const raw = await response.text();
    if (!raw) return undefined;
    const cleaned = raw.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '').trim();
    return cleaned.length > MAX_RESPONSE_SNIPPET_CHARS
      ? `${cleaned.slice(0, MAX_RESPONSE_SNIPPET_CHARS)}...`
      : cleaned;
  } catch {
    return undefined;
  }
}

export async function deliverExternalNotification(
  options: DeliverIntegrationOptions,
): Promise<DeliveryResult> {
  const startedAt = Date.now();
  const deliveryId = options.deliveryId ?? crypto.randomUUID();
  const maxPayloadBytes = Math.max(256, options.maxPayloadBytes ?? DEFAULT_MAX_WEBHOOK_PAYLOAD_BYTES);

  await validateRpcUrl(options.targetUrl, options.validationOptions);

  const bodyObj =
    options.type === 'slack'
      ? {
          text: `*[${options.payload.severity.toUpperCase()}]* ${options.payload.title}\n${options.payload.message}`,
        }
      : options.payload;
  const bodyJson = JSON.stringify(bodyObj);
  const payloadBytes = Buffer.byteLength(bodyJson, 'utf8');

  if (payloadBytes > maxPayloadBytes) {
    return {
      delivered: false,
      deliveryId,
      attempts: 0,
      durationMs: Date.now() - startedAt,
      error: `Payload size ${payloadBytes} bytes exceeds maximum allowed limit of ${maxPayloadBytes} bytes`,
    };
  }

  const safeFetch = createSafeRpcFetch(options.validationOptions);
  const maxAttempts = Math.max(1, options.maxAttempts ?? 3);
  const timeoutMs = Math.max(200, options.timeoutMs ?? 5000);
  const retryDelayMs = Math.max(50, options.retryDelayMs ?? 200);

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-ChainRelease-Event': options.payload.event,
    'X-ChainRelease-Delivery-Id': deliveryId,
    'X-ChainRelease-Timestamp': options.payload.timestamp,
  };
  if (options.type === 'webhook' && options.secret) {
    headers['X-ChainRelease-Signature'] = signWebhookPayload(bodyJson, options.secret);
  }

  let lastStatus: number | undefined;
  let lastSnippet: string | undefined;
  let lastError: string | undefined;

  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await safeFetch(options.targetUrl, {
        method: 'POST',
        headers,
        body: bodyJson,
        signal: controller.signal,
      });
      clearTimeout(timer);
      lastStatus = response.status;
      lastSnippet = await readSafeResponseSnippet(response);

      if (response.ok) {
        return {
          delivered: true,
          deliveryId,
          attempts: attempt,
          statusCode: response.status,
          responseSnippet: lastSnippet,
          durationMs: Date.now() - startedAt,
        };
      }

      lastError = lastSnippet ? `HTTP ${response.status}: ${lastSnippet}` : `HTTP ${response.status}`;
      // Do not retry 4xx client errors other than 429
      if (response.status >= 400 && response.status < 500 && response.status !== 429) {
        return {
          delivered: false,
          deliveryId,
          attempts: attempt,
          statusCode: response.status,
          responseSnippet: lastSnippet,
          durationMs: Date.now() - startedAt,
          error: lastError,
        };
      }
    } catch (err) {
      clearTimeout(timer);
      lastError =
        controller.signal.aborted || (err instanceof Error && err.name === 'AbortError')
          ? `Request timed out after ${timeoutMs}ms`
          : err instanceof Error
            ? err.message
            : 'Outbound webhook delivery failed';
    }

    if (attempt < maxAttempts) {
      await new Promise((resolve) => setTimeout(resolve, retryDelayMs * attempt));
    }
  }

  return {
    delivered: false,
    deliveryId,
    attempts: maxAttempts,
    statusCode: lastStatus,
    responseSnippet: lastSnippet,
    durationMs: Date.now() - startedAt,
    error: lastError ?? 'Delivery failed',
  };
}
