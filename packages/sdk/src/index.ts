import type { ApiResponse } from '@chainrelease/shared';

export interface ChainReleaseClientOptions {
  baseUrl: string;
  apiKey?: string;
  accessToken?: string;
  timeoutMs?: number;
}

export class ChainReleaseApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
    public readonly details?: unknown,
    public readonly retryAfterSeconds?: number,
  ) {
    super(`ChainRelease API error (${status}): ${message}`);
    this.name = 'ChainReleaseApiError';
  }
}

export class ChainReleaseClient {
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private apiKey?: string;
  private accessToken?: string;

  constructor(options: ChainReleaseClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, '');
    this.timeoutMs = Math.max(1000, options.timeoutMs ?? 30_000);
    this.apiKey = options.apiKey;
    this.accessToken = options.accessToken;
  }

  setAccessToken(token: string): void {
    this.accessToken = token;
  }

  setApiKey(apiKey: string): void {
    this.apiKey = apiKey;
  }

  async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };
    if (this.accessToken) {
      headers.Authorization = `Bearer ${this.accessToken}`;
    }
    if (this.apiKey) {
      headers['X-API-Key'] = this.apiKey;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    let res: Response;
    try {
      res = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });
    } catch (err) {
      clearTimeout(timer);
      const msg =
        controller.signal.aborted
          ? `Request timed out after ${this.timeoutMs}ms`
          : err instanceof Error
            ? err.message
            : 'Network request failed';
      throw new ChainReleaseApiError(0, 'NETWORK_ERROR', msg);
    }
    clearTimeout(timer);

    const retryAfterHeader = res.headers.get('retry-after');
    const retryAfterSeconds = retryAfterHeader ? Number(retryAfterHeader) : undefined;

    let json: ApiResponse<T> | null = null;
    let rawText = '';
    try {
      rawText = await res.text();
      json = rawText ? (JSON.parse(rawText) as ApiResponse<T>) : null;
    } catch {
      json = null;
    }

    if (!res.ok || !json || !json.success) {
      const code = json && !json.success ? json.error.code : `HTTP_${res.status}`;
      const msg =
        json && !json.success
          ? json.error.message
          : rawText.trim().slice(0, 200) || `HTTP ${res.status}`;
      const details = json && !json.success ? json.error.details : undefined;
      throw new ChainReleaseApiError(
        res.status,
        code,
        msg,
        details,
        Number.isFinite(retryAfterSeconds) ? retryAfterSeconds : undefined,
      );
    }

    return json.data;
  }

  // Health & Chains
  health() {
    return this.request<Record<string, unknown>>('GET', '/health');
  }

  listChains() {
    return this.request<Array<Record<string, unknown>>>('GET', '/chains');
  }

  // Projects
  listProjects(orgId: string) {
    return this.request<Array<Record<string, unknown>>>('GET', `/organizations/${orgId}/projects`);
  }

  createProject(
    orgId: string,
    payload: { name: string; description?: string; repoUrl?: string; defaultChainId?: number },
  ) {
    return this.request<Record<string, unknown>>('POST', `/organizations/${orgId}/projects`, payload);
  }

  updateProject(
    orgId: string,
    projectId: string,
    payload: { name?: string; description?: string; repoUrl?: string; defaultChainId?: number },
  ) {
    return this.request<Record<string, unknown>>(
      'PATCH',
      `/organizations/${orgId}/projects/${projectId}`,
      payload,
    );
  }

  deleteProject(orgId: string, projectId: string) {
    return this.request<{ deleted: boolean }>(
      'DELETE',
      `/organizations/${orgId}/projects/${projectId}`,
    );
  }

  // Contracts & Verification
  listContracts(orgId: string, filters?: { projectId?: string; chainId?: number }) {
    const qs = new URLSearchParams();
    if (filters?.projectId) qs.set('projectId', filters.projectId);
    if (filters?.chainId) qs.set('chainId', String(filters.chainId));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request<Array<Record<string, unknown>>>(
      'GET',
      `/organizations/${orgId}/contracts${suffix}`,
    );
  }

  getContract(orgId: string, contractId: string) {
    return this.request<Record<string, unknown>>(
      'GET',
      `/organizations/${orgId}/contracts/${contractId}`,
    );
  }

  registerContract(
    orgId: string,
    payload: {
      projectId: string;
      chainId: number;
      name: string;
      address: string;
      version: string;
      sourceCode?: string;
      files?: Record<string, string>;
      entryFile?: string;
      projectZipBase64?: string;
      compilerVersion?: string;
      implementationAddress?: string;
      gitCommitHash?: string;
    },
  ) {
    return this.request<Record<string, unknown>>('POST', `/organizations/${orgId}/contracts`, payload);
  }

  addContractVersion(
    orgId: string,
    contractId: string,
    payload: {
      version: string;
      sourceCode?: string;
      files?: Record<string, string>;
      entryFile?: string;
      projectZipBase64?: string;
      compilerVersion?: string;
      implementationAddress?: string;
      gitCommitHash?: string;
    },
  ) {
    return this.request<Record<string, unknown>>(
      'POST',
      `/organizations/${orgId}/contracts/${contractId}/versions`,
      payload,
    );
  }

  verifyContract(
    orgId: string,
    contractId: string,
    payload: {
      versionId?: string;
      deployedBytecode?: string;
      deploymentTxHash?: string;
      constructorArgsHex?: string;
      useRpc?: boolean;
      checkSourcify?: boolean;
      explorerApiUrl?: string;
    },
  ) {
    return this.request<Record<string, unknown>>(
      'POST',
      `/organizations/${orgId}/contracts/${contractId}/verify`,
      payload,
    );
  }

  validateProxyUpgrade(
    orgId: string,
    contractId: string,
    payload: {
      baselineVersionId?: string;
      targetVersionId?: string;
      useRpc?: boolean;
      proxyAddress?: string;
    } = {},
  ) {
    return this.request<Record<string, unknown>>(
      'POST',
      `/organizations/${orgId}/contracts/${contractId}/verify/proxy-upgrade`,
      payload,
    );
  }

  listUpgradeHistory(orgId: string, contractId: string) {
    return this.request<Array<Record<string, unknown>>>(
      'GET',
      `/organizations/${orgId}/contracts/${contractId}/verify/upgrade-history`,
    );
  }

  // Security Scans & Findings
  triggerSecurityScan(
    orgId: string,
    contractId: string,
    contractVersionId?: string,
    options?: { protocolCategory?: string },
  ) {
    return this.request<Record<string, unknown>>(
      'POST',
      `/organizations/${orgId}/contracts/${contractId}/scans`,
      {
        contractVersionId,
        ...(options?.protocolCategory ? { protocolCategory: options.protocolCategory } : {}),
      },
    );
  }

  listScans(orgId: string) {
    return this.request<Array<Record<string, unknown>>>('GET', `/organizations/${orgId}/scans`);
  }

  getScan(orgId: string, scanId: string) {
    return this.request<Record<string, unknown>>('GET', `/organizations/${orgId}/scans/${scanId}`);
  }

  async waitForScan(
    orgId: string,
    scanId: string,
    options?: { pollIntervalMs?: number; timeoutMs?: number },
  ): Promise<Record<string, unknown>> {
    const interval = Math.max(100, options?.pollIntervalMs ?? 500);
    const timeout = Math.max(1000, options?.timeoutMs ?? 60_000);
    const start = Date.now();
    while (Date.now() - start < timeout) {
      const scan = await this.getScan(orgId, scanId);
      if (scan.status === 'completed' || scan.status === 'failed') {
        return scan;
      }
      await new Promise((r) => setTimeout(r, interval));
    }
    throw new ChainReleaseApiError(408, 'SCAN_TIMEOUT', `Timed out waiting for scan ${scanId}`);
  }

  // Releases & On-Chain Attestation
  listReleases(orgId: string) {
    return this.request<Array<Record<string, unknown>>>('GET', `/organizations/${orgId}/releases`);
  }

  getRelease(orgId: string, releaseId: string) {
    return this.request<Record<string, unknown>>(
      'GET',
      `/organizations/${orgId}/releases/${releaseId}`,
    );
  }

  createRelease(
    orgId: string,
    payload: {
      contractId: string;
      contractVersionId: string;
      previousReleaseId?: string;
      version: string;
      requiredApprovals?: number;
      notes?: string;
    },
  ) {
    return this.request<Record<string, unknown>>('POST', `/organizations/${orgId}/releases`, payload);
  }

  submitRelease(orgId: string, releaseId: string) {
    return this.request<Record<string, unknown>>(
      'POST',
      `/organizations/${orgId}/releases/${releaseId}/submit`,
      {},
    );
  }

  approveRelease(
    orgId: string,
    releaseId: string,
    payload: { decision: 'approved' | 'rejected'; comment?: string },
  ) {
    return this.request<Record<string, unknown>>(
      'POST',
      `/organizations/${orgId}/releases/${releaseId}/approve`,
      payload,
    );
  }

  revokeRelease(orgId: string, releaseId: string, payload: { reason: string }) {
    return this.request<Record<string, unknown>>(
      'POST',
      `/organizations/${orgId}/releases/${releaseId}/revoke`,
      payload,
    );
  }

  getReleaseHistory(orgId: string, releaseId: string) {
    return this.request<Record<string, unknown>>(
      'GET',
      `/organizations/${orgId}/releases/${releaseId}/history`,
    );
  }

  getReleaseReport(orgId: string, releaseId: string) {
    return this.request<{ release: Record<string, unknown>; markdown: string }>(
      'GET',
      `/organizations/${orgId}/releases/${releaseId}/report`,
    );
  }

  registerReleaseOnchain(
    orgId: string,
    releaseId: string,
    payload: { registryAddress?: string; rpcUrl?: string; simulateLocalIfUnavailable?: boolean } = {},
  ) {
    return this.request<Record<string, unknown>>(
      'POST',
      `/organizations/${orgId}/releases/${releaseId}/register-onchain`,
      payload,
    );
  }

  revokeReleaseOnchain(
    orgId: string,
    releaseId: string,
    payload: { reason: string; registryAddress?: string; rpcUrl?: string },
  ) {
    return this.request<Record<string, unknown>>(
      'POST',
      `/organizations/${orgId}/releases/${releaseId}/revoke-onchain`,
      payload,
    );
  }

  verifyOnchain(orgId: string, releaseId: string) {
    return this.request<Record<string, unknown>>(
      'GET',
      `/organizations/${orgId}/releases/${releaseId}/verify-onchain`,
    );
  }

  // Monitoring
  listMonitoringRules(orgId: string) {
    return this.request<Array<Record<string, unknown>>>(
      'GET',
      `/organizations/${orgId}/monitoring/rules`,
    );
  }

  createMonitoringRule(
    orgId: string,
    payload: {
      contractId: string;
      ruleType:
        | 'proxy_upgrade'
        | 'ownership_transfer'
        | 'role_change'
        | 'privileged_tx'
        | 'failed_tx'
        | 'contract_event';
      name: string;
      isEnabled?: boolean;
      config?: Record<string, unknown>;
    },
  ) {
    return this.request<Record<string, unknown>>(
      'POST',
      `/organizations/${orgId}/monitoring/rules`,
      payload,
    );
  }

  setMonitoringRuleEnabled(orgId: string, ruleId: string, isEnabled: boolean) {
    return this.request<Record<string, unknown>>(
      'PATCH',
      `/organizations/${orgId}/monitoring/rules/${ruleId}`,
      { isEnabled },
    );
  }

  pollMonitoring(
    orgId: string,
    payload: {
      contractId?: string;
      maxBlockRange?: number;
      reorgLookbackBlocks?: number;
      confirmations?: number;
      customEventSignatures?: string[];
    } = {},
  ) {
    return this.request<Record<string, unknown>>(
      'POST',
      `/organizations/${orgId}/monitoring/poll`,
      payload,
    );
  }

  listMonitoringEvents(orgId: string) {
    return this.request<Array<Record<string, unknown>>>(
      'GET',
      `/organizations/${orgId}/monitoring/events`,
    );
  }

  listMonitoringAlerts(orgId: string) {
    return this.request<Array<Record<string, unknown>>>(
      'GET',
      `/organizations/${orgId}/monitoring/alerts`,
    );
  }

  getMonitoringHistory(orgId: string) {
    return this.request<Record<string, unknown>>(
      'GET',
      `/organizations/${orgId}/monitoring/history`,
    );
  }

  // CI/CD Security Gates & Integrations
  evaluateCiGate(
    orgId: string,
    payload: {
      scanId?: string;
      contractId?: string;
      failOnSeverity?: 'critical' | 'high' | 'medium' | 'low';
      maxCritical?: number;
      maxHigh?: number;
      maxMedium?: number;
      failOnScanError?: boolean;
    },
  ) {
    return this.request<{
      passed: boolean;
      exitCode: number;
      scanId: string;
      scanStatus: string;
      summary: Record<string, number>;
      violations: string[];
    }>('POST', `/organizations/${orgId}/integrations/ci-gate`, payload);
  }

  getGithubWorkflow(
    orgId: string,
    options?: { projectId?: string; failOnSeverity?: 'critical' | 'high' | 'medium' | 'low' },
  ) {
    const qs = new URLSearchParams();
    if (options?.projectId) qs.set('projectId', options.projectId);
    if (options?.failOnSeverity) qs.set('failOnSeverity', options.failOnSeverity);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request<{ filename: string; yaml: string }>(
      'GET',
      `/organizations/${orgId}/integrations/github-workflow${suffix}`,
    );
  }

  listDeliveries(orgId: string, integrationId?: string) {
    const suffix = integrationId ? `?integrationId=${encodeURIComponent(integrationId)}` : '';
    return this.request<Array<Record<string, unknown>>>(
      'GET',
      `/organizations/${orgId}/integrations/deliveries${suffix}`,
    );
  }
}

export * from './cli';
