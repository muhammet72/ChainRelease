import { fork } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import solc from 'solc';
import { keccak256 } from 'viem';
import type { StorageLayout } from '@chainrelease/shared';
import {
  buildTrustedCompilerDownloadUrl,
  compareSemver,
  CompilerDownloadError,
  CompilerIntegrityError,
  getCompilerRelease,
  getKnownCompilerBugs,
  normalizeCompilerVersion,
  UnsupportedCompilerVersionError,
  validateCompilerDownloadUrl,
  type CompilerBugInfo,
  type CompilerReleaseEntry,
} from './compiler-catalogue';
import {
  extractPrivilegedRoles,
  stripCborMetadata,
  type CompiledContractResult,
  type CompilerDiagnostic,
} from './compiler';
import { canonicalJson, keccak256HexBytes, keccak256Text } from './hash';
import {
  planCompilationUnits,
  resolveCompilerVersionForSources,
  type PragmaDirective,
} from './pragma-resolver';

export interface CompilerMetadataSettings {
  bytecodeHash?: 'ipfs' | 'bzzr1' | 'none';
  useLiteralContent?: boolean;
  appendCBOR?: boolean;
}

export interface CompilerConfig {
  optimizer?: {
    enabled?: boolean;
    runs?: number;
  };
  viaIR?: boolean;
  evmVersion?: string;
  metadata?: CompilerMetadataSettings;
  libraries?: Record<string, Record<string, string>>;
  remappings?: string[];
}

export interface CompilerIntegrityInfo {
  version: string;
  longVersion: string;
  commit: string;
  path: string;
  sha256: string;
  keccak256: string;
  source: 'bundled' | 'cache' | 'downloaded';
  verified: boolean;
  binaryPath: string | null;
}

export interface CompilerSourceMappings {
  creationSourceMap: string | null;
  runtimeSourceMap: string | null;
}

export interface ManagedCompileRequest {
  sourceCode: string;
  fileName?: string;
  targetContractName?: string;
  compilerVersion?: string;
  additionalSources?: Record<string, string>;
  compilerConfig?: CompilerConfig;
  timeoutMs?: number;
  memoryLimitMb?: number;
}

export interface ImmutableReferenceSlice {
  start: number;
  length: number;
}

export type ImmutableReferencesMap = Record<string, ImmutableReferenceSlice[]>;

export interface ManagedCompiledResult extends CompiledContractResult {
  metadata: Record<string, unknown> | null;
  rawMetadata: string | null;
  sourceMappings: CompilerSourceMappings;
  immutableReferences: ImmutableReferencesMap;
  linkReferences: Record<string, Record<string, ImmutableReferenceSlice[]>>;
  compilerCommit: string;
  compilerIntegrity: CompilerIntegrityInfo;
  knownCompilerBugs: CompilerBugInfo[];
  detectedPragmas: PragmaDirective[];
}

export interface MultiUnitCompileResult {
  units: Array<{
    compilerVersion: string;
    files: string[];
    result: ManagedCompiledResult;
  }>;
}

export interface CompilerManagerOptions {
  cacheDir?: string;
  timeoutMs?: number;
  memoryLimitMb?: number;
  allowDownload?: boolean;
  downloadTimeoutMs?: number;
  fetchFn?: typeof fetch;
  forceRemoteForBundled?: boolean;
}

export class CompilerExecutionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CompilerExecutionError';
  }
}

function getBundledSolcVersion(): string {
  const raw = solc.version?.() ?? '0.8.24';
  const match = raw.match(/(\d+\.\d+\.\d+)/);
  return match ? match[1] : '0.8.24';
}

function computeSha256Hex(buf: Buffer): string {
  return `0x${crypto.createHash('sha256').update(buf).digest('hex')}`;
}

function computeKeccak256Hex(buf: Buffer): string {
  return keccak256(new Uint8Array(buf)).toLowerCase();
}

function resolveWorkerRunnerPath(): string {
  const sibling = path.resolve(__dirname, 'compiler-worker-runner.cjs');
  if (fs.existsSync(sibling)) return sibling;
  const srcFallback = path.resolve(__dirname, '../src/compiler-worker-runner.cjs');
  if (fs.existsSync(srcFallback)) return srcFallback;
  throw new CompilerExecutionError(
    `Isolated compiler runner script not found at '${sibling}' or '${srcFallback}'`,
  );
}

/**
 * Builds Standard JSON compiler settings tailored to the exact Solidity version,
 * preserving all requested optimizer, viaIR, evmVersion, metadata, libraries, and remappings.
 */
export function buildStandardJsonSettings(
  resolvedVersion: string,
  config: CompilerConfig = {},
): Record<string, unknown> {
  const optimizerEnabled = config.optimizer?.enabled ?? true;
  const optimizerRuns = config.optimizer?.runs ?? 200;

  if (config.viaIR === true && compareSemver(resolvedVersion, '0.8.13') < 0) {
    throw new UnsupportedCompilerVersionError(
      `Compiler option 'viaIR: true' requires Solidity >= 0.8.13 (selected '${resolvedVersion}')`,
    );
  }

  const supportsStorageLayout = compareSemver(resolvedVersion, '0.5.13') >= 0;
  const supportsImmutableRefs = compareSemver(resolvedVersion, '0.6.5') >= 0;
  const supportsMetadataOutput = compareSemver(resolvedVersion, '0.4.7') >= 0;
  const supportsMetadataSettings = compareSemver(resolvedVersion, '0.6.0') >= 0;
  const supportsEvmVersion = compareSemver(resolvedVersion, '0.4.21') >= 0;
  const supportsLegacyAstOnly = compareSemver(resolvedVersion, '0.4.12') < 0;

  const contractOutputs = [
    'abi',
    'evm.bytecode.object',
    'evm.bytecode.sourceMap',
    'evm.bytecode.linkReferences',
    'evm.deployedBytecode.object',
    'evm.deployedBytecode.sourceMap',
    'evm.deployedBytecode.linkReferences',
  ];
  if (supportsImmutableRefs) {
    contractOutputs.push('evm.deployedBytecode.immutableReferences');
  }
  if (supportsStorageLayout) {
    contractOutputs.push('storageLayout');
  }
  if (supportsMetadataOutput) {
    contractOutputs.push('metadata');
  }

  const settings: Record<string, unknown> = {
    optimizer: {
      enabled: optimizerEnabled,
      runs: optimizerRuns,
    },
    outputSelection: {
      '*': {
        '*': contractOutputs,
        '': [supportsLegacyAstOnly ? 'legacyAST' : 'ast'],
      },
    },
  };

  if (config.viaIR !== undefined && compareSemver(resolvedVersion, '0.8.13') >= 0) {
    settings.viaIR = config.viaIR;
  }

  if (config.evmVersion) {
    if (!supportsEvmVersion) {
      throw new UnsupportedCompilerVersionError(
        `Compiler option 'evmVersion' requires Solidity >= 0.4.21 (selected '${resolvedVersion}')`,
      );
    }
    settings.evmVersion = config.evmVersion;
  }

  if (config.metadata && Object.keys(config.metadata).length > 0) {
    if (supportsMetadataSettings) {
      settings.metadata = { ...config.metadata };
    } else if (config.metadata.useLiteralContent !== undefined) {
      settings.metadata = { useLiteralContent: config.metadata.useLiteralContent };
    }
  }

  if (config.libraries && Object.keys(config.libraries).length > 0) {
    settings.libraries = config.libraries;
  }

  if (config.remappings && config.remappings.length > 0) {
    settings.remappings = [...config.remappings];
  }

  return settings;
}

export class CompilerManager {
  private readonly cacheDir: string;
  private readonly defaultTimeoutMs: number;
  private readonly defaultMemoryLimitMb: number;
  private readonly allowDownload: boolean;
  private readonly downloadTimeoutMs: number;
  private readonly fetchFn: typeof fetch;
  private readonly forceRemoteForBundled: boolean;

  constructor(options: CompilerManagerOptions = {}) {
    this.cacheDir =
      options.cacheDir ??
      process.env.SOLC_CACHE_DIR ??
      path.join(os.homedir(), '.cache', 'chainrelease', 'solc');
    this.defaultTimeoutMs = options.timeoutMs ?? 30_000;
    this.defaultMemoryLimitMb = options.memoryLimitMb ?? 512;
    this.allowDownload = options.allowDownload ?? true;
    this.downloadTimeoutMs = options.downloadTimeoutMs ?? 30_000;
    this.fetchFn = options.fetchFn ?? fetch;
    this.forceRemoteForBundled = options.forceRemoteForBundled ?? false;
  }

  getCacheDir(): string {
    return this.cacheDir;
  }

  /**
   * Verifies a binary buffer against official Solidity catalogue SHA-256 and Keccak-256 checksums.
   */
  verifyBinaryIntegrity(buffer: Buffer, release: CompilerReleaseEntry): void {
    if (!buffer || buffer.length < 1024) {
      throw new CompilerIntegrityError(
        `Invalid compiler binary for Solidity ${release.version}: file is empty or truncated (${buffer?.length ?? 0} bytes)`,
      );
    }

    const actualSha256 = computeSha256Hex(buffer).toLowerCase();
    const expectedSha256 = release.sha256.toLowerCase();
    if (actualSha256 !== expectedSha256) {
      throw new CompilerIntegrityError(
        `SHA-256 checksum mismatch for Solidity ${release.version} (${release.path}): expected ${expectedSha256}, got ${actualSha256}`,
      );
    }

    if (release.keccak256) {
      const actualKeccak = computeKeccak256Hex(buffer);
      const expectedKeccak = release.keccak256.toLowerCase();
      if (actualKeccak !== expectedKeccak) {
        throw new CompilerIntegrityError(
          `Keccak-256 checksum mismatch for Solidity ${release.version} (${release.path}): expected ${expectedKeccak}, got ${actualKeccak}`,
        );
      }
    }
  }

  /**
   * Ensures a verified Solidity compiler binary is available locally (bundled, cached, or
   * securely downloaded from binaries.soliditylang.org with checksum verification).
   */
  async ensureCompilerBinary(
    rawVersion: string,
    customDownloadUrl?: string,
  ): Promise<CompilerIntegrityInfo> {
    if (customDownloadUrl) {
      // Explicitly validate and reject any arbitrary download URL
      validateCompilerDownloadUrl(customDownloadUrl);
    }

    const normalized = normalizeCompilerVersion(rawVersion);
    const release = getCompilerRelease(normalized);
    if (!release) {
      throw new UnsupportedCompilerVersionError(
        `Solidity compiler version '${rawVersion}' is not in the verified official release catalogue (>= 0.4.0)`,
      );
    }

    const bundledVersion = getBundledSolcVersion();
    if (!this.forceRemoteForBundled && normalized === bundledVersion) {
      return {
        version: release.version,
        longVersion: release.longVersion,
        commit: release.commit,
        path: release.path,
        sha256: release.sha256,
        keccak256: release.keccak256,
        source: 'bundled',
        verified: true,
        binaryPath: null,
      };
    }

    fs.mkdirSync(this.cacheDir, { recursive: true });
    const cachedPath = path.join(this.cacheDir, release.path);

    if (fs.existsSync(cachedPath)) {
      const existingBytes = fs.readFileSync(cachedPath);
      this.verifyBinaryIntegrity(existingBytes, release);
      return {
        version: release.version,
        longVersion: release.longVersion,
        commit: release.commit,
        path: release.path,
        sha256: release.sha256,
        keccak256: release.keccak256,
        source: 'cache',
        verified: true,
        binaryPath: cachedPath,
      };
    }

    if (!this.allowDownload) {
      throw new CompilerDownloadError(
        `Solidity compiler ${release.version} is not cached locally and remote downloads are disabled`,
      );
    }

    const downloadUrl = buildTrustedCompilerDownloadUrl(release);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.downloadTimeoutMs);

    let buffer: Buffer;
    try {
      const response = await this.fetchFn(downloadUrl, {
        method: 'GET',
        redirect: 'error',
        signal: controller.signal,
      });
      if (!response.ok) {
        throw new CompilerDownloadError(
          `Failed to download Solidity ${release.version} from ${downloadUrl}: HTTP ${response.status}`,
        );
      }
      const arrayBuf = await response.arrayBuffer();
      buffer = Buffer.from(arrayBuf);
    } catch (err) {
      if (err instanceof CompilerDownloadError) throw err;
      throw new CompilerDownloadError(
        `Failed to download Solidity ${release.version} from ${downloadUrl}: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      clearTimeout(timer);
    }

    // Verify integrity strictly BEFORE caching or executing
    this.verifyBinaryIntegrity(buffer, release);

    const tmpPath = `${cachedPath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, buffer, { mode: 0o644 });
    fs.renameSync(tmpPath, cachedPath);

    return {
      version: release.version,
      longVersion: release.longVersion,
      commit: release.commit,
      path: release.path,
      sha256: release.sha256,
      keccak256: release.keccak256,
      source: 'downloaded',
      verified: true,
      binaryPath: cachedPath,
    };
  }

  /**
   * Executes Solidity compilation in an isolated child process with memory and timeout limits.
   */
  private async runIsolatedCompiler(params: {
    integrity: CompilerIntegrityInfo;
    standardInputJson: string;
    additionalSources: Record<string, string>;
    timeoutMs: number;
    memoryLimitMb: number;
  }): Promise<{ rawOutput: string; versionString: string }> {
    const runnerPath = resolveWorkerRunnerPath();

    return new Promise((resolve, reject) => {
      const child = fork(runnerPath, [], {
        execArgv: [`--max-old-space-size=${params.memoryLimitMb}`],
        env: {
          PATH: process.env.PATH ?? '',
          NODE_ENV: 'production',
        },
        stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
      });

      let settled = false;
      let stderrOutput = '';

      child.stderr?.on('data', (chunk: Buffer) => {
        stderrOutput += chunk.toString('utf8');
      });

      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          child.kill('SIGKILL');
          reject(
            new CompilerExecutionError(
              `Isolated Solidity ${params.integrity.version} compilation exceeded timeout of ${params.timeoutMs}ms`,
            ),
          );
        }
      }, params.timeoutMs);

      child.on('message', (msg: { ok?: boolean; rawOutput?: string; versionString?: string; error?: string }) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (msg && msg.ok && typeof msg.rawOutput === 'string') {
          resolve({
            rawOutput: msg.rawOutput,
            versionString: msg.versionString ?? params.integrity.longVersion,
          });
        } else {
          reject(
            new CompilerExecutionError(
              msg?.error || `Isolated compiler failed for Solidity ${params.integrity.version}`,
            ),
          );
        }
      });

      child.on('error', (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(new CompilerExecutionError(`Compiler worker spawn error: ${err.message}`));
      });

      child.on('exit', (code, signal) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(
          new CompilerExecutionError(
            `Isolated compiler process exited unexpectedly (code=${code}, signal=${signal})${stderrOutput ? `: ${stderrOutput.trim().slice(0, 300)}` : ''}`,
          ),
        );
      });

      child.send({
        useBundledSolc: params.integrity.source === 'bundled',
        binaryPath: params.integrity.binaryPath,
        standardInputJson: params.standardInputJson,
        additionalSources: params.additionalSources,
      });
    });
  }

  /**
   * Resolves pragma/version, verifies compiler integrity, runs isolated compilation,
   * and returns full compilation outputs + known compiler bugs.
   */
  async compile(request: ManagedCompileRequest): Promise<ManagedCompiledResult> {
    const fileName = request.fileName ?? 'Contract.sol';
    const additionalSources = request.additionalSources ?? {};
    const normalizedAdditional: Record<string, string> = {};
    const allSources: Record<string, string> = {
      [fileName]: request.sourceCode,
    };

    for (const [extraPath, extraContent] of Object.entries(additionalSources)) {
      if (extraPath.includes('\0') || extraPath.includes('..') || path.isAbsolute(extraPath)) {
        throw new Error(`Unsafe additional source path '${extraPath}'`);
      }
      const cleanKey = extraPath.replace(/^\.\//, '');
      normalizedAdditional[cleanKey] = extraContent;
      allSources[cleanKey] = extraContent;
    }

    const resolution = resolveCompilerVersionForSources(allSources, {
      explicitVersion: request.compilerVersion,
      preferVersion: this.forceRemoteForBundled ? undefined : getBundledSolcVersion(),
    });
    const resolvedVersion = resolution.resolvedVersion;
    const integrity = await this.ensureCompilerBinary(resolvedVersion);
    const compilerSettings = buildStandardJsonSettings(resolvedVersion, request.compilerConfig);

    const standardSources: Record<string, { content: string }> = {};
    for (const [key, content] of Object.entries(allSources)) {
      standardSources[key] = { content };
    }

    const standardInput = {
      language: 'Solidity',
      sources: standardSources,
      settings: compilerSettings,
    };

    const { rawOutput, versionString } = await this.runIsolatedCompiler({
      integrity,
      standardInputJson: JSON.stringify(standardInput),
      additionalSources: normalizedAdditional,
      timeoutMs: request.timeoutMs ?? this.defaultTimeoutMs,
      memoryLimitMb: request.memoryLimitMb ?? this.defaultMemoryLimitMb,
    });

    const parsed = JSON.parse(rawOutput) as {
      errors?: Array<{
        severity?: 'error' | 'warning' | 'info';
        type?: string;
        message?: string;
        formattedMessage?: string;
        sourceLocation?: { start: number; end: number };
      }>;
      contracts?: Record<string, Record<string, Record<string, unknown>>>;
      sources?: Record<string, { ast?: Record<string, unknown>; legacyAST?: Record<string, unknown> }>;
    };

    const diagnostics: CompilerDiagnostic[] = (parsed.errors ?? []).map((err) => ({
      severity: err.severity === 'warning' || err.severity === 'info' ? err.severity : 'error',
      message: err.message ?? err.formattedMessage ?? 'Unknown compiler diagnostic',
      formattedMessage: err.formattedMessage ?? err.message ?? '',
      sourceLocation: err.sourceLocation,
    }));

    const fatalErrors = diagnostics.filter((d) => d.severity === 'error');
    if (fatalErrors.length > 0) {
      throw new Error(`Solidity compilation failed: ${fatalErrors.map((e) => e.message).join('; ')}`);
    }

    const fileContracts =
      parsed.contracts?.[fileName] ??
      parsed.contracts?.[''] ??
      Object.values(parsed.contracts ?? {})[0] ??
      {};
    const availableNames = Object.keys(fileContracts);
    if (availableNames.length === 0) {
      throw new Error('No contract artifacts produced from Solidity source');
    }

    const chosenName =
      request.targetContractName && fileContracts[request.targetContractName]
        ? request.targetContractName
        : availableNames[availableNames.length - 1];

    const artifact = fileContracts[chosenName] as {
      abi?: Array<Record<string, unknown>> | string;
      metadata?: string;
      evm?: {
        bytecode?: {
          object?: string;
          sourceMap?: string;
          linkReferences?: Record<string, Record<string, ImmutableReferenceSlice[]>>;
        };
        deployedBytecode?: {
          object?: string;
          sourceMap?: string;
          immutableReferences?: ImmutableReferencesMap;
          linkReferences?: Record<string, Record<string, ImmutableReferenceSlice[]>>;
        };
      };
      storageLayout?: StorageLayout;
    };

    const abi: Array<Record<string, unknown>> =
      typeof artifact.abi === 'string'
        ? (JSON.parse(artifact.abi) as Array<Record<string, unknown>>)
        : (artifact.abi ?? []);

    const creationObj = artifact.evm?.bytecode?.object ?? '';
    const runtimeObj = artifact.evm?.deployedBytecode?.object ?? '';
    const creationHex = creationObj.startsWith('0x') ? creationObj : `0x${creationObj}`;
    const runtimeHex = runtimeObj.startsWith('0x') ? runtimeObj : `0x${runtimeObj}`;
    const executableHex = stripCborMetadata(runtimeHex);
    const storageLayout: StorageLayout = artifact.storageLayout ?? { storage: [], types: {} };

    let parsedMetadata: Record<string, unknown> | null = null;
    const rawMetadata = typeof artifact.metadata === 'string' && artifact.metadata.length > 0
      ? artifact.metadata
      : null;
    if (rawMetadata) {
      try {
        parsedMetadata = JSON.parse(rawMetadata) as Record<string, unknown>;
      } catch {
        parsedMetadata = null;
      }
    }

    const asts: Record<string, Record<string, unknown>> = {};
    for (const [srcPath, srcObj] of Object.entries(parsed.sources ?? {})) {
      const node = srcObj?.ast ?? srcObj?.legacyAST;
      if (node) {
        asts[srcPath] = node;
      }
    }

    const combinedSourceForHash =
      Object.keys(additionalSources).length > 0
        ? canonicalJson(allSources)
        : request.sourceCode;

    const knownCompilerBugs = getKnownCompilerBugs(resolvedVersion);

    const immutableReferences: ImmutableReferencesMap =
      artifact.evm?.deployedBytecode?.immutableReferences ?? {};
    const linkReferences = artifact.evm?.bytecode?.linkReferences ?? {};

    // Record reproducible compiler settings + integrity metadata together
    const preservedCompilerSettings: Record<string, unknown> = {
      ...compilerSettings,
      chainreleaseImmutableReferences: immutableReferences,
      chainreleaseCompilerIntegrity: {
        version: integrity.version,
        longVersion: integrity.longVersion,
        commit: integrity.commit,
        sha256: integrity.sha256,
        keccak256: integrity.keccak256,
        source: integrity.source,
        verified: integrity.verified,
        knownBugCount: knownCompilerBugs.length,
      },
    };

    return {
      contractName: chosenName,
      compilerVersion: versionString || integrity.longVersion,
      compilerSettings: preservedCompilerSettings,
      abi,
      creationBytecode: creationHex,
      creationBytecodeHash: keccak256HexBytes(creationHex),
      runtimeBytecode: runtimeHex,
      runtimeBytecodeHash: keccak256HexBytes(runtimeHex),
      executableBytecode: executableHex,
      executableBytecodeHash: keccak256HexBytes(executableHex),
      sourceCodeHash: keccak256Text(combinedSourceForHash),
      storageLayout,
      storageLayoutHash: keccak256Text(canonicalJson(storageLayout)),
      privilegedRoles: extractPrivilegedRoles(abi, request.sourceCode),
      diagnostics,
      ast: asts[fileName] ?? null,
      asts,
      metadata: parsedMetadata,
      rawMetadata,
      sourceMappings: {
        creationSourceMap: artifact.evm?.bytecode?.sourceMap ?? null,
        runtimeSourceMap: artifact.evm?.deployedBytecode?.sourceMap ?? null,
      },
      immutableReferences,
      linkReferences,
      compilerCommit: integrity.commit,
      compilerIntegrity: integrity,
      knownCompilerBugs,
      detectedPragmas: resolution.detectedPragmas,
    };
  }

  /**
   * Compiles a multi-file Solidity project, supporting multiple compilation units with
   * different compiler versions when `allowMultipleCompilationUnits` is true.
   */
  async compileProject(
    sources: Record<string, string>,
    options: {
      allowMultipleCompilationUnits?: boolean;
      explicitVersion?: string;
      compilerConfig?: CompilerConfig;
      timeoutMs?: number;
      memoryLimitMb?: number;
    } = {},
  ): Promise<MultiUnitCompileResult> {
    const plans = planCompilationUnits(sources, {
      allowMultipleCompilationUnits: options.allowMultipleCompilationUnits,
      explicitVersion: options.explicitVersion,
    });

    const units: MultiUnitCompileResult['units'] = [];
    for (const plan of plans) {
      const [primaryFile, ...restFiles] = plan.files;
      const additionalSources: Record<string, string> = {};
      for (const f of restFiles) {
        additionalSources[f] = sources[f];
      }

      const result = await this.compile({
        fileName: primaryFile,
        sourceCode: sources[primaryFile],
        additionalSources,
        compilerVersion: plan.compilerVersion,
        compilerConfig: options.compilerConfig,
        timeoutMs: options.timeoutMs,
        memoryLimitMb: options.memoryLimitMb,
      });

      units.push({
        compilerVersion: plan.compilerVersion,
        files: plan.files,
        result,
      });
    }

    return { units };
  }
}

export const defaultCompilerManager = new CompilerManager();

export async function compileSolidityWithManager(
  request: ManagedCompileRequest,
  manager: CompilerManager = defaultCompilerManager,
): Promise<ManagedCompiledResult> {
  return manager.compile(request);
}
