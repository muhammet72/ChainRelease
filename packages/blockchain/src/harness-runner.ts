import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { normalizeSafeArchivePath } from './zip-archive';

export type HarnessTool = 'foundry' | 'hardhat';
export type HarnessTestSuiteKind = 'unit' | 'integration' | 'fuzz' | 'invariant' | 'all';
export type HarnessStatus = 'passed' | 'failed' | 'timeout' | 'not_installed' | 'invalid_project';

export interface HarnessResourceLimits {
  timeoutMs?: number;
  memoryLimitMb?: number;
  cpuLimitSeconds?: number;
  maxOutputBytes?: number;
  maxProjectFiles?: number;
  maxProjectBytes?: number;
}

export interface FoundryHarnessOptions {
  projectDir?: string;
  files?: Record<string, string>;
  foundryBin?: string;
  suite?: HarnessTestSuiteKind;
  matchContract?: string;
  matchTest?: string;
  fuzzRuns?: number;
  gasReport?: boolean;
  coverage?: boolean;
  limits?: HarnessResourceLimits;
}

export interface HardhatHarnessOptions {
  projectDir?: string;
  files?: Record<string, string>;
  hardhatBin?: string;
  testFiles?: string[];
  grep?: string;
  gasReport?: boolean;
  coverage?: boolean;
  limits?: HarnessResourceLimits;
}

export interface HarnessExecutionResult {
  tool: HarnessTool;
  suite: HarnessTestSuiteKind;
  status: HarnessStatus;
  exitCode: number | null;
  timedOut: boolean;
  durationMs: number;
  command: string;
  stdout: string;
  stderr: string;
  passedTests: number;
  failedTests: number;
  skippedTests: number;
  gasReport: string | null;
  coverageReport: string | null;
  error: string | null;
}

const DEFAULT_LIMITS: Required<HarnessResourceLimits> = {
  timeoutMs: 60_000,
  memoryLimitMb: 1024,
  cpuLimitSeconds: 60,
  maxOutputBytes: 2 * 1024 * 1024,
  maxProjectFiles: 500,
  maxProjectBytes: 25 * 1024 * 1024,
};

function buildSanitizedEnv(memoryLimitMb: number, extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH ?? '/usr/local/bin:/usr/bin:/bin',
    HOME: process.env.HOME ?? os.homedir(),
    NODE_ENV: 'test',
    NODE_OPTIONS: `--max-old-space-size=${memoryLimitMb}`,
    FOUNDRY_DISABLE_NIGHTLY_WARNING: '1',
    CI: 'true',
    ...extra,
  };
  if (process.env.SOLC_SELECT_HOME) {
    env.SOLC_SELECT_HOME = process.env.SOLC_SELECT_HOME;
  }
  return env;
}

function materializeIsolatedProject(
  files: Record<string, string>,
  limits: Required<HarnessResourceLimits>,
): string {
  const entries = Object.entries(files);
  if (entries.length === 0) {
    throw new Error('Project contains no files');
  }
  if (entries.length > limits.maxProjectFiles) {
    throw new Error(`Project exceeds max file count (${limits.maxProjectFiles})`);
  }

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'chainrelease-harness-'));
  let totalBytes = 0;

  try {
    for (const [rawPath, content] of entries) {
      const safeRel = normalizeSafeArchivePath(rawPath);
      if (!safeRel) continue;
      const bytes = Buffer.byteLength(content, 'utf8');
      totalBytes += bytes;
      if (totalBytes > limits.maxProjectBytes) {
        throw new Error(`Project exceeds max total size (${limits.maxProjectBytes} bytes)`);
      }
      const dest = path.resolve(tmpRoot, safeRel);
      if (!dest.startsWith(tmpRoot + path.sep)) {
        throw new Error(`Path traversal blocked: '${rawPath}'`);
      }
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, content, { encoding: 'utf8', mode: 0o644 });
    }
    return tmpRoot;
  } catch (err) {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
    throw err;
  }
}

export async function runIsolatedCommand(params: {
  bin: string;
  args: string[];
  cwd: string;
  limits?: HarnessResourceLimits;
  extraEnv?: Record<string, string>;
}): Promise<{
  exitCode: number | null;
  timedOut: boolean;
  notInstalled: boolean;
  stdout: string;
  stderr: string;
  durationMs: number;
  error: string | null;
}> {
  const limits = { ...DEFAULT_LIMITS, ...params.limits };
  const start = Date.now();
  const env = buildSanitizedEnv(limits.memoryLimitMb, params.extraEnv);

  const isPosix = process.platform !== 'win32';
  const useCpuLimit = isPosix && limits.cpuLimitSeconds > 0;

  // On POSIX, apply CPU time cap via `sh -c 'ulimit -t <sec>; exec "$@"'` without shell-injecting args
  const spawnBin = useCpuLimit ? 'sh' : params.bin;
  const spawnArgs = useCpuLimit
    ? ['-c', `ulimit -t ${Math.ceil(limits.cpuLimitSeconds)}; exec "$@"`, '--', params.bin, ...params.args]
    : params.args;

  return new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let settled = false;

    const child = spawn(spawnBin, spawnArgs, {
      cwd: params.cwd,
      env,
      detached: isPosix,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    const killTree = () => {
      if (child.pid) {
        if (isPosix) {
          try {
            process.kill(-child.pid, 'SIGKILL');
            return;
          } catch {
            // fallback
          }
        }
        try {
          child.kill('SIGKILL');
        } catch {
          // ignore
        }
      }
    };

    const timer = setTimeout(() => {
      if (!settled) {
        timedOut = true;
        killTree();
      }
    }, limits.timeoutMs);

    child.stdout?.on('data', (chunk: Buffer) => {
      if (stdout.length < limits.maxOutputBytes) {
        stdout += chunk.toString('utf8');
      }
    });

    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderr.length < limits.maxOutputBytes) {
        stderr += chunk.toString('utf8');
      }
    });

    child.on('error', (err: NodeJS.ErrnoException) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({
        exitCode: null,
        timedOut: false,
        notInstalled: err.code === 'ENOENT',
        stdout,
        stderr,
        durationMs: Date.now() - start,
        error: err.message,
      });
    });

    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const notInstalled =
        code === 127 ||
        (code === 126 && /not found/i.test(stderr)) ||
        /command not found|not found/i.test(stderr);
      resolve({
        exitCode: code,
        timedOut,
        notInstalled: notInstalled && !timedOut && code === 127,
        stdout,
        stderr,
        durationMs: Date.now() - start,
        error: timedOut
          ? `Execution timed out after ${limits.timeoutMs}ms`
          : code !== 0
            ? stderr.trim().slice(0, 500) || `Process exited with code ${code}`
            : null,
      });
    });
  });
}

function parseFoundryCounts(output: string): {
  passed: number;
  failed: number;
  skipped: number;
} {
  let passed = 0;
  let failed = 0;
  let skipped = 0;

  const summaryMatches = output.matchAll(
    /Suite result:.*?(\d+)\s+passed;\s*(\d+)\s+failed;\s*(\d+)\s+skipped/gi,
  );
  let foundSummary = false;
  for (const m of summaryMatches) {
    foundSummary = true;
    passed += Number(m[1]);
    failed += Number(m[2]);
    skipped += Number(m[3]);
  }

  if (!foundSummary) {
    passed = (output.match(/\[PASS\]/g) ?? []).length;
    failed = (output.match(/\[FAIL/g) ?? []).length;
    skipped = (output.match(/\[SKIP\]/g) ?? []).length;
  }

  return { passed, failed, skipped };
}

function parseHardhatCounts(output: string): {
  passed: number;
  failed: number;
  skipped: number;
} {
  const passMatch = output.match(/(\d+)\s+passing/i);
  const failMatch = output.match(/(\d+)\s+failing/i);
  const pendMatch = output.match(/(\d+)\s+pending/i);
  return {
    passed: passMatch ? Number(passMatch[1]) : 0,
    failed: failMatch ? Number(failMatch[1]) : 0,
    skipped: pendMatch ? Number(pendMatch[1]) : 0,
  };
}

/**
 * Executes real Foundry (`forge test` / `forge coverage`) tests inside an isolated,
 * resource-limited environment, capturing exit codes, logs, gas reports, and coverage.
 */
export async function runFoundryTestHarness(
  options: FoundryHarnessOptions,
): Promise<HarnessExecutionResult> {
  const limits = { ...DEFAULT_LIMITS, ...options.limits };
  const suite = options.suite ?? 'all';
  const foundryBin = options.foundryBin ?? process.env.FOUNDRY_BIN ?? 'forge';

  let workDir = options.projectDir ? path.resolve(options.projectDir) : '';
  let ownsTempDir = false;

  if (options.files) {
    try {
      workDir = materializeIsolatedProject(options.files, limits);
      ownsTempDir = true;
    } catch (err) {
      return {
        tool: 'foundry',
        suite,
        status: 'invalid_project',
        exitCode: null,
        timedOut: false,
        durationMs: 0,
        command: `${foundryBin} test`,
        stdout: '',
        stderr: '',
        passedTests: 0,
        failedTests: 0,
        skippedTests: 0,
        gasReport: null,
        coverageReport: null,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  } else if (!workDir || !fs.existsSync(workDir)) {
    return {
      tool: 'foundry',
      suite,
      status: 'invalid_project',
      exitCode: null,
      timedOut: false,
      durationMs: 0,
      command: `${foundryBin} test`,
      stdout: '',
      stderr: '',
      passedTests: 0,
      failedTests: 0,
      skippedTests: 0,
      gasReport: null,
      coverageReport: null,
      error: `Foundry project directory does not exist: '${options.projectDir ?? ''}'`,
    };
  }

  try {
    if (!fs.existsSync(path.join(workDir, 'foundry.toml'))) {
      return {
        tool: 'foundry',
        suite,
        status: 'invalid_project',
        exitCode: null,
        timedOut: false,
        durationMs: 0,
        command: `${foundryBin} test`,
        stdout: '',
        stderr: '',
        passedTests: 0,
        failedTests: 0,
        skippedTests: 0,
        gasReport: null,
        coverageReport: null,
        error: 'Missing foundry.toml in target project directory',
      };
    }

    const args = ['test', '--color', 'never'];
    if (options.matchContract) args.push('--match-contract', options.matchContract);
    if (options.matchTest) args.push('--match-test', options.matchTest);
    else if (suite === 'invariant') args.push('--match-test', 'invariant');
    else if (suite === 'fuzz') args.push('--match-test', 'testFuzz');
    if (options.fuzzRuns && options.fuzzRuns > 0) {
      args.push('--fuzz-runs', String(options.fuzzRuns));
    }
    if (options.gasReport) {
      args.push('--gas-report');
    }

    const run = await runIsolatedCommand({
      bin: foundryBin,
      args,
      cwd: workDir,
      limits,
    });

    const combined = `${run.stdout}\n${run.stderr}`;
    const counts = parseFoundryCounts(combined);

    let gasReport: string | null = null;
    if (options.gasReport && run.stdout.includes('Deployment Cost')) {
      const idx = run.stdout.indexOf('|');
      gasReport = idx >= 0 ? run.stdout.slice(idx).trim() : run.stdout;
    }

    let coverageReport: string | null = null;
    if (options.coverage && run.exitCode === 0 && !run.timedOut) {
      const covRun = await runIsolatedCommand({
        bin: foundryBin,
        args: ['coverage', '--color', 'never'],
        cwd: workDir,
        limits,
      });
      if (covRun.exitCode === 0) {
        coverageReport = covRun.stdout.trim();
      }
    }

    const status: HarnessStatus = run.notInstalled
      ? 'not_installed'
      : run.timedOut
        ? 'timeout'
        : run.exitCode === 0 && counts.failed === 0
          ? 'passed'
          : 'failed';

    return {
      tool: 'foundry',
      suite,
      status,
      exitCode: run.exitCode,
      timedOut: run.timedOut,
      durationMs: run.durationMs,
      command: `${foundryBin} ${args.join(' ')}`,
      stdout: run.stdout,
      stderr: run.stderr,
      passedTests: counts.passed,
      failedTests: counts.failed,
      skippedTests: counts.skipped,
      gasReport,
      coverageReport,
      error: status === 'passed' ? null : run.error ?? 'Foundry test execution failed',
    };
  } finally {
    if (ownsTempDir && workDir) {
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  }
}

/**
 * Executes real Hardhat (`hardhat test`) tests inside an isolated, resource-limited environment,
 * capturing exit codes, logs, gas reports, and coverage.
 */
export async function runHardhatTestHarness(
  options: HardhatHarnessOptions,
): Promise<HarnessExecutionResult> {
  const limits = { ...DEFAULT_LIMITS, ...options.limits };
  const bin = options.hardhatBin ?? 'npx';

  let workDir = options.projectDir ? path.resolve(options.projectDir) : '';
  let ownsTempDir = false;

  if (options.files) {
    try {
      workDir = materializeIsolatedProject(options.files, limits);
      ownsTempDir = true;
    } catch (err) {
      return {
        tool: 'hardhat',
        suite: 'all',
        status: 'invalid_project',
        exitCode: null,
        timedOut: false,
        durationMs: 0,
        command: `${bin} hardhat test`,
        stdout: '',
        stderr: '',
        passedTests: 0,
        failedTests: 0,
        skippedTests: 0,
        gasReport: null,
        coverageReport: null,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  } else if (!workDir || !fs.existsSync(workDir)) {
    return {
      tool: 'hardhat',
      suite: 'all',
      status: 'invalid_project',
      exitCode: null,
      timedOut: false,
      durationMs: 0,
      command: `${bin} hardhat test`,
      stdout: '',
      stderr: '',
      passedTests: 0,
      failedTests: 0,
      skippedTests: 0,
      gasReport: null,
      coverageReport: null,
      error: `Hardhat project directory does not exist: '${options.projectDir ?? ''}'`,
    };
  }

  try {
    const hasConfig = [
      'hardhat.config.ts',
      'hardhat.config.js',
      'hardhat.config.cjs',
      'hardhat.config.mjs',
    ].some((f) => fs.existsSync(path.join(workDir, f)));

    if (!hasConfig) {
      return {
        tool: 'hardhat',
        suite: 'all',
        status: 'invalid_project',
        exitCode: null,
        timedOut: false,
        durationMs: 0,
        command: `${bin} hardhat test`,
        stdout: '',
        stderr: '',
        passedTests: 0,
        failedTests: 0,
        skippedTests: 0,
        gasReport: null,
        coverageReport: null,
        error: 'Missing hardhat.config.{ts,js,cjs,mjs} in target project directory',
      };
    }

    const args =
      bin === 'npx' ? ['--no-install', 'hardhat', 'test'] : ['test'];
    if (options.grep) args.push('--grep', options.grep);
    if (options.testFiles && options.testFiles.length > 0) {
      args.push(...options.testFiles);
    }

    const run = await runIsolatedCommand({
      bin,
      args,
      cwd: workDir,
      limits,
      extraEnv: options.gasReport ? { REPORT_GAS: 'true' } : {},
    });

    const combined = `${run.stdout}\n${run.stderr}`;
    const counts = parseHardhatCounts(combined);

    const status: HarnessStatus = run.notInstalled
      ? 'not_installed'
      : run.timedOut
        ? 'timeout'
        : run.exitCode === 0 && counts.failed === 0
          ? 'passed'
          : 'failed';

    return {
      tool: 'hardhat',
      suite: 'all',
      status,
      exitCode: run.exitCode,
      timedOut: run.timedOut,
      durationMs: run.durationMs,
      command: `${bin} ${args.join(' ')}`,
      stdout: run.stdout,
      stderr: run.stderr,
      passedTests: counts.passed,
      failedTests: counts.failed,
      skippedTests: counts.skipped,
      gasReport: options.gasReport && /Gas|Avg/i.test(run.stdout) ? run.stdout : null,
      coverageReport: null,
      error: status === 'passed' ? null : run.error ?? 'Hardhat test execution failed',
    };
  } finally {
    if (ownsTempDir && workDir) {
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  }
}
