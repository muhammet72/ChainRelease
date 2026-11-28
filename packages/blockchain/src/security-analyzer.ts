import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import {
  SECURITY_ANALYSIS_DISCLAIMER,
  type FindingConfidence,
  type FindingSeverity,
  type ScanSummaryCounts,
  type VerificationTier,
} from '@chainrelease/shared';
import {
  analyzeSolidityAst,
  buildLineOffsetTable,
  offsetToLineColumn,
  type AstAnalysisReport,
} from './ast-engine';
import {
  compileSolidityContract,
  type CompileSolidityOptions,
  type CompiledContractResult,
} from './compiler';
import { normalizeCompilerVersion } from './compiler-catalogue';
import { compileSolidityWithManager } from './compiler-manager';
import { runIsolatedCommand, type HarnessResourceLimits } from './harness-runner';
import type { ResolvedDependencyRecord } from './project-resolver';
import {
  runProtocolAwareAnalysis,
  type ProtocolAnalysisReport,
} from './protocol-analyzer';
import { runExtendedSecurityRules } from './security-rules';
import { normalizeSafeArchivePath } from './zip-archive';

const execFileAsync = promisify(execFile);

export type AnalysisMethod = 'ast' | 'heuristic' | 'compiler-diagnostic' | 'slither';

export interface FindingCompilerInfo {
  compilerVersion: string;
  compilerCommit?: string;
}

export interface DetectedSecurityFinding {
  ruleId: string;
  findingCode: string;
  title: string;
  severity: FindingSeverity;
  confidence: FindingConfidence;
  verificationTier: VerificationTier;
  category: string;
  description: string;
  affectedContract: string;
  affectedFunction: string | null;
  functionName: string | null;
  sourceFile: string;
  line: number | null;
  column: number | null;
  lineStart: number | null;
  lineEnd: number | null;
  evidence: string;
  attackScenario: string;
  remediation: string;
  analysisTool: string;
  analysisMethod: AnalysisMethod;
  originalTool?: string;
  originalDetector?: string;
  originalImpact?: string;
  originalConfidence?: string;
  corroboratedBy?: string[];
  compilerInfo: FindingCompilerInfo;
  detectedAt: string;
}

export interface SecurityAnalysisResult {
  toolsUsed: string[];
  findings: DetectedSecurityFinding[];
  summary: ScanSummaryCounts;
  disclaimer: string;
  slitherStatus?: 'executed' | 'not_installed' | 'failed' | 'timeout' | 'skipped';
  slitherError?: string;
  astAnalysis?: AstAnalysisReport;
  protocolAnalysis?: ProtocolAnalysisReport;
}

function getLineNumber(source: string, index: number): number {
  return source.slice(0, Math.max(0, index)).split('\n').length;
}

function getSnippetLines(lines: string[], lineNum: number, radius = 1): string {
  const start = Math.max(0, lineNum - 1 - radius);
  const end = Math.min(lines.length, lineNum + radius);
  return lines
    .slice(start, end)
    .map((line, idx) => `${start + idx + 1}: ${line}`)
    .join('\n');
}

function extractCommitFromVersion(compilerVersion: string): string | undefined {
  const match = compilerVersion.match(/(commit\.[a-f0-9]+)/i);
  return match ? match[1] : undefined;
}

function extractFunctionsFromSourceForHeuristics(source: string): Array<{
  name: string;
  header: string;
  body: string;
  startLine: number;
  endLine: number;
}> {
  const results: Array<{
    name: string;
    header: string;
    body: string;
    startLine: number;
    endLine: number;
  }> = [];
  const fnRegex = /function\s+([A-Za-z0-9_]+)\s*\([^)]*\)([^{;]*)\{/g;
  let match: RegExpExecArray | null;

  while ((match = fnRegex.exec(source)) !== null) {
    const fnName = match[1];
    const header = match[2] ?? '';
    const openBraceIdx = match.index + match[0].length - 1;
    let depth = 1;
    let cursor = openBraceIdx + 1;
    while (cursor < source.length && depth > 0) {
      if (source[cursor] === '{') depth += 1;
      else if (source[cursor] === '}') depth -= 1;
      cursor += 1;
    }
    const body = source.slice(openBraceIdx + 1, cursor - 1);
    results.push({
      name: fnName,
      header,
      body,
      startLine: getLineNumber(source, match.index),
      endLine: getLineNumber(source, cursor),
    });
  }
  return results;
}

export function parseSlitherJsonOutput(
  stdout: string,
  contractName = 'Target',
  compilerVersion = 'unknown',
): DetectedSecurityFinding[] {
  const parsed = JSON.parse(stdout) as {
    results?: {
      detectors?: Array<{
        check?: string;
        impact?: string;
        confidence?: string;
        description?: string;
        elements?: Array<{
          name?: string;
          source_mapping?: { filename_short?: string; lines?: number[]; starting_column?: number };
        }>;
      }>;
    };
  };

  const detectors = parsed.results?.detectors ?? [];
  const now = new Date().toISOString();
  const compilerInfo: FindingCompilerInfo = {
    compilerVersion,
    compilerCommit: extractCommitFromVersion(compilerVersion),
  };

  return detectors.map((det, idx) => {
    const impact = (det.impact ?? 'medium').toLowerCase();
    const severity: FindingSeverity =
      impact === 'high'
        ? 'high'
        : impact === 'medium'
          ? 'medium'
          : impact === 'low'
            ? 'low'
            : 'informational';
    const conf = (det.confidence ?? 'medium').toLowerCase();
    const confidence: FindingConfidence =
      conf === 'high' ? 'high' : conf === 'low' ? 'low' : 'medium';
    const firstEl = det.elements?.[0];
    const lines = firstEl?.source_mapping?.lines ?? [];
    const ruleId = `SLITHER-${(det.check ?? `DET_${idx}`).toUpperCase()}`;
    const fnName = firstEl?.name ?? null;

    return {
      ruleId,
      findingCode: ruleId,
      title: `Slither: ${det.check ?? 'Static Detector'}`,
      severity,
      confidence,
      verificationTier: 'verified',
      category: det.check ?? 'static-analysis',
      description: det.description ?? 'Detected by Slither static analyzer.',
      affectedContract: contractName,
      affectedFunction: fnName,
      functionName: fnName,
      sourceFile: firstEl?.source_mapping?.filename_short ?? 'Contract.sol',
      line: lines[0] ?? null,
      column: firstEl?.source_mapping?.starting_column ?? null,
      lineStart: lines[0] ?? null,
      lineEnd: lines[lines.length - 1] ?? null,
      evidence: det.description ?? 'Slither AST/SlithIR detector match.',
      attackScenario:
        'An attacker could exploit the static vulnerability pattern identified by Slither to compromise contract state or funds.',
      remediation:
        'Review the flagged Slither detector finding and apply recommended Solidity hardening.',
      analysisTool: 'slither',
      analysisMethod: 'slither',
      originalTool: 'slither',
      originalDetector: det.check ?? `det_${idx}`,
      originalImpact: det.impact ?? 'Medium',
      originalConfidence: det.confidence ?? 'Medium',
      compilerInfo,
      detectedAt: now,
    };
  });
}

const DEDUPE_CANONICAL_MAP: Record<string, string> = {
  'CR-VERIFIED-REENTRANCY': 'reentrancy',
  'SLITHER-REENTRANCY-ETH': 'reentrancy',
  'SLITHER-REENTRANCY-NO-ETH': 'reentrancy',
  'SLITHER-REENTRANCY-BENIGN': 'reentrancy',
  'CR-VERIFIED-SELFDESTRUCT': 'selfdestruct',
  'SLITHER-SUICIDAL': 'selfdestruct',
  'CR-VERIFIED-DELEGATECALL': 'delegatecall',
  'SLITHER-CONTROLLED-DELEGATECALL': 'delegatecall',
  'CR-AC-TX-ORIGIN': 'tx-origin',
  'CR-HEUR-TX-ORIGIN': 'tx-origin',
  'SLITHER-TX-ORIGIN': 'tx-origin',
  'CR-EXT-UNCHECKED-RETURN': 'unchecked-lowlevel',
  'CR-HEUR-UNCHECKED-CALL': 'unchecked-lowlevel',
  'SLITHER-UNCHECKED-LOWLEVEL': 'unchecked-lowlevel',
  'SLITHER-UNCHECKED-SEND': 'unchecked-lowlevel',
  'CR-MISC-UNSAFE-ERC20': 'unchecked-erc20',
  'SLITHER-UNCHECKED-TRANSFER': 'unchecked-erc20',
  'CR-MISC-WEAK-RANDOMNESS': 'weak-prng',
  'SLITHER-WEAK-PRNG': 'weak-prng',
  'CR-MISC-TIMESTAMP-DEP': 'timestamp',
  'SLITHER-TIMESTAMP': 'timestamp',
};

const SEVERITY_RANK: Record<FindingSeverity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  informational: 1,
};

/**
 * Deduplicates overlapping findings across analyzers (e.g., solc-ast + Slither) targeting
 * the same canonical vulnerability class, contract, and function while preserving provenance
 * in `corroboratedBy`.
 */
export function deduplicateSecurityFindings(
  findings: DetectedSecurityFinding[],
): DetectedSecurityFinding[] {
  const byKey = new Map<string, DetectedSecurityFinding>();
  const passthrough: DetectedSecurityFinding[] = [];

  for (const f of findings) {
    const canonical = DEDUPE_CANONICAL_MAP[f.ruleId];
    if (!canonical) {
      passthrough.push(f);
      continue;
    }

    const key = `${canonical}::${f.affectedContract}::${f.functionName ?? 'contract'}`;
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, {
        ...f,
        corroboratedBy: f.corroboratedBy ? [...f.corroboratedBy] : [f.ruleId],
      });
      continue;
    }

    const mergedCorroborated = Array.from(
      new Set([
        ...(existing.corroboratedBy ?? [existing.ruleId]),
        ...(f.corroboratedBy ?? [f.ruleId]),
      ]),
    );

    // Prefer verified over heuristic, and higher severity
    const existingScore =
      (existing.verificationTier === 'verified' ? 10 : 0) + SEVERITY_RANK[existing.severity];
    const incomingScore =
      (f.verificationTier === 'verified' ? 10 : 0) + SEVERITY_RANK[f.severity];

    if (incomingScore > existingScore) {
      byKey.set(key, {
        ...f,
        corroboratedBy: mergedCorroborated,
      });
    } else {
      existing.corroboratedBy = mergedCorroborated;
      if (f.originalTool && !existing.originalTool) {
        existing.originalTool = f.originalTool;
        existing.originalDetector = f.originalDetector;
      }
    }
  }

  return [...byKey.values(), ...passthrough];
}

/**
 * Attempts to execute Slither inside an isolated ephemeral workspace with timeout, CPU,
 * and sanitized-env limits. Supports single-file and multi-file Solidity projects.
 * Explicitly rejects Vyper (.vy) files as unsupported rather than representing them as Solidity.
 */
export async function tryRunSlither(
  sourceCode: string,
  slitherBin: string,
  contractName = 'Target',
  compilerVersion = 'unknown',
  options: {
    additionalSources?: Record<string, string>;
    entryFileName?: string;
    limits?: HarnessResourceLimits;
  } = {},
): Promise<{
  findings: DetectedSecurityFinding[];
  status: 'executed' | 'not_installed' | 'timeout' | 'failed';
  exitCode: number | null;
  stderr?: string;
  error?: string;
}> {
  const entryFileName = options.entryFileName ?? 'Target.sol';
  if (entryFileName.endsWith('.vy') || /#\s*@version\s+/.test(sourceCode)) {
    return {
      findings: [],
      status: 'failed',
      exitCode: null,
      error: 'Vyper (.vy) analysis is not supported in the Solidity Slither pipeline',
    };
  }

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'chainrelease-slither-'));
  try {
    const safeEntry = normalizeSafeArchivePath(entryFileName);
    const solFile = path.join(tmpDir, safeEntry);
    await fs.mkdir(path.dirname(solFile), { recursive: true });
    await fs.writeFile(solFile, sourceCode, 'utf8');

    for (const [extraPath, extraContent] of Object.entries(options.additionalSources ?? {})) {
      const safeExtra = normalizeSafeArchivePath(extraPath);
      if (!safeExtra) continue;
      const dest = path.join(tmpDir, safeExtra);
      await fs.mkdir(path.dirname(dest), { recursive: true });
      await fs.writeFile(dest, extraContent, 'utf8');
    }

    const run = await runIsolatedCommand({
      bin: slitherBin,
      args: [solFile, '--json', '-'],
      cwd: tmpDir,
      limits: {
        timeoutMs: options.limits?.timeoutMs ?? 30_000,
        cpuLimitSeconds: options.limits?.cpuLimitSeconds ?? 30,
        memoryLimitMb: options.limits?.memoryLimitMb ?? 1024,
      },
    });

    if (run.notInstalled) {
      return {
        findings: [],
        status: 'not_installed',
        exitCode: run.exitCode,
        stderr: run.stderr,
        error: `Slither binary '${slitherBin}' not found on PATH`,
      };
    }

    if (run.timedOut) {
      return {
        findings: [],
        status: 'timeout',
        exitCode: run.exitCode,
        stderr: run.stderr,
        error: run.error ?? 'Slither execution timed out',
      };
    }

    const trimmedOut = run.stdout.trim();
    const jsonStart = trimmedOut.indexOf('{');
    if (jsonStart >= 0) {
      const jsonText = trimmedOut.slice(jsonStart);
      try {
        const parsed = JSON.parse(jsonText) as { success?: boolean; error?: string | null };
        if (parsed.success === false) {
          return {
            findings: [],
            status: 'failed',
            exitCode: run.exitCode,
            stderr: run.stderr,
            error: parsed.error || run.stderr.trim() || 'Slither reported analysis failure',
          };
        }
        return {
          findings: parseSlitherJsonOutput(jsonText, contractName, compilerVersion),
          status: 'executed',
          exitCode: run.exitCode,
          stderr: run.stderr,
        };
      } catch (parseErr) {
        return {
          findings: [],
          status: 'failed',
          exitCode: run.exitCode,
          stderr: run.stderr,
          error: `Failed to parse Slither JSON output: ${parseErr instanceof Error ? parseErr.message : String(parseErr)}`,
        };
      }
    }

    return {
      findings: [],
      status: 'failed',
      exitCode: run.exitCode,
      stderr: run.stderr,
      error: run.error ?? (run.stderr.trim().slice(0, 400) || 'Slither produced no JSON output'),
    };
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

/**
 * Evaluates genuine AST-based security checks using the normalized AST, CFG, Call Graph,
 * and Data-Flow results produced by `analyzeSolidityAst`.
 */
export function runAstEngineChecks(
  astAnalysis: AstAnalysisReport,
  sourcesByFile: Record<string, string>,
  compilerInfo: FindingCompilerInfo,
  now: string,
): DetectedSecurityFinding[] {
  const findings: DetectedSecurityFinding[] = [];
  const linesByFile = new Map<string, string[]>();
  for (const [f, src] of Object.entries(sourcesByFile)) {
    linesByFile.set(f, src.split('\n'));
  }

  // Build transitive state-writing helper map via the function call graph
  const directStateWriterKeys = new Set<string>();
  for (const c of astAnalysis.contracts) {
    for (const fn of c.functions) {
      if (fn.stateModifications.length > 0) {
        directStateWriterKeys.add(`${c.name}.${fn.name}`);
      }
    }
  }

  const adj = new Map<string, string[]>();
  for (const e of astAnalysis.callGraph.edges) {
    const list = adj.get(e.from) ?? [];
    list.push(e.to);
    adj.set(e.from, list);
  }

  const canReachStateWriteTransitively = (fnKey: string): boolean => {
    const visited = new Set<string>();
    const stack = [fnKey];
    while (stack.length > 0) {
      const cur = stack.pop()!;
      if (visited.has(cur)) continue;
      visited.add(cur);
      if (directStateWriterKeys.has(cur)) return true;
      for (const nxt of adj.get(cur) ?? []) stack.push(nxt);
    }
    return false;
  };

  for (const contract of astAnalysis.contracts) {
    const lines = linesByFile.get(contract.sourceFile) ?? [];

    for (const fn of contract.functions) {
      // 1. AST Check: Unprotected initialize()
      if (
        fn.name === 'initialize' &&
        (fn.visibility === 'public' || fn.visibility === 'external') &&
        !fn.accessControl.hasInitializerGuard
      ) {
        findings.push({
          ruleId: 'CR-VERIFIED-UNPROTECTED-INIT',
          findingCode: 'CR-VERIFIED-UNPROTECTED-INIT',
          title: 'Upgradeable Initializer Missing Protection Modifier',
          severity: 'critical',
          confidence: 'high',
          verificationTier: 'verified',
          category: 'upgradeability',
          description: `AST analysis verified that '${fn.name}' is ${fn.visibility} without an 'initializer' or 'reinitializer' modifier, allowing repeated re-initialization.`,
          affectedContract: contract.name,
          affectedFunction: fn.name,
          functionName: fn.name,
          sourceFile: fn.sourceFile,
          line: fn.location.line,
          column: fn.location.column,
          lineStart: fn.location.line,
          lineEnd: fn.location.endLine,
          evidence: getSnippetLines(lines, fn.location.line, 2),
          attackScenario:
            'An unauthenticated attacker can call initialize() again on a deployed proxy/implementation to overwrite the contract owner and take full control.',
          remediation:
            'Inherit OpenZeppelin Initializable and apply the `initializer` modifier to `initialize`.',
          analysisTool: 'solc-ast',
          analysisMethod: 'ast',
          compilerInfo,
          detectedAt: now,
        });
      }

      // 2. AST + CFG + Call Graph Check: Reentrancy (state mutation after external call without nonReentrant)
      if (!fn.accessControl.hasNonReentrant && fn.externalCalls.length > 0) {
        const lowLevelOrExternalCalls = fn.externalCalls.filter(
          (c) => c.callKind !== 'staticcall',
        );
        if (lowLevelOrExternalCalls.length > 0) {
          const firstCall = lowLevelOrExternalCalls.reduce((min, cur) =>
            cur.location.startOffset < min.location.startOffset ? cur : min,
          );

          const directWriteAfter = fn.stateModifications.find(
            (m) => m.location.startOffset > firstCall.location.startOffset,
          );
          const transitiveCallAfter = fn.internalCalls.find(
            (ic) =>
              ic.location.startOffset > firstCall.location.startOffset &&
              canReachStateWriteTransitively(`${contract.name}.${ic.calleeName}`),
          );

          const triggerLoc = directWriteAfter?.location ?? transitiveCallAfter?.location ?? null;
          if (triggerLoc || fn.cfg.hasExternalCallBeforeStateWrite) {
            const writeLine = triggerLoc?.line ?? fn.location.endLine;
            const writeCol = triggerLoc?.column ?? firstCall.location.column;
            findings.push({
              ruleId: 'CR-VERIFIED-REENTRANCY',
              findingCode: 'CR-VERIFIED-REENTRANCY',
              title: 'State Mutation After External Call (Reentrancy Risk)',
              severity: 'critical',
              confidence: 'high',
              verificationTier: 'verified',
              category: 'reentrancy',
              description: `AST/CFG analysis verified that '${fn.name}' invokes '${firstCall.memberName}' (line ${firstCall.location.line}) before mutating contract state (line ${writeLine}) without a ReentrancyGuard modifier.`,
              affectedContract: contract.name,
              affectedFunction: fn.name,
              functionName: fn.name,
              sourceFile: fn.sourceFile,
              line: firstCall.location.line,
              column: writeCol,
              lineStart: firstCall.location.line,
              lineEnd: writeLine,
              evidence: getSnippetLines(lines, writeLine, 2),
              attackScenario:
                'A malicious recipient contract re-enters the function inside its receive()/fallback() hook before state balances are updated, draining contract funds repeatedly.',
              remediation:
                'Apply Checks-Effects-Interactions (update state variables before external calls) and guard the function with OpenZeppelin ReentrancyGuard.nonReentrant.',
              analysisTool: 'solc-ast',
              analysisMethod: 'ast',
              compilerInfo,
              detectedAt: now,
            });
          }
        }
      }

      // 3. AST + Data-Flow Check: Delegatecall
      const delegatecalls = fn.externalCalls.filter((c) => c.callKind === 'delegatecall');
      if (delegatecalls.length > 0) {
        const dc = delegatecalls[0];
        const taintNote = dc.isTargetTainted
          ? ` Data-flow analysis traced the delegatecall target to external input(s): ${dc.taintSources.join(', ')}.`
          : '';
        findings.push({
          ruleId: 'CR-VERIFIED-DELEGATECALL',
          findingCode: 'CR-VERIFIED-DELEGATECALL',
          title: 'Low-Level delegatecall Usage Detected',
          severity: dc.isTargetTainted && !fn.accessControl.hasAccessControl ? 'critical' : 'high',
          confidence: 'high',
          verificationTier: 'verified',
          category: 'proxy-delegatecall',
          description: `AST analysis verified a low-level delegatecall in '${fn.name}' (line ${dc.location.line}, col ${dc.location.column}).${taintNote}`,
          affectedContract: contract.name,
          affectedFunction: fn.name,
          functionName: fn.name,
          sourceFile: fn.sourceFile,
          line: dc.location.line,
          column: dc.location.column,
          lineStart: dc.location.line,
          lineEnd: dc.location.line,
          evidence: getSnippetLines(lines, dc.location.line, 1),
          attackScenario:
            'If an attacker controls or hijacks the delegatecall target, arbitrary code executes in the caller storage context, allowing complete storage overwrite or fund theft.',
          remediation:
            'Restrict delegatecall targets to immutable or access-controlled verified implementation addresses and prevent storage layout collisions.',
          analysisTool: 'solc-ast',
          analysisMethod: 'ast',
          compilerInfo,
          detectedAt: now,
        });
      }

      // 4. AST Check: selfdestruct / suicide
      if (fn.selfdestructCalls.length > 0) {
        const sd = fn.selfdestructCalls[0];
        findings.push({
          ruleId: 'CR-VERIFIED-SELFDESTRUCT',
          findingCode: 'CR-VERIFIED-SELFDESTRUCT',
          title: 'Selfdestruct Opcode Usage Detected',
          severity: 'high',
          confidence: 'high',
          verificationTier: 'verified',
          category: 'dangerous-opcodes',
          description: `AST analysis verified that '${fn.name}' invokes selfdestruct (line ${sd.location.line}, col ${sd.location.column}), which is deprecated post-Dencun and poses catastrophic termination risk.`,
          affectedContract: contract.name,
          affectedFunction: fn.name,
          functionName: fn.name,
          sourceFile: fn.sourceFile,
          line: sd.location.line,
          column: sd.location.column,
          lineStart: sd.location.line,
          lineEnd: sd.location.line,
          evidence: getSnippetLines(lines, sd.location.line, 1),
          attackScenario:
            'Unauthorized or accidental execution of selfdestruct sends all contract ETH to the beneficiary and can permanently break dependent protocol integrations.',
          remediation:
            'Remove selfdestruct and use pausable or withdrawal recovery patterns instead.',
          analysisTool: 'solc-ast',
          analysisMethod: 'ast',
          compilerInfo,
          detectedAt: now,
        });
      }
    }
  }

  return findings;
}

/**
 * Executes ChainRelease's multi-layer security analysis pipeline:
 * 1. Slither CLI (when available -> verified, analysisMethod: 'slither')
 * 2. Solidity compiler diagnostics (analysisMethod: 'compiler-diagnostic')
 * 3. Real Solidity AST analysis engine (AST normalizer + CFG + Call Graph + DFG -> analysisMethod: 'ast')
 * 4. Heuristic pattern checks (explicitly labeled analysisMethod: 'heuristic', verificationTier: 'heuristic')
 */
export async function analyzeSoliditySecurity(options: {
  sourceCode: string;
  contractName: string;
  compilerVersion?: string;
  slitherBin?: string;
  requireSlither?: boolean;
  slitherLimits?: HarnessResourceLimits;
  compiled?: CompiledContractResult;
  compileOptions?: CompileSolidityOptions;
  dependencies?: ResolvedDependencyRecord[];
  protocolCategory?: string;
}): Promise<SecurityAnalysisResult> {
  const now = new Date().toISOString();
  const lines = options.sourceCode.split('\n');
  const lineOffsets = buildLineOffsetTable(options.sourceCode);
  const toolsUsed: string[] = ['solc-ast', 'heuristics'];
  const findings: DetectedSecurityFinding[] = [];

  let compiled: CompiledContractResult;
  if (options.compiled) {
    compiled = options.compiled;
  } else {
    const requested = options.compilerVersion
      ? normalizeCompilerVersion(options.compilerVersion)
      : '0.8.24';
    if (requested === '0.8.24' || options.compileOptions?.compilerOverrides) {
      compiled = compileSolidityContract(
        options.sourceCode,
        options.contractName,
        options.compilerVersion,
        options.compileOptions,
      );
    } else {
      compiled = await compileSolidityWithManager({
        sourceCode: options.sourceCode,
        targetContractName: options.contractName,
        compilerVersion: options.compilerVersion,
        additionalSources: options.compileOptions?.additionalSources,
      });
    }
  }

  const compilerInfo: FindingCompilerInfo = {
    compilerVersion: compiled.compilerVersion,
    compilerCommit: extractCommitFromVersion(compiled.compilerVersion),
  };

  // 1. Optional Slither execution (isolated with timeout/CPU/env limits)
  let slitherStatus: SecurityAnalysisResult['slitherStatus'] = 'skipped';
  let slitherError: string | undefined;
  if (options.slitherBin) {
    const slitherResult = await tryRunSlither(
      options.sourceCode,
      options.slitherBin,
      compiled.contractName,
      compiled.compilerVersion,
      {
        additionalSources: options.compileOptions?.additionalSources,
        limits: options.slitherLimits,
      },
    );
    slitherStatus = slitherResult.status;
    slitherError = slitherResult.error;
    if (slitherResult.status === 'executed') {
      toolsUsed.unshift('slither');
      findings.push(...slitherResult.findings);
    } else if (options.requireSlither) {
      throw new Error(
        `Required Slither analysis failed (status=${slitherResult.status}): ${slitherResult.error ?? 'unknown error'}`,
      );
    }
  }

  // 2. Verified compiler diagnostics
  for (const diag of compiled.diagnostics) {
    if (diag.severity === 'warning') {
      const startPos = diag.sourceLocation
        ? offsetToLineColumn(lineOffsets, diag.sourceLocation.start)
        : null;
      const endPos = diag.sourceLocation
        ? offsetToLineColumn(lineOffsets, diag.sourceLocation.end)
        : null;
      findings.push({
        ruleId: 'SOLC-WARN',
        findingCode: 'SOLC-WARN',
        title: 'Solidity Compiler Warning',
        severity: 'low',
        confidence: 'high',
        verificationTier: 'verified',
        category: 'compiler-diagnostic',
        description: diag.message,
        affectedContract: compiled.contractName,
        affectedFunction: null,
        functionName: null,
        sourceFile: 'Contract.sol',
        line: startPos?.line ?? null,
        column: startPos?.column ?? null,
        lineStart: startPos?.line ?? null,
        lineEnd: endPos?.line ?? null,
        evidence: diag.formattedMessage.trim(),
        attackScenario:
          'Unresolved compiler warnings often indicate dead code, shadowed variables, or unsafe language constructs that can mask logic bugs.',
        remediation: 'Resolve the Solidity compiler warning before production release.',
        analysisTool: 'solc',
        analysisMethod: 'compiler-diagnostic',
        compilerInfo,
        detectedAt: now,
      });
    }
  }

  // 3. Real AST-based verified checks (via normalized AST + CFG + Call Graph + Data-Flow engine)
  let astAnalysis: AstAnalysisReport | undefined;
  const astMap: Record<string, unknown> =
    compiled.asts && Object.keys(compiled.asts).length > 0
      ? compiled.asts
      : compiled.ast
        ? { 'Contract.sol': compiled.ast }
        : {};
  const sourceMap: Record<string, string> = {
    'Contract.sol': options.sourceCode,
    ...(options.compileOptions?.additionalSources ?? {}),
  };

  let protocolAnalysis: ProtocolAnalysisReport | undefined;
  if (Object.keys(astMap).length > 0) {
    astAnalysis = analyzeSolidityAst(astMap, sourceMap);
    findings.push(...runAstEngineChecks(astAnalysis, sourceMap, compilerInfo, now));
    findings.push(
      ...runExtendedSecurityRules({
        astAnalysis,
        rawAstsByFile: astMap,
        sourcesByFile: sourceMap,
        compilerInfo,
        dependencies: options.dependencies,
        now,
      }),
    );
    const proto = runProtocolAwareAnalysis({
      abi: compiled.abi,
      sourceCode: options.sourceCode,
      runtimeBytecode: compiled.runtimeBytecode,
      contractName: compiled.contractName,
      astAnalysis,
      compilerInfo,
      userSelectedCategory: options.protocolCategory,
      now,
    });
    protocolAnalysis = proto.report;
    findings.push(...proto.findings);
  }

  // 4. Heuristic checks (explicitly labeled analysisMethod: 'heuristic', verificationTier: 'heuristic')
  const parsedFunctions = extractFunctionsFromSourceForHeuristics(options.sourceCode);
  for (const fn of parsedFunctions) {
    const extCallMatch = /\.(call|delegatecall|send)\s*(\{[^}]*\})?\s*\(/.exec(fn.body);
    if (extCallMatch) {
      const assignsReturn = /\(\s*bool\s+[A-Za-z0-9_]+/.test(fn.body);
      if (!assignsReturn) {
        findings.push({
          ruleId: 'CR-HEUR-UNCHECKED-CALL',
          findingCode: 'CR-HEUR-UNCHECKED-CALL',
          title: 'Potentially Unchecked Low-Level Call Return Value',
          severity: 'medium',
          confidence: 'medium',
          verificationTier: 'heuristic',
          category: 'external-calls',
          description: `Heuristic check: Function '${fn.name}' executes a low-level call whose boolean success flag may not be captured and verified.`,
          affectedContract: compiled.contractName,
          affectedFunction: fn.name,
          functionName: fn.name,
          sourceFile: 'Contract.sol',
          line: fn.startLine,
          column: 1,
          lineStart: fn.startLine,
          lineEnd: fn.endLine,
          evidence: getSnippetLines(lines, fn.startLine + 1, 2),
          attackScenario:
            'A failed low-level call silently returns false without reverting, leaving accounting state inconsistent with actual ETH/token transfers.',
          remediation: 'Capture `(bool ok, ) = target.call(...)` and explicitly revert if `!ok`.',
          analysisTool: 'heuristics',
          analysisMethod: 'heuristic',
          compilerInfo,
          detectedAt: now,
        });
      }
    }

    if (/\btx\.origin\b/.test(fn.body)) {
      findings.push({
        ruleId: 'CR-HEUR-TX-ORIGIN',
        findingCode: 'CR-HEUR-TX-ORIGIN',
        title: 'Authorization Relies on tx.origin',
        severity: 'high',
        confidence: 'high',
        verificationTier: 'heuristic',
        category: 'access-control',
        description: `Heuristic check: Function '${fn.name}' references tx.origin, making it vulnerable to phishing/relay attacks from malicious intermediary contracts.`,
        affectedContract: compiled.contractName,
        affectedFunction: fn.name,
        functionName: fn.name,
        sourceFile: 'Contract.sol',
        line: fn.startLine,
        column: 1,
        lineStart: fn.startLine,
        lineEnd: fn.endLine,
        evidence: getSnippetLines(lines, fn.startLine + 1, 2),
        attackScenario:
          'A malicious contract tricks an authorized EOA into signing a transaction that forwards a call to this contract, passing tx.origin checks.',
        remediation:
          'Use `msg.sender` with explicit role checks (`onlyOwner` / `AccessControl`) instead of `tx.origin`.',
        analysisTool: 'heuristics',
        analysisMethod: 'heuristic',
        compilerInfo,
        detectedAt: now,
      });
    }

    const isExternalOrPublic =
      /\b(external|public)\b/.test(fn.header) && !/\b(view|pure)\b/.test(fn.header);
    const looksPrivileged =
      /^(emergency|admin|sweep|rescue|mint|burn|pause|unpause|upgrade|set[A-Z]|transferOwnership)/i.test(
        fn.name,
      );
    const hasModifierOrSenderGuard =
      /\bonly[A-Za-z0-9_]+\b|\brequire\s*\(\s*msg\.sender\b|\bif\s*\(\s*msg\.sender\b|_checkRole|_checkOwner/i.test(
        fn.header + fn.body,
      );

    if (isExternalOrPublic && looksPrivileged && !hasModifierOrSenderGuard) {
      findings.push({
        ruleId: 'CR-HEUR-UNPROTECTED-PRIVILEGED',
        findingCode: 'CR-HEUR-UNPROTECTED-PRIVILEGED',
        title: 'Privileged Function Lacks Explicit Access Control Guard',
        severity: 'critical',
        confidence: 'medium',
        verificationTier: 'heuristic',
        category: 'access-control',
        description: `Heuristic analysis flagged '${fn.name}' as a privileged state-mutating entry point without an explicit access-control modifier or msg.sender check.`,
        affectedContract: compiled.contractName,
        affectedFunction: fn.name,
        functionName: fn.name,
        sourceFile: 'Contract.sol',
        line: fn.startLine,
        column: 1,
        lineStart: fn.startLine,
        lineEnd: fn.endLine,
        evidence: getSnippetLines(lines, fn.startLine, 2),
        attackScenario:
          'Any unprivileged external account can invoke this sensitive administrative function to alter protocol parameters or drain funds.',
        remediation:
          'Restrict privileged functions using OpenZeppelin Ownable (`onlyOwner`) or AccessControl (`onlyRole(...)`).',
        analysisTool: 'heuristics',
        analysisMethod: 'heuristic',
        compilerInfo,
        detectedAt: now,
      });
    }
  }

  const pragmaMatch = /pragma\s+solidity\s+([^;]+);/.exec(options.sourceCode);
  if (pragmaMatch && /\^/.test(pragmaMatch[1])) {
    const pos = offsetToLineColumn(lineOffsets, pragmaMatch.index);
    findings.push({
      ruleId: 'CR-HEUR-FLOATING-PRAGMA',
      findingCode: 'CR-HEUR-FLOATING-PRAGMA',
      title: 'Floating Solidity Pragma Specified',
      severity: 'informational',
      confidence: 'high',
      verificationTier: 'heuristic',
      category: 'compiler-hygiene',
      description: `Heuristic check: Contract uses a floating pragma (${pragmaMatch[1].trim()}), which can allow compilation with unintended compiler versions.`,
      affectedContract: compiled.contractName,
      affectedFunction: null,
      functionName: null,
      sourceFile: 'Contract.sol',
      line: pos.line,
      column: pos.column,
      lineStart: pos.line,
      lineEnd: pos.line,
      evidence: `${pos.line}: ${lines[pos.line - 1]}`,
      attackScenario:
        'Deploying with an unintended compiler version can introduce breaking semantic differences or known compiler bugs.',
      remediation:
        'Lock the Solidity pragma to an exact tested version (e.g., `pragma solidity 0.8.24;`) for deterministic builds.',
      analysisTool: 'heuristics',
      analysisMethod: 'heuristic',
      compilerInfo,
      detectedAt: now,
    });
  }

  const finalFindings =
    slitherStatus === 'executed' ? deduplicateSecurityFindings(findings) : findings;

  const summary: ScanSummaryCounts = {
    total: finalFindings.length,
    critical: finalFindings.filter((f) => f.severity === 'critical').length,
    high: finalFindings.filter((f) => f.severity === 'high').length,
    medium: finalFindings.filter((f) => f.severity === 'medium').length,
    low: finalFindings.filter((f) => f.severity === 'low').length,
    informational: finalFindings.filter((f) => f.severity === 'informational').length,
    verifiedCount: finalFindings.filter((f) => f.verificationTier === 'verified').length,
    heuristicCount: finalFindings.filter((f) => f.verificationTier === 'heuristic').length,
  };

  return {
    toolsUsed,
    findings: finalFindings,
    summary,
    disclaimer: SECURITY_ANALYSIS_DISCLAIMER,
    slitherStatus,
    ...(slitherError ? { slitherError } : {}),
    astAnalysis,
    protocolAnalysis,
  };
}
