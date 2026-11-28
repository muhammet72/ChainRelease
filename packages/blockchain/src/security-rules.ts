import type { FindingConfidence, FindingSeverity } from '@chainrelease/shared';
import type {
  AnalyzedContractInfo,
  AnalyzedFunctionInfo,
  AstAnalysisReport,
  NormalizedAstNode,
} from './ast-engine';
import { computeSourceLocation, buildLineOffsetTable, normalizeSolcAst } from './ast-engine';
import {
  compareSemver,
  getKnownCompilerBugs,
  normalizeCompilerVersion,
} from './compiler-catalogue';
import type { ResolvedDependencyRecord } from './project-resolver';
import type {
  AnalysisMethod,
  DetectedSecurityFinding,
  FindingCompilerInfo,
} from './security-analyzer';

export type SecurityRuleCategory =
  | 'access-control'
  | 'reentrancy'
  | 'arithmetic'
  | 'external-interactions'
  | 'signature-security'
  | 'denial-of-service'
  | 'other-security';

export interface SecurityRuleDefinition {
  ruleId: string;
  category: SecurityRuleCategory;
  title: string;
  severity: FindingSeverity;
  confidence: FindingConfidence;
  analysisMethod: AnalysisMethod;
  versionCompatibility: string;
  description: string;
  remediation: string;
}

export const SECURITY_RULE_CATALOG: SecurityRuleDefinition[] = [
  // A. Access Control
  {
    ruleId: 'CR-AC-MISSING-GUARD',
    category: 'access-control',
    title: 'Missing Access Control on Sensitive State Mutation',
    severity: 'critical',
    confidence: 'high',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: 'External/public function mutates sensitive administrative state without an access-control modifier or msg.sender guard.',
    remediation: 'Add an explicit access-control modifier (e.g., `onlyOwner` or `onlyRole(...)`) or `require(msg.sender == admin)` check.',
  },
  {
    ruleId: 'CR-AC-TX-ORIGIN',
    category: 'access-control',
    title: 'Incorrect Authorization via tx.origin (AST)',
    severity: 'high',
    confidence: 'high',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: 'AST analysis verified tx.origin usage inside an authorization check or modifier, enabling phishing/relay attacks.',
    remediation: 'Replace `tx.origin` with `msg.sender` for authorization.',
  },
  {
    ruleId: 'CR-AC-ROLE-ADMIN',
    category: 'access-control',
    title: 'Unprotected Role Administration Function',
    severity: 'critical',
    confidence: 'high',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: 'Role management entry point (`grantRole`, `revokeRole`, `setRoleAdmin`, `addAdmin`) lacks access control.',
    remediation: 'Restrict role administration functions to `DEFAULT_ADMIN_ROLE` or equivalent owner/governance guard.',
  },
  {
    ruleId: 'CR-AC-OWNERSHIP-SINGLE-STEP',
    category: 'access-control',
    title: 'Single-Step Ownership Transfer Without Zero-Address Validation',
    severity: 'medium',
    confidence: 'medium',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: 'Ownership transfer overwrites `owner` directly without zero-address check or two-step acceptance (`Ownable2Step`).',
    remediation: 'Use OpenZeppelin `Ownable2Step` and reject `newOwner == address(0)`.',
  },
  {
    ruleId: 'CR-VERIFIED-UNPROTECTED-INIT',
    category: 'access-control',
    title: 'Upgradeable Initializer Missing Protection Modifier',
    severity: 'critical',
    confidence: 'high',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: 'Public/external `initialize()` lacks `initializer` or `reinitializer` modifier.',
    remediation: 'Inherit OpenZeppelin `Initializable` and apply the `initializer` modifier.',
  },

  // B. Reentrancy
  {
    ruleId: 'CR-VERIFIED-REENTRANCY',
    category: 'reentrancy',
    title: 'State Mutation After External Call (Reentrancy Risk)',
    severity: 'critical',
    confidence: 'high',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: 'AST/CFG/CallGraph analysis verified state modification after an external call without `nonReentrant`.',
    remediation: 'Follow Checks-Effects-Interactions and apply `ReentrancyGuard.nonReentrant`.',
  },
  {
    ruleId: 'CR-REENT-READ-ONLY',
    category: 'reentrancy',
    title: 'Potential Read-Only Reentrancy Pattern',
    severity: 'high',
    confidence: 'medium',
    analysisMethod: 'heuristic',
    versionCompatibility: '>=0.4.0',
    description: 'Contract performs external calls before state updates while exposing a `view` pricing/share getter reading that same state variable.',
    remediation: 'Update state before external calls and guard or check reentrancy lock status in critical view getters if integrated externally.',
  },

  // C. Arithmetic
  {
    ruleId: 'CR-ARITH-LEGACY-OVERFLOW',
    category: 'arithmetic',
    title: 'Legacy Unchecked Arithmetic (<0.8.0 Without SafeMath)',
    severity: 'high',
    confidence: 'high',
    analysisMethod: 'ast',
    versionCompatibility: '0.4.0 - 0.7.6',
    description: 'Solidity <0.8.0 performs wrapping arithmetic; raw `+`, `-`, or `*` detected without SafeMath.',
    remediation: 'Upgrade to Solidity >=0.8.0 or use OpenZeppelin `SafeMath` for all arithmetic.',
  },
  {
    ruleId: 'CR-ARITH-UNSAFE-UNCHECKED',
    category: 'arithmetic',
    title: 'Unsafe unchecked Arithmetic Block on State or External Input',
    severity: 'medium',
    confidence: 'medium',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.8.0',
    description: '`unchecked` block performs arithmetic on state variables or tainted inputs, bypassing Solidity 0.8 overflow checks.',
    remediation: 'Restrict `unchecked` blocks to provably bounded loop counters (`++i`) or add explicit bounds checks.',
  },
  {
    ruleId: 'CR-ARITH-DIV-BEFORE-MUL',
    category: 'arithmetic',
    title: 'Division Before Multiplication (Integer Precision Loss)',
    severity: 'medium',
    confidence: 'high',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: 'AST verified integer division performed prior to multiplication, truncating intermediate precision.',
    remediation: 'Perform multiplication before division (e.g., `(a * b) / c`) or use fixed-point libraries (`Math.mulDiv`).',
  },
  {
    ruleId: 'CR-ARITH-DIV-ZERO',
    category: 'arithmetic',
    title: 'Division or Modulo by Unchecked External Input',
    severity: 'medium',
    confidence: 'medium',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: 'Divisor in `/` or `%` is tainted by an external parameter with no visible non-zero check.',
    remediation: 'Validate `require(divisor > 0, "Zero divisor")` before dividing.',
  },
  {
    ruleId: 'CR-ARITH-ROUNDING',
    category: 'arithmetic',
    title: 'Potential Rounding Truncation to Zero in Share/Fee Calculation',
    severity: 'low',
    confidence: 'low',
    analysisMethod: 'heuristic',
    versionCompatibility: '>=0.4.0',
    description: 'Heuristic: Integer division in share/mint/fee calculation may round down to zero for small inputs.',
    remediation: 'Enforce minimum share/amount checks (`require(shares > 0)`) and round in favor of the protocol.',
  },

  // D. External Interactions
  {
    ruleId: 'CR-EXT-UNCHECKED-RETURN',
    category: 'external-interactions',
    title: 'Unchecked Low-Level Call Return Value (AST)',
    severity: 'high',
    confidence: 'high',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: 'AST verified a low-level `.call`, `.delegatecall`, or `.send` whose boolean return value is discarded.',
    remediation: 'Capture `(bool ok, ) = target.call(...)` and revert on `!ok`.',
  },
  {
    ruleId: 'CR-VERIFIED-DELEGATECALL',
    category: 'external-interactions',
    title: 'Low-Level delegatecall Usage Detected',
    severity: 'high',
    confidence: 'high',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: 'AST + DFG verified low-level delegatecall (elevated to critical when target is tainted and unguarded).',
    remediation: 'Restrict delegatecall targets to immutable or access-controlled verified implementations.',
  },
  {
    ruleId: 'CR-EXT-UNTRUSTED-CALL',
    category: 'external-interactions',
    title: 'Untrusted External Call to Tainted Target Address',
    severity: 'high',
    confidence: 'high',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: 'AST + DFG traced an external call target directly to an unguarded external function parameter.',
    remediation: 'Whitelist allowed external targets or restrict callers via access control.',
  },
  {
    ruleId: 'CR-EXT-UNSAFE-LOWLEVEL',
    category: 'external-interactions',
    title: 'Hardcoded 2300 Gas Stipend via .transfer() / .send()',
    severity: 'low',
    confidence: 'high',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: 'AST verified `.transfer()` or `.send()`, which forwards only 2300 gas and fails with smart-contract wallets.',
    remediation: 'Use `.call{value: amount}("")` with Checks-Effects-Interactions and `nonReentrant`.',
  },

  // E. Signature Security
  {
    ruleId: 'CR-SIG-REPLAY',
    category: 'signature-security',
    title: 'Signature Replay Risk (Missing Nonce or Consumed-Hash Tracking)',
    severity: 'critical',
    confidence: 'medium',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: 'Function verifies a signature via `ecrecover`/`recover` without tracking a nonce or consumed digest in state.',
    remediation: 'Include a per-user monotonic `nonce` or `mapping(bytes32 => bool) usedDigests` and mark it consumed before effects.',
  },
  {
    ruleId: 'CR-SIG-NO-DOMAIN-SEP',
    category: 'signature-security',
    title: 'Missing EIP-712 Domain Separator / Chain ID Binding',
    severity: 'high',
    confidence: 'medium',
    analysisMethod: 'heuristic',
    versionCompatibility: '>=0.4.0',
    description: 'Signature verification lacks `DOMAIN_SEPARATOR`, `block.chainid`, or `EIP712._hashTypedDataV4`, risking cross-chain/cross-contract replay.',
    remediation: 'Use OpenZeppelin `EIP712` with `block.chainid` and `address(this)` in the domain separator.',
  },
  {
    ruleId: 'CR-SIG-ECRECOVER-ZERO',
    category: 'signature-security',
    title: 'Unchecked ecrecover Zero-Address Return',
    severity: 'high',
    confidence: 'high',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: '`ecrecover` returns `address(0)` on invalid signatures; no `!= address(0)` guard was detected.',
    remediation: 'Explicitly check `require(signer != address(0), "Invalid signature")` or use OpenZeppelin `ECDSA.recover`.',
  },
  {
    ruleId: 'CR-SIG-MALLEABILITY',
    category: 'signature-security',
    title: 'Raw ecrecover ECDSA Signature Malleability Risk',
    severity: 'medium',
    confidence: 'medium',
    analysisMethod: 'heuristic',
    versionCompatibility: '>=0.4.0',
    description: 'Direct `ecrecover` usage without EIP-2 upper-half `s` check allows malleable duplicate signatures.',
    remediation: 'Use OpenZeppelin `ECDSA.recover` which enforces canonical `s` values.',
  },

  // F. Denial of Service
  {
    ruleId: 'CR-DOS-UNBOUNDED-LOOP',
    category: 'denial-of-service',
    title: 'Unbounded Loop Over Dynamic Storage Array',
    severity: 'medium',
    confidence: 'high',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: 'Loop condition iterates over `.length` of a storage array without a fixed iteration cap, risking block gas limit DoS.',
    remediation: 'Implement pagination (`offset`, `limit`) or pull-based accounting instead of iterating over unbounded storage arrays.',
  },
  {
    ruleId: 'CR-DOS-EXTERNAL-CALL-LOOP',
    category: 'denial-of-service',
    title: 'External Call Inside Loop (Gas Griefing / Revert Dependency)',
    severity: 'high',
    confidence: 'high',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: 'AST/CFG verified an external call executed inside a loop; a single reverting or gas-griefing recipient blocks the entire transaction.',
    remediation: 'Replace push-in-loop payouts with a pull-payment withdrawal pattern.',
  },
  {
    ruleId: 'CR-DOS-PUSH-WITHDRAWAL',
    category: 'denial-of-service',
    title: 'Push-Over-Pull Withdrawal Blocking Pattern',
    severity: 'medium',
    confidence: 'medium',
    analysisMethod: 'heuristic',
    versionCompatibility: '>=0.4.0',
    description: 'Function pushes ETH directly to a prior/stored recipient (e.g., `highestBidder`, `prevOwner`) before updating state, allowing a reverting receiver to brick updates.',
    remediation: 'Record pending withdrawals in a mapping and let recipients withdraw asynchronously (pull-over-push).',
  },

  // G. Other Security Areas
  {
    ruleId: 'CR-MISC-WEAK-RANDOMNESS',
    category: 'other-security',
    title: 'Predictable On-Chain Randomness Source',
    severity: 'high',
    confidence: 'high',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: 'AST verified `block.timestamp`, `block.difficulty`, `block.prevrandao`, or `blockhash` used in randomness calculation.',
    remediation: 'Use Chainlink VRF or a commit-reveal scheme instead of manipulable block attributes.',
  },
  {
    ruleId: 'CR-MISC-TIMESTAMP-DEP',
    category: 'other-security',
    title: 'Block Timestamp Dependence in Control Flow',
    severity: 'low',
    confidence: 'medium',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: 'AST verified `block.timestamp` used in an `if` condition or `require` guard; validators can bias timestamps slightly.',
    remediation: 'Ensure time-sensitive logic tolerates ~15s drift or uses block numbers where appropriate.',
  },
  {
    ruleId: 'CR-MISC-SPOT-ORACLE',
    category: 'other-security',
    title: 'Spot-Price / Reserve Oracle Manipulation Risk',
    severity: 'high',
    confidence: 'medium',
    analysisMethod: 'heuristic',
    versionCompatibility: '>=0.4.0',
    description: 'Heuristic: Price/valuation logic reads spot DEX reserves (`getReserves()`) directly, which is manipulable within a single transaction.',
    remediation: 'Use time-weighted average prices (TWAP) or decentralized price feeds (e.g., Chainlink with staleness/round checks).',
  },
  {
    ruleId: 'CR-MISC-FLASHLOAN-BALANCE',
    category: 'other-security',
    title: 'Flash-Loan-Sensitive Spot Balance Dependency',
    severity: 'medium',
    confidence: 'medium',
    analysisMethod: 'heuristic',
    versionCompatibility: '>=0.4.0',
    description: 'Heuristic: Mint/borrow/share/reward logic relies on live `balanceOf(address(this))` or `address(this).balance`, which can be inflated via flash loans or forced ETH.',
    remediation: 'Track internal accounting balances separately from raw contract balances and validate invariants.',
  },
  {
    ruleId: 'CR-MISC-UNSAFE-ERC20',
    category: 'other-security',
    title: 'Unsafe ERC-20 transfer/transferFrom Return Value Assumption',
    severity: 'medium',
    confidence: 'high',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: 'AST verified a high-level `.transfer()` or `.transferFrom()` call whose boolean return value is ignored (fails silently on non-reverting tokens or reverts on USDT-style tokens).',
    remediation: 'Use OpenZeppelin `SafeERC20.safeTransfer` / `safeTransferFrom`.',
  },
  {
    ruleId: 'CR-MISC-STORAGE-COLLISION',
    category: 'other-security',
    title: 'Upgradeable Contract Missing Storage Gap (__gap)',
    severity: 'medium',
    confidence: 'medium',
    analysisMethod: 'heuristic',
    versionCompatibility: '>=0.4.0',
    description: 'Heuristic: Upgradeable contract (with `initialize` or `delegatecall`) declares state variables without a `__gap` array or EIP-7201 namespaced storage.',
    remediation: 'Reserve storage slots with `uint256[50] private __gap;` or use EIP-7201 namespaced storage layouts.',
  },
  {
    ruleId: 'CR-MISC-DANGEROUS-FALLBACK',
    category: 'other-security',
    title: 'Dangerous fallback/receive Logic (External Call or Sensitive State Write)',
    severity: 'high',
    confidence: 'high',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: 'AST verified that `fallback()` or `receive()` mutates sensitive state or executes an external call.',
    remediation: 'Keep `receive()`/`fallback()` minimal (or revert) and isolate proxy forwarding to audited EIP-1967 implementations.',
  },
  {
    ruleId: 'CR-MISC-COMPILER-BUG',
    category: 'other-security',
    title: 'Known High-Severity Solidity Compiler Bug for Selected Version',
    severity: 'medium',
    confidence: 'high',
    analysisMethod: 'ast',
    versionCompatibility: '>=0.4.0',
    description: 'Official Ethereum Solidity bug database lists high-severity compiler bugs affecting the exact compiled version.',
    remediation: 'Upgrade to a patched Solidity compiler release where the reported compiler bug is fixed.',
  },
  {
    ruleId: 'CR-MISC-DEPENDENCY-SECURITY',
    category: 'other-security',
    title: 'Deprecated or Unpinned Dependency Version Detected',
    severity: 'medium',
    confidence: 'medium',
    analysisMethod: 'heuristic',
    versionCompatibility: '>=0.4.0',
    description: 'Resolved project dependency uses an unpinned wildcard or legacy OpenZeppelin version (<4.9.0) with known advisories.',
    remediation: 'Pin dependencies in a lockfile and upgrade to a currently supported release (e.g., OpenZeppelin >=4.9.6 or >=5.1.0).',
  },
];

const ADMIN_STATE_PATTERN =
  /^(owner|admin|guardian|pauser|implementation|impl|proxy|beacon|treasury|fee|feeBps|paused|role|roles|signer|minter)$/i;

const ROLE_ADMIN_FN_PATTERN =
  /^(grantRole|revokeRole|setRoleAdmin|addAdmin|removeAdmin|setAdmin|setGuardian|setMinter)$/i;

const OWNERSHIP_TRANSFER_FN_PATTERN = /^(transferOwnership|setOwner|changeOwner)$/i;

const VIEW_PRICING_FN_PATTERN =
  /^(getPrice|getRate|pricePerShare|getSharePrice|virtualPrice|get_virtual_price|exchangeRate|totalAssets|convertToAssets)$/i;

function getSnippet(lines: string[], lineNum: number, radius = 1): string {
  const start = Math.max(0, lineNum - 1 - radius);
  const end = Math.min(lines.length, lineNum + radius);
  return lines
    .slice(start, end)
    .map((l, idx) => `${start + idx + 1}: ${l}`)
    .join('\n');
}

function walkRawNormalized(
  node: NormalizedAstNode | null | undefined,
  fn: (n: NormalizedAstNode) => void,
): void {
  if (!node) return;
  fn(node);
  for (const c of node.nodes) walkRawNormalized(c, fn);
  for (const c of node.modifiers) walkRawNormalized(c, fn);
  for (const c of node.parameters) walkRawNormalized(c, fn);
  for (const c of node.baseContracts) walkRawNormalized(c, fn);
  walkRawNormalized(node.body, fn);
  for (const c of node.statements) walkRawNormalized(c, fn);
  walkRawNormalized(node.expression, fn);
  walkRawNormalized(node.leftHandSide, fn);
  walkRawNormalized(node.rightHandSide, fn);
  walkRawNormalized(node.leftExpression, fn);
  walkRawNormalized(node.rightExpression, fn);
  walkRawNormalized(node.subExpression, fn);
  walkRawNormalized(node.baseExpression, fn);
  walkRawNormalized(node.indexExpression, fn);
  for (const c of node.arguments) walkRawNormalized(c, fn);
  walkRawNormalized(node.condition, fn);
  walkRawNormalized(node.trueBody, fn);
  walkRawNormalized(node.falseBody, fn);
  walkRawNormalized(node.initializationExpression, fn);
  walkRawNormalized(node.loopExpression, fn);
  walkRawNormalized(node.initialValue, fn);
  for (const c of node.declarations) walkRawNormalized(c, fn);
  for (const c of node.components) walkRawNormalized(c, fn);
  for (const c of node.clauses) walkRawNormalized(c, fn);
}

function getFunctionSourceSlice(source: string, fn: AnalyzedFunctionInfo): string {
  const start = Math.max(0, fn.location.startOffset);
  const end = Math.min(source.length, start + Math.max(0, fn.location.length));
  return source.slice(start, end);
}

export interface ExtendedRuleEngineOptions {
  astAnalysis: AstAnalysisReport;
  rawAstsByFile: Record<string, unknown>;
  sourcesByFile: Record<string, string>;
  compilerInfo: FindingCompilerInfo;
  dependencies?: ResolvedDependencyRecord[];
  now: string;
}

/**
 * Executes the complete general-purpose Solidity security rule suite (Categories A–G)
 * backed by the real AST analysis engine, CFG, DFG, and official compiler bug catalogue.
 */
export function runExtendedSecurityRules(
  options: ExtendedRuleEngineOptions,
): DetectedSecurityFinding[] {
  const { astAnalysis, rawAstsByFile, sourcesByFile, compilerInfo, dependencies, now } = options;
  const findings: DetectedSecurityFinding[] = [];
  const linesByFile = new Map<string, string[]>();
  const lineOffsetsByFile = new Map<string, number[]>();
  const normalizedRoots = new Map<string, NormalizedAstNode>();

  for (const [f, src] of Object.entries(sourcesByFile)) {
    linesByFile.set(f, src.split('\n'));
    lineOffsetsByFile.set(f, buildLineOffsetTable(src));
  }
  for (const [f, raw] of Object.entries(rawAstsByFile)) {
    const root = normalizeSolcAst(raw);
    if (root) normalizedRoots.set(f, root);
  }

  const normalizedSolc = normalizeCompilerVersion(compilerInfo.compilerVersion);
  const isLegacyArithmeticVersion =
    /^\d+\.\d+\.\d+$/.test(normalizedSolc) && compareSemver(normalizedSolc, '0.8.0') < 0;

  const pushFinding = (
    ruleId: string,
    contractName: string,
    fnName: string | null,
    file: string,
    line: number,
    column: number,
    endLine: number,
    description: string,
    attackScenario: string,
    overrides?: {
      severity?: FindingSeverity;
      confidence?: FindingConfidence;
      evidence?: string;
    },
  ) => {
    const def = SECURITY_RULE_CATALOG.find((r) => r.ruleId === ruleId);
    if (!def) return;
    const lines = linesByFile.get(file) ?? [];
    findings.push({
      ruleId: def.ruleId,
      findingCode: def.ruleId,
      title: def.title,
      severity: overrides?.severity ?? def.severity,
      confidence: overrides?.confidence ?? def.confidence,
      verificationTier: def.analysisMethod === 'ast' ? 'verified' : 'heuristic',
      category: def.category,
      description,
      affectedContract: contractName,
      affectedFunction: fnName,
      functionName: fnName,
      sourceFile: file,
      line,
      column,
      lineStart: line,
      lineEnd: endLine,
      evidence: overrides?.evidence ?? getSnippet(lines, line, 1),
      attackScenario,
      remediation: def.remediation,
      analysisTool: def.analysisMethod === 'ast' ? 'solc-ast' : 'heuristics',
      analysisMethod: def.analysisMethod,
      compilerInfo,
      detectedAt: now,
    });
  };

  // Map normalized FunctionDefinition AST nodes by contractName.fnName for deep statement checks
  const rawFnNodeMap = new Map<string, NormalizedAstNode>();
  const rawContractNodeMap = new Map<string, NormalizedAstNode>();
  for (const root of normalizedRoots.values()) {
    for (const cNode of root.nodes) {
      if (cNode.nodeType !== 'ContractDefinition') continue;
      const cName = cNode.name ?? 'UnnamedContract';
      rawContractNodeMap.set(cName, cNode);
      for (const m of cNode.nodes) {
        if (m.nodeType === 'FunctionDefinition') {
          const fName = m.name || (m.kind === 'constructor' ? 'constructor' : m.kind ?? 'fallback');
          rawFnNodeMap.set(`${cName}.${fName}`, m);
        }
      }
    }
  }

  for (const contract of astAnalysis.contracts) {
    const file = contract.sourceFile;
    const src = sourcesByFile[file] ?? '';
    const lineOffsets = lineOffsetsByFile.get(file) ?? [0];
    const stateVarNames = new Set(contract.stateVariables.map((v) => v.name));
    const hasSafeMath = /\busing\s+SafeMath\s+for\b/i.test(src);

    // Track state variables mutated after external calls (for Read-Only Reentrancy detection)
    const varsMutatedAroundExtCall = new Set<string>();
    for (const fn of contract.functions) {
      if (fn.externalCalls.some((c) => c.callKind !== 'staticcall')) {
        for (const sm of fn.stateModifications) {
          varsMutatedAroundExtCall.add(sm.stateVarName);
        }
      }
    }

    // G: Upgradeable Storage Collision / Missing __gap
    const isUpgradeable =
      contract.functions.some((f) => f.name === 'initialize') ||
      contract.baseContracts.some((b) => /Upgradeable|Initializable|UUPS|Proxy/i.test(b));
    const hasStorageGap = contract.stateVariables.some((v) => /^__gap$/i.test(v.name));
    if (isUpgradeable && contract.stateVariables.length > 0 && !hasStorageGap) {
      pushFinding(
        'CR-MISC-STORAGE-COLLISION',
        contract.name,
        null,
        file,
        contract.location.line,
        contract.location.column,
        contract.location.line,
        `Upgradeable contract '${contract.name}' declares ${contract.stateVariables.length} state variable(s) without a '__gap' storage reservation.`,
        'Adding new state variables to a base upgradeable contract in a future upgrade can shift child storage slots and corrupt live state.',
      );
    }

    for (const fn of contract.functions) {
      const fnKey = `${contract.name}.${fn.name}`;
      const rawFn = rawFnNodeMap.get(fnKey);
      const fnSrc = getFunctionSourceSlice(src, fn);
      const isPublicOrExternal =
        (fn.visibility === 'public' || fn.visibility === 'external') &&
        fn.kind !== 'constructor' &&
        fn.stateMutability !== 'view' &&
        fn.stateMutability !== 'pure';

      // === CATEGORY A: ACCESS CONTROL ===
      if (isPublicOrExternal && !fn.accessControl.hasAccessControl && fn.name !== 'initialize') {
        const adminWrites = fn.stateModifications.filter((m) =>
          ADMIN_STATE_PATTERN.test(m.stateVarName),
        );
        if (ROLE_ADMIN_FN_PATTERN.test(fn.name)) {
          pushFinding(
            'CR-AC-ROLE-ADMIN',
            contract.name,
            fn.name,
            file,
            fn.location.line,
            fn.location.column,
            fn.location.endLine,
            `Role administration function '${fn.name}' is ${fn.visibility} without an access-control modifier or msg.sender check.`,
            'Any unprivileged caller can grant themselves administrative roles and take over the contract.',
          );
        } else if (adminWrites.length > 0) {
          pushFinding(
            'CR-AC-MISSING-GUARD',
            contract.name,
            fn.name,
            file,
            adminWrites[0].location.line,
            adminWrites[0].location.column,
            adminWrites[0].location.endLine,
            `Function '${fn.name}' mutates sensitive administrative state '${adminWrites[0].stateVarName}' without an access-control guard.`,
            'An unauthenticated attacker can invoke this function to overwrite critical protocol state such as owner, admin, fee, or implementation.',
          );
        }
      }

      if (fn.accessControl.usesTxOrigin) {
        pushFinding(
          'CR-AC-TX-ORIGIN',
          contract.name,
          fn.name,
          file,
          fn.location.line,
          fn.location.column,
          fn.location.endLine,
          `AST analysis verified tx.origin usage in '${fn.name}' (or its modifier).`,
          'A malicious contract tricks an authorized EOA into forwarding a call, bypassing tx.origin authorization.',
        );
      }

      if (OWNERSHIP_TRANSFER_FN_PATTERN.test(fn.name) && isPublicOrExternal) {
        const writesOwner = fn.stateModifications.some((m) => /^owner$/i.test(m.stateVarName));
        const hasZeroCheck = /!=\s*address\s*\(\s*0\s*\)|==\s*address\s*\(\s*0\s*\)/.test(fnSrc);
        const hasPendingStep = /pendingOwner|acceptOwnership/i.test(src);
        if (writesOwner && (!hasZeroCheck || !hasPendingStep)) {
          pushFinding(
            'CR-AC-OWNERSHIP-SINGLE-STEP',
            contract.name,
            fn.name,
            file,
            fn.location.line,
            fn.location.column,
            fn.location.endLine,
            `Function '${fn.name}' overwrites 'owner' in a single step${!hasZeroCheck ? ' without checking for address(0)' : ''}.`,
            'A mistyped address or zero address permanently locks administrative control of the contract.',
          );
        }
      }

      // === CATEGORY B: READ-ONLY REENTRANCY ===
      if (
        (fn.stateMutability === 'view' || fn.stateMutability === 'pure') &&
        VIEW_PRICING_FN_PATTERN.test(fn.name) &&
        fn.stateReads.some((r) => varsMutatedAroundExtCall.has(r))
      ) {
        const sharedVar = fn.stateReads.find((r) => varsMutatedAroundExtCall.has(r))!;
        pushFinding(
          'CR-REENT-READ-ONLY',
          contract.name,
          fn.name,
          file,
          fn.location.line,
          fn.location.column,
          fn.location.endLine,
          `View pricing/share getter '${fn.name}' reads '${sharedVar}', which is mutated in a function performing external calls (potential read-only reentrancy).`,
          'During an external callback before state is finalized, a third-party protocol querying this view function observes stale prices/shares and can be drained.',
        );
      }

      // === CATEGORY D: EXTERNAL INTERACTIONS ===
      for (const ec of fn.externalCalls) {
        if (
          (ec.callKind === 'call' || ec.callKind === 'delegatecall' || ec.callKind === 'send') &&
          !ec.isReturnCaptured
        ) {
          pushFinding(
            'CR-EXT-UNCHECKED-RETURN',
            contract.name,
            fn.name,
            file,
            ec.location.line,
            ec.location.column,
            ec.location.endLine,
            `AST verified unchecked return value on low-level '${ec.memberName}' call in '${fn.name}'.`,
            'If the low-level call fails silently, the contract continues execution with inconsistent state.',
          );
        }

        if (
          (ec.callKind === 'call' || ec.callKind === 'high_level_external') &&
          ec.isTargetTainted &&
          ec.taintSources.some((t) => t.startsWith('param:')) &&
          !fn.accessControl.hasAccessControl
        ) {
          pushFinding(
            'CR-EXT-UNTRUSTED-CALL',
            contract.name,
            fn.name,
            file,
            ec.location.line,
            ec.location.column,
            ec.location.endLine,
            `AST/DFG traced external call target '${ec.targetExpression}' in '${fn.name}' to unguarded external parameter(s): ${ec.taintSources.join(', ')}.`,
            'An attacker can supply an arbitrary malicious contract address to hijack callbacks, steal approvals, or manipulate execution.',
          );
        }

        if (ec.callKind === 'transfer' || ec.callKind === 'send') {
          pushFinding(
            'CR-EXT-UNSAFE-LOWLEVEL',
            contract.name,
            fn.name,
            file,
            ec.location.line,
            ec.location.column,
            ec.location.endLine,
            `AST verified '.${ec.callKind}()' in '${fn.name}', which forwards a fixed 2300 gas stipend.`,
            'Recipients using multisigs or smart-contract wallets that require >2300 gas in receive() will revert, permanently blocking payouts.',
          );
        }

        // G: Unsafe ERC-20 transfer / transferFrom return value
        if (
          ec.callKind === 'high_level_external' &&
          (ec.memberName === 'transfer' || ec.memberName === 'transferFrom') &&
          !ec.isReturnCaptured
        ) {
          pushFinding(
            'CR-MISC-UNSAFE-ERC20',
            contract.name,
            fn.name,
            file,
            ec.location.line,
            ec.location.column,
            ec.location.endLine,
            `AST verified ERC-20 '.${ec.memberName}()' in '${fn.name}' without checking its boolean return value.`,
            'Non-reverting ERC-20 tokens return false on failure; ignoring the return value allows users to credit balances without transferring tokens.',
          );
        }
      }

      // === CATEGORY G: DANGEROUS FALLBACK / RECEIVE ===
      if (fn.kind === 'fallback' || fn.kind === 'receive') {
        const hasRiskyOp =
          fn.externalCalls.length > 0 || fn.stateModifications.some((m) => m.isSensitive);
        if (hasRiskyOp) {
          pushFinding(
            'CR-MISC-DANGEROUS-FALLBACK',
            contract.name,
            fn.name,
            file,
            fn.location.line,
            fn.location.column,
            fn.location.endLine,
            `AST verified '${fn.kind}' executes external calls or mutates sensitive state.`,
            'Unexpected ETH transfers or unknown calldata selectors trigger side effects, reentrancy, or unauthorized state changes.',
          );
        }
      }

      // === DEEP AST BODY WALKS (Categories C, E, F, G) ===
      if (rawFn?.body) {
        let reportedLegacyArith = false;
        let reportedDivBeforeMul = false;
        let reportedDivZero = false;
        let reportedUnboundedLoop = false;
        let reportedExtCallLoop = false;
        let reportedWeakRand = false;
        let reportedTimestamp = false;
        let usesEcrecover = false;
        let ecrecoverLine = fn.location.line;
        let ecrecoverCol = fn.location.column;

        const paramNames = new Set(fn.parameters.map((p) => p.name).filter(Boolean));

        const inspectNode = (node: NormalizedAstNode, inUnchecked: boolean, inLoop: boolean) => {
          const loc = computeSourceLocation(node.src, file, lineOffsets);

          if (node.nodeType === 'UncheckedBlock') {
            walkRawNormalized(node, (sub) => {
              if (sub !== node) inspectNode(sub, true, inLoop);
            });
            return;
          }

          if (
            node.nodeType === 'ForStatement' ||
            node.nodeType === 'WhileStatement' ||
            node.nodeType === 'DoWhileStatement'
          ) {
            // F: Unbounded loop over storage array .length
            if (!reportedUnboundedLoop && node.condition) {
              walkRawNormalized(node.condition, (c) => {
                if (
                  !reportedUnboundedLoop &&
                  c.nodeType === 'MemberAccess' &&
                  c.memberName === 'length' &&
                  c.expression?.name &&
                  stateVarNames.has(c.expression.name)
                ) {
                  reportedUnboundedLoop = true;
                  pushFinding(
                    'CR-DOS-UNBOUNDED-LOOP',
                    contract.name,
                    fn.name,
                    file,
                    loc.line,
                    loc.column,
                    loc.endLine,
                    `Loop in '${fn.name}' iterates over unbounded storage array '${c.expression.name}.length'.`,
                    'As the array grows, transaction gas cost exceeds the block gas limit, permanently DoS-ing the function.',
                  );
                }
              });
            }

            // Recurse into loop body with inLoop = true
            walkRawNormalized(node.body, (sub) => {
              if (!reportedExtCallLoop && sub.nodeType === 'FunctionCall') {
                const expr = sub.expression;
                const member =
                  expr?.nodeType === 'FunctionCallOptions'
                    ? expr.expression?.memberName
                    : expr?.memberName;
                if (
                  member === 'call' ||
                  member === 'transfer' ||
                  member === 'send' ||
                  member === 'delegatecall' ||
                  (expr?.nodeType === 'MemberAccess' &&
                    (expr.expression?.typeName ?? '').startsWith('contract '))
                ) {
                  reportedExtCallLoop = true;
                  const cLoc = computeSourceLocation(sub.src, file, lineOffsets);
                  pushFinding(
                    'CR-DOS-EXTERNAL-CALL-LOOP',
                    contract.name,
                    fn.name,
                    file,
                    cLoc.line,
                    cLoc.column,
                    cLoc.endLine,
                    `External call '.${member}()' executed inside a loop in '${fn.name}'.`,
                    'A single malicious or reverting recipient inside the loop causes the entire batch transaction to revert.',
                  );
                }
              }
            });
          }

          // C: Arithmetic checks
          if (node.nodeType === 'BinaryOperation') {
            const op = node.operator ?? '';

            // Legacy <0.8.0 unchecked arithmetic
            if (
              isLegacyArithmeticVersion &&
              !hasSafeMath &&
              !reportedLegacyArith &&
              (op === '+' || op === '-' || op === '*')
            ) {
              reportedLegacyArith = true;
              pushFinding(
                'CR-ARITH-LEGACY-OVERFLOW',
                contract.name,
                fn.name,
                file,
                loc.line,
                loc.column,
                loc.endLine,
                `Legacy Solidity ${normalizedSolc} performs unchecked '${op}' arithmetic in '${fn.name}' without SafeMath.`,
                'An attacker triggers integer overflow or underflow to mint arbitrary balances or bypass balance checks.',
              );
            }

            // Unsafe unchecked block in >=0.8.0 (exclude simple ++i / i + 1 loop increments)
            if (inUnchecked && (op === '+' || op === '-' || op === '*')) {
              const lhsName = node.leftExpression?.name ?? '';
              const rhsName = node.rightExpression?.name ?? '';
              const touchesStateOrParam =
                stateVarNames.has(lhsName) ||
                stateVarNames.has(rhsName) ||
                paramNames.has(lhsName) ||
                paramNames.has(rhsName);
              if (touchesStateOrParam) {
                pushFinding(
                  'CR-ARITH-UNSAFE-UNCHECKED',
                  contract.name,
                  fn.name,
                  file,
                  loc.line,
                  loc.column,
                  loc.endLine,
                  `Unchecked '${op}' arithmetic on state/parameter value inside 'unchecked' block in '${fn.name}'.`,
                  'Wraparound inside an unchecked block can silently underflow balances or overflow supply.',
                );
              }
            }

            // Division before multiplication (unwrapping single-element TupleExpression parentheses)
            const unwrapTuple = (n: NormalizedAstNode | null): NormalizedAstNode | null => {
              let cur = n;
              while (cur?.nodeType === 'TupleExpression' && cur.components.length === 1) {
                cur = cur.components[0];
              }
              return cur;
            };
            const leftOp = unwrapTuple(node.leftExpression);
            const rightOp = unwrapTuple(node.rightExpression);
            if (
              !reportedDivBeforeMul &&
              op === '*' &&
              ((leftOp?.nodeType === 'BinaryOperation' && leftOp.operator === '/') ||
                (rightOp?.nodeType === 'BinaryOperation' && rightOp.operator === '/'))
            ) {
              reportedDivBeforeMul = true;
              pushFinding(
                'CR-ARITH-DIV-BEFORE-MUL',
                contract.name,
                fn.name,
                file,
                loc.line,
                loc.column,
                loc.endLine,
                `AST verified division performed before multiplication in '${fn.name}', causing integer precision loss.`,
                'Intermediate integer truncation can reduce fees/rewards to zero or enable rounding arbitrage.',
              );
            }

            // Division by unchecked tainted parameter
            if (!reportedDivZero && (op === '/' || op === '%')) {
              const rhsName = node.rightExpression?.name;
              if (rhsName && paramNames.has(rhsName)) {
                const guarded = new RegExp(
                  `(?:require|if)\\s*\\([^)]*\\b${rhsName}\\b\\s*(?:>|!=)\\s*0`,
                ).test(fnSrc);
                if (!guarded) {
                  reportedDivZero = true;
                  pushFinding(
                    'CR-ARITH-DIV-ZERO',
                    contract.name,
                    fn.name,
                    file,
                    loc.line,
                    loc.column,
                    loc.endLine,
                    `Divisor '${rhsName}' in '${fn.name}' is an external parameter with no visible non-zero guard.`,
                    'Passing 0 triggers a panic/revert (or unexpected DoS in batch/liquidation paths).',
                  );
                }
              }
            }
          }

          // G: Timestamp dependence in IfStatement / require
          if (
            !reportedTimestamp &&
            (node.nodeType === 'IfStatement' ||
              (node.nodeType === 'FunctionCall' && node.expression?.name === 'require'))
          ) {
            const condNode =
              node.nodeType === 'IfStatement' ? node.condition : (node.arguments[0] ?? null);
            walkRawNormalized(condNode, (c) => {
              if (
                !reportedTimestamp &&
                ((c.nodeType === 'MemberAccess' &&
                  c.expression?.name === 'block' &&
                  c.memberName === 'timestamp') ||
                  (c.nodeType === 'Identifier' && c.name === 'now'))
              ) {
                reportedTimestamp = true;
                const tLoc = computeSourceLocation(c.src, file, lineOffsets);
                pushFinding(
                  'CR-MISC-TIMESTAMP-DEP',
                  contract.name,
                  fn.name,
                  file,
                  tLoc.line,
                  tLoc.column,
                  tLoc.endLine,
                  `AST verified block.timestamp used in control-flow condition in '${fn.name}'.`,
                  'Block producers can bias block.timestamp within a short window to influence deadline or auction outcomes.',
                );
              }
            });
          }

          // G: Predictable randomness (keccak256 over block.timestamp / prevrandao / difficulty / blockhash)
          if (
            !reportedWeakRand &&
            node.nodeType === 'FunctionCall' &&
            node.expression?.name === 'keccak256'
          ) {
            let usesBlockEntropy = false;
            for (const arg of node.arguments) {
              walkRawNormalized(arg, (sub) => {
                if (
                  (sub.nodeType === 'MemberAccess' &&
                    sub.expression?.name === 'block' &&
                    (sub.memberName === 'timestamp' ||
                      sub.memberName === 'difficulty' ||
                      sub.memberName === 'prevrandao' ||
                      sub.memberName === 'number')) ||
                  (sub.nodeType === 'Identifier' && sub.name === 'blockhash')
                ) {
                  usesBlockEntropy = true;
                }
              });
            }
            if (usesBlockEntropy) {
              reportedWeakRand = true;
              pushFinding(
                'CR-MISC-WEAK-RANDOMNESS',
                contract.name,
                fn.name,
                file,
                loc.line,
                loc.column,
                loc.endLine,
                `AST verified keccak256() seeded with predictable block attributes in '${fn.name}'.`,
                'Attackers or validators can precompute or bias the resulting pseudo-random number to win lotteries or mint rare outcomes.',
              );
            }
          }

          // E: Signature verification detection
          if (
            node.nodeType === 'FunctionCall' &&
            (node.expression?.name === 'ecrecover' || node.expression?.memberName === 'recover')
          ) {
            usesEcrecover = true;
            ecrecoverLine = loc.line;
            ecrecoverCol = loc.column;
          }
        };

        walkRawNormalized(rawFn.body, (n) => {
          if (n.nodeType !== 'UncheckedBlock') {
            inspectNode(n, false, false);
          } else {
            inspectNode(n, false, false);
          }
        });

        // E: Signature Security checks
        if (usesEcrecover) {
          const hasNonceOrUsed =
            /\b(nonce|nonces|used|executed|consumed|claimed)\b/i.test(fnSrc) &&
            fn.stateModifications.some((m) =>
              /(nonce|nonces|used|executed|consumed|claimed)/i.test(m.stateVarName),
            );
          if (!hasNonceOrUsed) {
            pushFinding(
              'CR-SIG-REPLAY',
              contract.name,
              fn.name,
              file,
              ecrecoverLine,
              ecrecoverCol,
              ecrecoverLine,
              `Function '${fn.name}' verifies signatures without incrementing a nonce or recording consumed digests in state.`,
              'An attacker can resubmit a previously valid signature repeatedly to replay privileged actions or drain funds.',
            );
          }

          const hasDomainBinding =
            /DOMAIN_SEPARATOR|block\.chainid|_hashTypedDataV4|EIP712/i.test(src);
          if (!hasDomainBinding) {
            pushFinding(
              'CR-SIG-NO-DOMAIN-SEP',
              contract.name,
              fn.name,
              file,
              ecrecoverLine,
              ecrecoverCol,
              ecrecoverLine,
              `Signature verification in '${fn.name}' lacks an EIP-712 DOMAIN_SEPARATOR or block.chainid binding.`,
              'A signature intended for one chain or contract can be replayed on another chain or forked deployment.',
            );
          }

          const isRawEcrecover = /\becrecover\s*\(/.test(fnSrc);
          if (isRawEcrecover) {
            const checksZero = /!=\s*address\s*\(\s*0\s*\)|==\s*address\s*\(\s*0\s*\)/.test(fnSrc);
            if (!checksZero) {
              pushFinding(
                'CR-SIG-ECRECOVER-ZERO',
                contract.name,
                fn.name,
                file,
                ecrecoverLine,
                ecrecoverCol,
                ecrecoverLine,
                `Raw ecrecover() in '${fn.name}' does not verify that the recovered signer is non-zero.`,
                'Malformed signatures make ecrecover return address(0), which can match uninitialized owner/signer slots.',
              );
            }

            const checksEip2S = /0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0/i.test(
              src,
            );
            if (!checksEip2S) {
              pushFinding(
                'CR-SIG-MALLEABILITY',
                contract.name,
                fn.name,
                file,
                ecrecoverLine,
                ecrecoverCol,
                ecrecoverLine,
                `Raw ecrecover() in '${fn.name}' lacks EIP-2 canonical 's' bounds verification.`,
                'An attacker can compute a second valid malleable signature (s\' = n - s) to bypass signature-hash deduplication.',
              );
            }
          }
        }

        // C: Rounding heuristic on share/fee/mint/redeem functions (output > 0 check must appear AFTER division)
        const divIdx = fnSrc.indexOf('/');
        if (
          /(mint|deposit|redeem|withdraw|calculateFee|convertToShares)/i.test(fn.name) &&
          divIdx >= 0 &&
          !/require\s*\([^)]*>\s*0|mulDivUp|Rounding\.Ceil/i.test(fnSrc.slice(divIdx))
        ) {
          pushFinding(
            'CR-ARITH-ROUNDING',
            contract.name,
            fn.name,
            file,
            fn.location.line,
            fn.location.column,
            fn.location.endLine,
            `Function '${fn.name}' performs integer division without a non-zero output guard or explicit rounding direction.`,
            'Small deposits or withdrawals may round down to 0 shares/fees, enabling donation/inflation rounding attacks.',
          );
        }

        // F: Push-over-pull withdrawal blocking heuristic
        if (
          /(highestBidder|prevWinner|previousOwner|refund|payout)/i.test(fnSrc) &&
          fn.externalCalls.some(
            (c) => c.callKind === 'transfer' || c.callKind === 'call',
          ) &&
          !/pendingReturns|claimable|pull/i.test(src)
        ) {
          pushFinding(
            'CR-DOS-PUSH-WITHDRAWAL',
            contract.name,
            fn.name,
            file,
            fn.location.line,
            fn.location.column,
            fn.location.endLine,
            `Function '${fn.name}' pushes ETH directly to a previous recipient before completing state transition.`,
            'A malicious contract recipient that reverts in receive() permanently blocks all subsequent bids or updates.',
          );
        }

        // G: Spot oracle manipulation heuristic
        if (/\.getReserves\s*\(\s*\)/.test(fnSrc) && !/twap|observe|cumulativePrice|latestRoundData/i.test(src)) {
          pushFinding(
            'CR-MISC-SPOT-ORACLE',
            contract.name,
            fn.name,
            file,
            fn.location.line,
            fn.location.column,
            fn.location.endLine,
            `Function '${fn.name}' derives values from spot DEX getReserves() without TWAP or oracle freshness protection.`,
            'An attacker can flash-loan a large swap to skew spot pool reserves within one block and exploit mispriced collateral or minting.',
          );
        }

        // G: Flash-loan-sensitive spot balance heuristic
        if (
          /(mint|borrow|liquidate|vote|claim|reward|price|rate|shares)/i.test(fn.name) &&
          (/(?:address\s*\(\s*this\s*\)\.balance|\.balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\))/.test(
            fnSrc,
          ))
        ) {
          pushFinding(
            'CR-MISC-FLASHLOAN-BALANCE',
            contract.name,
            fn.name,
            file,
            fn.location.line,
            fn.location.column,
            fn.location.endLine,
            `Function '${fn.name}' depends on live contract balance (address(this).balance or balanceOf(address(this))).`,
            'An attacker can temporarily inflate balances via flash loan or forced ETH transfer to manipulate share pricing, voting power, or rewards.',
          );
        }
      }
    }
  }

  // G: Compiler-specific known high-severity bugs from official Solidity bug catalogue
  if (/^\d+\.\d+\.\d+$/.test(normalizedSolc)) {
    const highBugs = getKnownCompilerBugs(normalizedSolc).filter((b) =>
      /high/i.test(b.severity),
    );
    if (highBugs.length > 0) {
      const firstFile = Object.keys(sourcesByFile)[0] ?? 'Contract.sol';
      const firstContract = astAnalysis.contracts[0]?.name ?? 'Contract';
      pushFinding(
        'CR-MISC-COMPILER-BUG',
        firstContract,
        null,
        firstFile,
        1,
        1,
        1,
        `Solidity ${normalizedSolc} has ${highBugs.length} known high-severity compiler bug(s): ${highBugs.slice(0, 3).map((b) => b.name).join(', ')}.`,
        'Affected codegen or optimizer patterns in this compiler release can silently produce incorrect bytecode.',
        {
          evidence: `solc ${compilerInfo.compilerVersion} — known high-severity bugs: ${highBugs.map((b) => `${b.name} (${b.severity})`).join('; ')}`,
        },
      );
    }
  }

  // G: Dependency security (when project dependencies are supplied)
  if (dependencies && dependencies.length > 0) {
    const firstFile = Object.keys(sourcesByFile)[0] ?? 'Contract.sol';
    const firstContract = astAnalysis.contracts[0]?.name ?? 'Contract';
    for (const dep of dependencies) {
      const isWildcard = dep.version === '*' || dep.version === 'latest' || dep.version === 'bundled';
      const isLegacyOz =
        dep.name.includes('openzeppelin') &&
        /^\d+\.\d+\.\d+$/.test(dep.version) &&
        compareSemver(dep.version, '4.9.0') < 0;
      if (isWildcard || isLegacyOz) {
        pushFinding(
          'CR-MISC-DEPENDENCY-SECURITY',
          firstContract,
          null,
          firstFile,
          1,
          1,
          1,
          `Dependency '${dep.name}@${dep.version}' is ${isLegacyOz ? 'an outdated OpenZeppelin release (<4.9.0)' : 'not pinned to a deterministic version'}.`,
          'Unpinned or legacy smart contract libraries may contain known security advisories or introduce unexpected behavior across builds.',
          {
            evidence: `dependency=${dep.name} version=${dep.version} source=${dep.source} hash=${dep.aggregateHash}`,
          },
        );
      }
    }
  }

  return findings;
}
