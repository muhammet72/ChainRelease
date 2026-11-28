import type {
  ProxyType,
  RiskClassification,
  StorageLayout,
  StorageLayoutTypeInfo,
  StorageSlotEntry,
} from '@chainrelease/shared';
import { keccak256, toHex } from 'viem';
import { analyzeSolidityAst, type AstAnalysisReport } from './ast-engine';
import { stripCborMetadata } from './compiler';
import { canonicalJson, sha256Hex } from './hash';
import type { ProxyInspectionResult } from './proxy-detector';

export type StorageIssueKind =
  | 'safe_append'
  | 'safe_gap_consumed'
  | 'variable_renamed'
  | 'variable_reordered'
  | 'type_changed'
  | 'storage_collision'
  | 'variable_removed'
  | 'inheritance_layout_changed'
  | 'storage_gap_violation';

export interface StorageCompatibilityIssue {
  kind: StorageIssueKind;
  severity: 'info' | 'warning' | 'critical';
  blocking: boolean;
  slot: string;
  offset: number;
  variable: string;
  previous?: StorageSlotEntry;
  current?: StorageSlotEntry;
  explanation: string;
  evidence: string;
}

export interface UpgradeRiskFinding {
  code: string;
  category: 'initialization' | 'authorization' | 'proxy_slot' | 'unsupported_pattern';
  severity: 'critical' | 'high' | 'medium' | 'low';
  blocking: boolean;
  contractName: string;
  functionName?: string;
  explanation: string;
  evidence: string;
  remediation: string;
}

export interface ImplementationBytecodeComparison {
  changed: boolean;
  executableChanged: boolean;
  previousRuntimeHash: string | null;
  currentRuntimeHash: string;
  previousExecutableHash: string | null;
  currentExecutableHash: string;
  sizeDeltaBytes: number;
}

export interface UpgradeVersionInput {
  version?: string;
  contractName: string;
  storageLayout: StorageLayout;
  runtimeBytecode: string;
  sourceCode?: string;
  ast?: Record<string, unknown> | null;
  asts?: Record<string, Record<string, unknown>>;
  compilerVersion?: string;
}

export interface ProxyUpgradeValidationReport {
  compatible: boolean;
  riskClassification: RiskClassification;
  proxyType: ProxyType;
  proxyInspection?: ProxyInspectionResult;
  storageIssues: StorageCompatibilityIssue[];
  initializationRisks: UpgradeRiskFinding[];
  authorizationRisks: UpgradeRiskFinding[];
  slotRisks: UpgradeRiskFinding[];
  unsupportedPatterns: string[];
  implementationComparison: ImplementationBytecodeComparison;
  summary: string;
  evidenceHash: string;
}

function byteLengthOfHex(hex: string): number {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  return Math.floor(clean.length / 2);
}

function getTypeInfo(layout: StorageLayout, typeKey: string): StorageLayoutTypeInfo | undefined {
  return layout.types?.[typeKey];
}

function getNumberOfBytes(layout: StorageLayout, entry: StorageSlotEntry): number {
  const t = getTypeInfo(layout, entry.type);
  const parsed = Number(t?.numberOfBytes ?? entry.numberOfBytes ?? 32);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 32;
}

function getSlotSpan(layout: StorageLayout, entry: StorageSlotEntry): number {
  const bytes = getNumberOfBytes(layout, entry);
  return Math.max(1, Math.ceil(bytes / 32));
}

function isGapVariable(entry: StorageSlotEntry, typeInfo?: StorageLayoutTypeInfo): boolean {
  const isGapName = /^__gap(?:_[a-zA-Z0-9]+)?$/.test(entry.label);
  const isFixedUintArray = Boolean(
    typeInfo &&
      typeInfo.encoding === 'inplace' &&
      /^uint256\[\d+\]$/.test(typeInfo.label ?? ''),
  );
  return isGapName && isFixedUintArray;
}

/**
 * Recursively compares two Solidity StorageLayout types (encoding, numberOfBytes, label,
 * array base, mapping key/value, and struct members). Never relies on variable names alone.
 */
function diffStorageTypes(
  baseLayout: StorageLayout,
  targetLayout: StorageLayout,
  baseTypeKey: string,
  targetTypeKey: string,
  visited = new Set<string>(),
): string[] {
  const pairKey = `${baseTypeKey}=>${targetTypeKey}`;
  if (visited.has(pairKey)) return [];
  visited.add(pairKey);

  const baseType = getTypeInfo(baseLayout, baseTypeKey);
  const targetType = getTypeInfo(targetLayout, targetTypeKey);

  if (!baseType || !targetType) {
    return baseTypeKey !== targetTypeKey
      ? [`type key changed from '${baseTypeKey}' to '${targetTypeKey}'`]
      : [];
  }

  const diffs: string[] = [];
  if (baseType.encoding !== targetType.encoding) {
    diffs.push(`encoding changed '${baseType.encoding}' -> '${targetType.encoding}'`);
  }
  if (baseType.numberOfBytes !== targetType.numberOfBytes) {
    diffs.push(
      `byte width changed ${baseType.numberOfBytes}B -> ${targetType.numberOfBytes}B (${baseType.label} -> ${targetType.label})`,
    );
  }
  if (baseType.label !== targetType.label && !baseType.members && !targetType.members) {
    diffs.push(`type label changed '${baseType.label}' -> '${targetType.label}'`);
  }
  if (baseType.base || targetType.base) {
    if (!baseType.base || !targetType.base) {
      diffs.push(`array base type changed (${baseType.base ?? 'none'} -> ${targetType.base ?? 'none'})`);
    } else {
      diffs.push(
        ...diffStorageTypes(baseLayout, targetLayout, baseType.base, targetType.base, visited),
      );
    }
  }
  if (baseType.key || targetType.key) {
    if (!baseType.key || !targetType.key) {
      diffs.push(`mapping key type changed`);
    } else {
      diffs.push(
        ...diffStorageTypes(baseLayout, targetLayout, baseType.key, targetType.key, visited),
      );
    }
  }
  if (baseType.value || targetType.value) {
    if (!baseType.value || !targetType.value) {
      diffs.push(`mapping value type changed`);
    } else {
      diffs.push(
        ...diffStorageTypes(baseLayout, targetLayout, baseType.value, targetType.value, visited),
      );
    }
  }

  // Struct members comparison (position, byte width, and member types)
  if (baseType.members || targetType.members) {
    const prevMembers = baseType.members ?? [];
    const currMembers = targetType.members ?? [];
    if (prevMembers.length !== currMembers.length) {
      diffs.push(
        `struct '${baseType.label}' member count changed (${prevMembers.length} -> ${currMembers.length})`,
      );
    }
    const maxLen = Math.min(prevMembers.length, currMembers.length);
    for (let i = 0; i < maxLen; i += 1) {
      const pm = prevMembers[i];
      const cm = currMembers[i];
      if (pm.slot !== cm.slot || pm.offset !== cm.offset) {
        diffs.push(
          `struct member '${pm.label}' shifted from slot ${pm.slot}:${pm.offset} to '${cm.label}' at ${cm.slot}:${cm.offset}`,
        );
      }
      const memberTypeDiffs = diffStorageTypes(baseLayout, targetLayout, pm.type, cm.type, visited);
      if (memberTypeDiffs.length > 0) {
        diffs.push(`struct member '${pm.label}' -> '${cm.label}': ${memberTypeDiffs.join('; ')}`);
      }
    }
  }

  return diffs;
}

/**
 * Analyzes deep storage layout compatibility between baseline and target layouts,
 * detecting safe appends, gap consumption, collisions, reordering, type mutations,
 * and inheritance layout shifts.
 */
export function analyzeStorageLayoutCompatibility(
  baseline: StorageLayout,
  target: StorageLayout,
  inheritanceMeta?: {
    baselineBases?: string[];
    targetBases?: string[];
  },
): StorageCompatibilityIssue[] {
  const issues: StorageCompatibilityIssue[] = [];

  const baseByKey = new Map<string, StorageSlotEntry>();
  const targetByKey = new Map<string, StorageSlotEntry>();
  const baseByLabel = new Map<string, StorageSlotEntry>();
  const targetByLabel = new Map<string, StorageSlotEntry>();

  let maxBaselineEndSlot = -1;
  for (const entry of baseline.storage) {
    baseByKey.set(`${entry.slot}:${entry.offset}`, entry);
    baseByLabel.set(entry.label, entry);
    const start = Number(entry.slot);
    if (Number.isFinite(start)) {
      const end = start + getSlotSpan(baseline, entry) - 1;
      if (end > maxBaselineEndSlot) maxBaselineEndSlot = end;
    }
  }
  for (const entry of target.storage) {
    targetByKey.set(`${entry.slot}:${entry.offset}`, entry);
    targetByLabel.set(entry.label, entry);
  }

  // Identify safe __gap consumption ranges (e.g., uint256[50] __gap at slot 5 -> new vars at 5..6 + uint256[48] __gap at slot 7)
  const consumedGapRanges: Array<{ start: number; end: number; gapLabel: string }> = [];
  const handledGapLabels = new Set<string>();
  for (const prev of baseline.storage) {
    const prevType = getTypeInfo(baseline, prev.type);
    if (!isGapVariable(prev, prevType)) continue;
    const curr = targetByLabel.get(prev.label);
    const prevStart = Number(prev.slot);
    const prevSpan = getSlotSpan(baseline, prev);
    const prevEnd = prevStart + prevSpan - 1;

    if (!curr) {
      issues.push({
        kind: 'storage_gap_violation',
        severity: 'critical',
        blocking: true,
        slot: prev.slot,
        offset: prev.offset,
        variable: prev.label,
        previous: prev,
        explanation: `Storage gap '${prev.label}' (${prevType?.label}) at slots ${prevStart}..${prevEnd} was removed.`,
        evidence: `baseline=${prev.contract}:${prev.label} slots ${prevStart}..${prevEnd}, target=missing`,
      });
      handledGapLabels.add(prev.label);
      continue;
    }

    const currType = getTypeInfo(target, curr.type);
    const currStart = Number(curr.slot);
    const currSpan = getSlotSpan(target, curr);
    const currEnd = currStart + currSpan - 1;

    if (currStart > prevStart && currEnd === prevEnd && currSpan < prevSpan) {
      // Exact safe gap consumption!
      consumedGapRanges.push({ start: prevStart, end: currStart - 1, gapLabel: prev.label });
      handledGapLabels.add(prev.label);
      issues.push({
        kind: 'safe_gap_consumed',
        severity: 'info',
        blocking: false,
        slot: curr.slot,
        offset: curr.offset,
        variable: curr.label,
        previous: prev,
        current: curr,
        explanation: `Storage gap '${prev.label}' safely consumed ${currStart - prevStart} slot(s) (${prevStart}..${currStart - 1}); remaining gap spans ${currStart}..${currEnd}.`,
        evidence: `baseline gap=${prevStart}..${prevEnd} (${prevSpan} slots), target gap=${currStart}..${currEnd} (${currSpan} slots)`,
      });
    } else if (currStart !== prevStart || currEnd !== prevEnd) {
      handledGapLabels.add(prev.label);
      issues.push({
        kind: 'storage_gap_violation',
        severity: 'critical',
        blocking: true,
        slot: curr.slot,
        offset: curr.offset,
        variable: curr.label,
        previous: prev,
        current: curr,
        explanation: `Storage gap '${prev.label}' shifted total reserved end slot from ${prevEnd} to ${currEnd}, breaking downstream storage alignment.`,
        evidence: `baseline gap=${prevStart}..${prevEnd}, target gap=${currStart}..${currEnd}`,
      });
    } else {
      handledGapLabels.add(prev.label);
    }
  }

  const isInsideConsumedGap = (slotNum: number): boolean =>
    consumedGapRanges.some((r) => slotNum >= r.start && slotNum <= r.end);

  // Detect inheritance linearization reordering from AST if supplied
  if (
    inheritanceMeta?.baselineBases &&
    inheritanceMeta?.targetBases &&
    inheritanceMeta.baselineBases.length > 1 &&
    inheritanceMeta.targetBases.length > 1
  ) {
    const prevCommon = inheritanceMeta.baselineBases.filter((b) =>
      inheritanceMeta.targetBases!.includes(b),
    );
    const currCommon = inheritanceMeta.targetBases.filter((b) =>
      inheritanceMeta.baselineBases!.includes(b),
    );
    if (prevCommon.length > 1 && prevCommon.join(',') !== currCommon.join(',')) {
      issues.push({
        kind: 'inheritance_layout_changed',
        severity: 'critical',
        blocking: true,
        slot: '0',
        offset: 0,
        variable: '<inheritance>',
        explanation: `Base contract inheritance order changed from [${prevCommon.join(', ')}] to [${currCommon.join(', ')}], altering C3 linearization and storage layout.`,
        evidence: `baselineBases=[${inheritanceMeta.baselineBases.join(', ')}], targetBases=[${inheritanceMeta.targetBases.join(', ')}]`,
      });
    }
  }

  const alreadyReportedTargetKeys = new Set<string>();

  // Check every baseline entry against target
  for (const prev of baseline.storage) {
    if (handledGapLabels.has(prev.label)) continue;
    const key = `${prev.slot}:${prev.offset}`;
    const currAtSlot = targetByKey.get(key);
    const currByLabel = targetByLabel.get(prev.label);

    // Case 1: Variable exists at the exact same slot & offset
    if (currAtSlot) {
      alreadyReportedTargetKeys.add(key);
      const typeDiffs = diffStorageTypes(baseline, target, prev.type, currAtSlot.type);

      // Same slot, DIFFERENT variable name
      if (currAtSlot.label !== prev.label) {
        const movedTo = currByLabel;
        const contractChanged = prev.contract !== currAtSlot.contract;
        if (movedTo && `${movedTo.slot}:${movedTo.offset}` !== key) {
          const isInheritanceShift =
            contractChanged && prev.contract.split(':')[1] !== currAtSlot.contract.split(':')[1];
          issues.push({
            kind: isInheritanceShift ? 'inheritance_layout_changed' : 'variable_reordered',
            severity: 'critical',
            blocking: true,
            slot: prev.slot,
            offset: prev.offset,
            variable: prev.label,
            previous: prev,
            current: currAtSlot,
            explanation: isInheritanceShift
              ? `Inheritance layout shift at slot ${prev.slot}:${prev.offset}: '${prev.label}' (${prev.contract}) moved to slot ${movedTo.slot}:${movedTo.offset}, replaced by '${currAtSlot.label}' (${currAtSlot.contract}).`
              : `Unsafe variable reordering at slot ${prev.slot}:${prev.offset}: '${prev.label}' moved to slot ${movedTo.slot}:${movedTo.offset}, replaced by '${currAtSlot.label}'.`,
            evidence: `baseline=${prev.label}@${prev.slot}:${prev.offset} (${prev.contract}), target=${currAtSlot.label}@${currAtSlot.slot}:${currAtSlot.offset} (${currAtSlot.contract}); '${prev.label}' now@${movedTo.slot}:${movedTo.offset}`,
          });
        } else if (typeDiffs.length > 0) {
          issues.push({
            kind: 'storage_collision',
            severity: 'critical',
            blocking: true,
            slot: prev.slot,
            offset: prev.offset,
            variable: currAtSlot.label,
            previous: prev,
            current: currAtSlot,
            explanation: `Storage collision at slot ${prev.slot}:${prev.offset}: '${prev.label}' replaced by incompatible '${currAtSlot.label}' (${typeDiffs.join('; ')}).`,
            evidence: `baseline=${prev.label} (${prev.type}), target=${currAtSlot.label} (${currAtSlot.type})`,
          });
        } else {
          // Same slot, same offset, identical underlying type/size/encoding, different name
          issues.push({
            kind: 'variable_renamed',
            severity: 'warning',
            blocking: false,
            slot: prev.slot,
            offset: prev.offset,
            variable: currAtSlot.label,
            previous: prev,
            current: currAtSlot,
            explanation: `Variable at slot ${prev.slot}:${prev.offset} was renamed from '${prev.label}' to '${currAtSlot.label}' with identical storage type and byte width (${getNumberOfBytes(target, currAtSlot)}B). Verify semantic compatibility manually.`,
            evidence: `slot=${prev.slot}:${prev.offset}, type=${currAtSlot.type}, bytes=${getNumberOfBytes(target, currAtSlot)}`,
          });
        }
        continue;
      }

      // Same slot, same variable name -> verify type/encoding/byte-width/struct members (NEVER trust name alone!)
      if (typeDiffs.length > 0) {
        issues.push({
          kind: 'type_changed',
          severity: 'critical',
          blocking: true,
          slot: prev.slot,
          offset: prev.offset,
          variable: currAtSlot.label,
          previous: prev,
          current: currAtSlot,
          explanation: `Unsafe type change on '${currAtSlot.label}' at slot ${prev.slot}:${prev.offset}: ${typeDiffs.join('; ')}.`,
          evidence: `baseline=${prev.type}, target=${currAtSlot.type}; diffs=[${typeDiffs.join('; ')}]`,
        });
      }
      continue;
    }

    // Case 2: Nothing at exact (slot, offset) in target — check if variable moved (reordered/shifted) or was removed
    if (currByLabel) {
      const isInheritanceShift =
        prev.contract !== currByLabel.contract ||
        issues.some((i) => i.kind === 'inheritance_layout_changed');
      issues.push({
        kind: isInheritanceShift ? 'inheritance_layout_changed' : 'variable_reordered',
        severity: 'critical',
        blocking: true,
        slot: prev.slot,
        offset: prev.offset,
        variable: prev.label,
        previous: prev,
        current: currByLabel,
        explanation: `Variable '${prev.label}' shifted from slot ${prev.slot}:${prev.offset} to slot ${currByLabel.slot}:${currByLabel.offset}.`,
        evidence: `baseline=${prev.contract}:${prev.label}@${prev.slot}:${prev.offset}, target=${currByLabel.contract}:${currByLabel.label}@${currByLabel.slot}:${currByLabel.offset}`,
      });
    } else {
      issues.push({
        kind: 'variable_removed',
        severity: 'critical',
        blocking: true,
        slot: prev.slot,
        offset: prev.offset,
        variable: prev.label,
        previous: prev,
        explanation: `Storage variable '${prev.label}' (${prev.type}) at slot ${prev.slot}:${prev.offset} was removed.`,
        evidence: `baseline=${prev.contract}:${prev.label}@${prev.slot}:${prev.offset}, target=removed`,
      });
    }
  }

  // Check for byte-range collisions within the same slot (packed variable overlap) and newly added variables
  for (const curr of target.storage) {
    if (handledGapLabels.has(curr.label)) continue;
    const key = `${curr.slot}:${curr.offset}`;
    if (alreadyReportedTargetKeys.has(key) || baseByKey.has(key)) continue;

    const currSlotNum = Number(curr.slot);
    const currStartByte = curr.offset;
    const currEndByte = curr.offset + getNumberOfBytes(target, curr);

    // Check if this new variable overlaps any baseline variable's byte range in the same slot
    const overlappingBase = baseline.storage.find((prev) => {
      if (handledGapLabels.has(prev.label)) return false;
      if (prev.slot !== curr.slot) return false;
      const prevStart = prev.offset;
      const prevEnd = prev.offset + getNumberOfBytes(baseline, prev);
      return currStartByte < prevEnd && prevStart < currEndByte;
    });

    if (overlappingBase) {
      issues.push({
        kind: 'storage_collision',
        severity: 'critical',
        blocking: true,
        slot: curr.slot,
        offset: curr.offset,
        variable: curr.label,
        previous: overlappingBase,
        current: curr,
        explanation: `Packed storage collision in slot ${curr.slot}: '${curr.label}' [${currStartByte}..${currEndByte}) overlaps baseline '${overlappingBase.label}' [${overlappingBase.offset}..${overlappingBase.offset + getNumberOfBytes(baseline, overlappingBase)}).`,
        evidence: `slot=${curr.slot}, new=${curr.label}[${currStartByte},${currEndByte}), baseline=${overlappingBase.label}[${overlappingBase.offset},${overlappingBase.offset + getNumberOfBytes(baseline, overlappingBase)})`,
      });
      continue;
    }

    if (isInsideConsumedGap(currSlotNum)) {
      issues.push({
        kind: 'safe_append',
        severity: 'info',
        blocking: false,
        slot: curr.slot,
        offset: curr.offset,
        variable: curr.label,
        current: curr,
        explanation: `New variable '${curr.label}' (${curr.type}) safely placed inside consumed __gap slot ${curr.slot}.`,
        evidence: `slot=${curr.slot}:${curr.offset}, consumedGap=true`,
      });
      continue;
    }

    const isStrictAppend = Number.isFinite(currSlotNum) && currSlotNum > maxBaselineEndSlot;
    if (isStrictAppend) {
      issues.push({
        kind: 'safe_append',
        severity: 'info',
        blocking: false,
        slot: curr.slot,
        offset: curr.offset,
        variable: curr.label,
        current: curr,
        explanation: `New variable '${curr.label}' (${curr.type}) safely appended at slot ${curr.slot} (after baseline max slot ${maxBaselineEndSlot}).`,
        evidence: `slot=${curr.slot}:${curr.offset}, maxBaselineEndSlot=${maxBaselineEndSlot}`,
      });
    } else if (!baseByLabel.has(curr.label)) {
      issues.push({
        kind: 'storage_collision',
        severity: 'critical',
        blocking: true,
        slot: curr.slot,
        offset: curr.offset,
        variable: curr.label,
        current: curr,
        explanation: `New variable '${curr.label}' (${curr.type}) inserted at slot ${curr.slot}:${curr.offset} inside existing baseline slot range (0..${maxBaselineEndSlot}).`,
        evidence: `slot=${curr.slot}:${curr.offset}, maxBaselineEndSlot=${maxBaselineEndSlot}`,
      });
    }
  }

  return issues.sort((a, b) => Number(a.slot) - Number(b.slot) || a.offset - b.offset);
}

/**
 * Analyzes AST of an upgradeable implementation contract for initialization vulnerabilities
 * and upgrade authorization weaknesses.
 */
function analyzeUpgradeAstRisks(
  target: UpgradeVersionInput,
  proxyType: ProxyType,
): {
  initializationRisks: UpgradeRiskFinding[];
  authorizationRisks: UpgradeRiskFinding[];
  targetBases: string[];
} {
  const initializationRisks: UpgradeRiskFinding[] = [];
  const authorizationRisks: UpgradeRiskFinding[] = [];
  let targetBases: string[] = [];

  const astsMap: Record<string, Record<string, unknown>> = target.asts
    ? target.asts
    : target.ast
      ? { [`${target.contractName}.sol`]: target.ast }
      : {};

  if (Object.keys(astsMap).length === 0) {
    return { initializationRisks, authorizationRisks, targetBases };
  }

  const sourcesMap: Record<string, string> = {};
  if (target.sourceCode) {
    const firstKey = Object.keys(astsMap)[0] ?? `${target.contractName}.sol`;
    sourcesMap[firstKey] = target.sourceCode;
  }

  const astAnalysis: AstAnalysisReport = analyzeSolidityAst(astsMap, sourcesMap);

  const targetContract =
    astAnalysis.contracts.find((c) => c.name === target.contractName) ??
    astAnalysis.contracts[astAnalysis.contracts.length - 1];

  if (!targetContract) {
    return { initializationRisks, authorizationRisks, targetBases };
  }

  targetBases = targetContract.baseContracts;
  const isUpgradeableContext =
    proxyType !== 'none' ||
    targetContract.functions.some((f) =>
      /^(initialize|init|_authorizeUpgrade|proxiableUUID|upgradeTo|upgradeToAndCall)$/i.test(f.name),
    );

  if (!isUpgradeableContext) {
    return { initializationRisks, authorizationRisks, targetBases };
  }

  // 1. Initialization risks
  const ctor = targetContract.functions.find((f) => f.kind === 'constructor');
  const hasDisableInitializers =
    Boolean(ctor && ctor.internalCalls.some((c) => c.calleeName === '_disableInitializers')) ||
    Boolean(target.sourceCode && /_disableInitializers\s*\(\s*\)/.test(target.sourceCode));

  const initFunctions = targetContract.functions.filter(
    (f) =>
      (f.visibility === 'public' || f.visibility === 'external') &&
      /^(initialize|init|reinitialize|initializeV\d+)$/i.test(f.name),
  );

  for (const fn of initFunctions) {
    const hasInitModifier =
      fn.accessControl.hasInitializerGuard ||
      fn.modifiers.some((m) => /initializer|reinitializer/i.test(m));
    const hasInitStateGuard =
      fn.stateReads.some((r) => /init/i.test(r)) &&
      fn.stateModifications.some((w) => /init/i.test(w.stateVarName));

    if (!hasInitModifier && !hasInitStateGuard) {
      initializationRisks.push({
        code: 'UPGRADE-INIT-UNPROTECTED',
        category: 'initialization',
        severity: 'critical',
        blocking: true,
        contractName: targetContract.name,
        functionName: fn.name,
        explanation: `Initializer '${fn.name}()' lacks an 'initializer'/'reinitializer' modifier or initialization guard; any attacker can re-initialize the proxy and hijack ownership/state.`,
        evidence: `${targetContract.name}.${fn.name}() visibility=${fn.visibility}, modifiers=[${fn.modifiers.join(', ')}]`,
        remediation: `Add OpenZeppelin's 'initializer' (or 'reinitializer(version)') modifier to '${fn.name}()'.`,
      });
    }
  }

  if (initFunctions.length > 0 && !hasDisableInitializers) {
    initializationRisks.push({
      code: 'UPGRADE-INIT-NO-DISABLE',
      category: 'initialization',
      severity: 'high',
      blocking: false,
      contractName: targetContract.name,
      functionName: 'constructor',
      explanation: `Upgradeable implementation '${targetContract.name}' does not call '_disableInitializers()' in its constructor, leaving the bare implementation contract open to takeover.`,
      evidence: `constructor=${ctor ? 'present without _disableInitializers()' : 'absent'}`,
      remediation: `Add '/// @custom:oz-upgrades-unsafe-allow constructor\\nconstructor() { _disableInitializers(); }'.`,
    });
  }

  if (ctor && ctor.stateModifications.length > 0) {
    // Exclude immutable/constant assignments (those are safe in constructor)
    const mutableWrites = ctor.stateModifications
      .map((m) => m.stateVarName)
      .filter((varName) => {
        const sv = targetContract.stateVariables.find((v) => v.name === varName);
        return !sv || (sv.mutability !== 'constant' && sv.mutability !== 'immutable');
      });
    if (mutableWrites.length > 0) {
      initializationRisks.push({
        code: 'UPGRADE-INIT-CONSTRUCTOR-STATE',
        category: 'initialization',
        severity: 'high',
        blocking: false,
        contractName: targetContract.name,
        functionName: 'constructor',
        explanation: `Constructor in upgradeable implementation '${targetContract.name}' writes mutable storage variable(s) [${mutableWrites.join(', ')}], which will NOT be set in proxy storage.`,
        evidence: `constructor stateWrites=[${mutableWrites.join(', ')}]`,
        remediation: `Move mutable state initialization from constructor into an 'initializer'-guarded function.`,
      });
    }
  }

  // 2. Upgrade authorization risks
  const authFn = targetContract.functions.find((f) => f.name === '_authorizeUpgrade');
  if (authFn) {
    const hasAuthModifier =
      authFn.accessControl.hasAccessControl ||
      authFn.modifiers.some((m) =>
        /onlyOwner|onlyRole|onlyAdmin|onlyGovernance|onlyTimelock|auth|restricted/i.test(m),
      );
    const hasAuthCall = authFn.internalCalls.some((c) =>
      /(_checkOwner|_checkRole|hasRole|requireOwner|onlyOwner)/i.test(c.calleeName),
    );
    const hasSenderCheck = Boolean(
      target.sourceCode &&
        /function\s+_authorizeUpgrade[\s\S]*?(?:msg\.sender|_msgSender\(\)|_checkOwner|_checkRole|onlyOwner|onlyRole)/.test(
          target.sourceCode,
        ),
    );
    if (!hasAuthModifier && !hasAuthCall && !hasSenderCheck) {
      authorizationRisks.push({
        code: 'UPGRADE-AUTH-UUPS-UNPROTECTED',
        category: 'authorization',
        severity: 'critical',
        blocking: true,
        contractName: targetContract.name,
        functionName: '_authorizeUpgrade',
        explanation: `UUPS '_authorizeUpgrade()' has NO access-control modifier or caller authorization check; any external account can upgrade the proxy to malicious code.`,
        evidence: `${targetContract.name}._authorizeUpgrade() modifiers=[${authFn.modifiers.join(', ')}], internalCalls=[${authFn.internalCalls.map((c) => c.calleeName).join(', ')}]`,
        remediation: `Restrict '_authorizeUpgrade(address)' with 'onlyOwner' or 'onlyRole(UPGRADER_ROLE)'.`,
      });
    }
  }

  const upgradeEntrypoints = targetContract.functions.filter(
    (f) =>
      (f.visibility === 'public' || f.visibility === 'external') &&
      /^(upgradeTo|upgradeToAndCall|changeAdmin|setImplementation|upgradeBeaconToAndCall)$/i.test(
        f.name,
      ),
  );
  for (const fn of upgradeEntrypoints) {
    const hasAuthModifier =
      fn.accessControl.hasAccessControl ||
      fn.modifiers.some((m) =>
        /onlyOwner|onlyRole|onlyAdmin|onlyProxy|ifAdmin|auth|restricted/i.test(m),
      );
    const hasAuthCall = fn.internalCalls.some((c) =>
      /(_authorizeUpgrade|_checkOwner|_checkRole|hasRole)/i.test(c.calleeName),
    );
    if (!hasAuthModifier && !hasAuthCall) {
      authorizationRisks.push({
        code: 'UPGRADE-AUTH-ENTRYPOINT-UNPROTECTED',
        category: 'authorization',
        severity: 'critical',
        blocking: true,
        contractName: targetContract.name,
        functionName: fn.name,
        explanation: `Public/external upgrade entrypoint '${fn.name}()' has NO access control; unauthorized callers can replace the contract implementation or admin.`,
        evidence: `${targetContract.name}.${fn.name}() visibility=${fn.visibility}, modifiers=[${fn.modifiers.join(', ')}]`,
        remediation: `Protect '${fn.name}()' with 'onlyOwner', 'onlyRole', or 'ifAdmin' access control.`,
      });
    }
  }

  return { initializationRisks, authorizationRisks, targetBases };
}

/**
 * End-to-end proxy & storage layout upgrade compatibility validator.
 * Combines compiler storage layout diffing, AST initialization/authorization analysis,
 * implementation bytecode comparison, and optional live proxy inspection results.
 */
export function validateProxyUpgradeCompatibility(input: {
  baseline: UpgradeVersionInput | null;
  target: UpgradeVersionInput;
  proxyInspection?: ProxyInspectionResult;
}): ProxyUpgradeValidationReport {
  const proxyType: ProxyType = input.proxyInspection?.proxyType ?? 'none';

  // Extract baseline base contract names from AST if available
  let baselineBases: string[] | undefined;
  if (input.baseline && (input.baseline.asts || input.baseline.ast)) {
    const baseAsts = input.baseline.asts ?? {
      [`${input.baseline.contractName}.sol`]: input.baseline.ast!,
    };
    const baseAnalysis = analyzeSolidityAst(
      baseAsts,
      input.baseline.sourceCode
        ? { [Object.keys(baseAsts)[0]]: input.baseline.sourceCode }
        : {},
    );
    const baseContract =
      baseAnalysis.contracts.find((c) => c.name === input.baseline!.contractName) ??
      baseAnalysis.contracts[baseAnalysis.contracts.length - 1];
    baselineBases = baseContract?.baseContracts;
  }

  const { initializationRisks, authorizationRisks, targetBases } = analyzeUpgradeAstRisks(
    input.target,
    proxyType,
  );

  const storageIssues = input.baseline
    ? analyzeStorageLayoutCompatibility(input.baseline.storageLayout, input.target.storageLayout, {
        baselineBases,
        targetBases,
      })
    : input.target.storageLayout.storage.map((entry) => ({
        kind: 'safe_append' as const,
        severity: 'info' as const,
        blocking: false,
        slot: entry.slot,
        offset: entry.offset,
        variable: entry.label,
        current: entry,
        explanation: `Initial baseline variable '${entry.label}' (${entry.type}) at slot ${entry.slot}:${entry.offset}.`,
        evidence: `slot=${entry.slot}:${entry.offset}, type=${entry.type}`,
      }));

  // Slot & unsupported pattern risks from proxy inspection
  const slotRisks: UpgradeRiskFinding[] = [];
  const unsupportedPatterns: string[] = [];

  if (input.proxyInspection?.unsupportedPattern) {
    unsupportedPatterns.push(input.proxyInspection.unsupportedPattern);
    slotRisks.push({
      code: 'PROXY-UNSUPPORTED-PATTERN',
      category: 'unsupported_pattern',
      severity: 'high',
      blocking: false,
      contractName: input.target.contractName,
      explanation: input.proxyInspection.unsupportedPattern,
      evidence: (input.proxyInspection.evidence ?? []).join('; '),
      remediation: 'Migrate to a standard EIP-1967, Transparent, UUPS, or Beacon proxy pattern, or perform manual storage-slot review.',
    });
  }

  for (const warning of input.proxyInspection?.slotWarnings ?? []) {
    slotRisks.push({
      code: 'PROXY-INVALID-SLOT',
      category: 'proxy_slot',
      severity: 'critical',
      blocking: true,
      contractName: input.target.contractName,
      explanation: warning,
      evidence: `proxyType=${proxyType}, impl=${input.proxyInspection?.implementationAddress ?? 'null'}`,
      remediation: 'Verify the on-chain EIP-1967 / Beacon / Clone implementation address points to a deployed contract.',
    });
  }

  // Implementation bytecode comparison
  const currRuntime = input.target.runtimeBytecode || '0x';
  const currExec = stripCborMetadata(currRuntime);
  const prevRuntime = input.baseline?.runtimeBytecode ?? null;
  const prevExec = prevRuntime ? stripCborMetadata(prevRuntime) : null;

  const currentRuntimeHash = keccak256(
    (currRuntime.startsWith('0x') ? currRuntime : toHex(currRuntime)) as `0x${string}`,
  );
  const currentExecutableHash = keccak256(
    (currExec.startsWith('0x') ? currExec : toHex(currExec)) as `0x${string}`,
  );
  const previousRuntimeHash = prevRuntime
    ? keccak256(
        (prevRuntime.startsWith('0x') ? prevRuntime : toHex(prevRuntime)) as `0x${string}`,
      )
    : null;
  const previousExecutableHash = prevExec
    ? keccak256((prevExec.startsWith('0x') ? prevExec : toHex(prevExec)) as `0x${string}`)
    : null;

  const implementationComparison: ImplementationBytecodeComparison = {
    changed: previousRuntimeHash ? previousRuntimeHash !== currentRuntimeHash : false,
    executableChanged: previousExecutableHash
      ? previousExecutableHash !== currentExecutableHash
      : false,
    previousRuntimeHash,
    currentRuntimeHash,
    previousExecutableHash,
    currentExecutableHash,
    sizeDeltaBytes: prevRuntime
      ? byteLengthOfHex(currRuntime) - byteLengthOfHex(prevRuntime)
      : 0,
  };

  const hasBlockingStorage = storageIssues.some((i) => i.blocking);
  const hasBlockingInit = initializationRisks.some((r) => r.blocking);
  const hasBlockingAuth = authorizationRisks.some((r) => r.blocking);
  const hasBlockingSlot = slotRisks.some((r) => r.blocking);

  const compatible =
    !hasBlockingStorage && !hasBlockingInit && !hasBlockingAuth && !hasBlockingSlot;

  const hasWarnings =
    storageIssues.some((i) => i.severity === 'warning') ||
    initializationRisks.length > 0 ||
    authorizationRisks.length > 0 ||
    slotRisks.length > 0 ||
    unsupportedPatterns.length > 0;

  let riskClassification: RiskClassification = 'safe_expected';
  if (!compatible) {
    riskClassification = 'potentially_dangerous';
  } else if (hasWarnings || implementationComparison.executableChanged) {
    riskClassification = input.baseline ? 'review_required' : 'safe_expected';
  }

  const summaryParts: string[] = [];
  if (!compatible) {
    const reasons: string[] = [];
    if (hasBlockingStorage) {
      reasons.push(
        `${storageIssues.filter((i) => i.blocking).length} blocking storage incompatibility(ies)`,
      );
    }
    if (hasBlockingInit) reasons.push('critical initialization vulnerability');
    if (hasBlockingAuth) reasons.push('unauthorized upgrade risk');
    if (hasBlockingSlot) reasons.push('invalid on-chain proxy implementation slot');
    summaryParts.push(`UNSAFE UPGRADE: ${reasons.join(', ')}.`);
  } else if (hasWarnings) {
    summaryParts.push('Upgrade storage layout is compatible, but review warnings were detected.');
  } else {
    summaryParts.push('Upgrade storage layout and proxy checks are compatible.');
  }

  const evidencePayload = {
    proxyType,
    compatible,
    riskClassification,
    storageIssues: storageIssues.map((i) => ({
      kind: i.kind,
      slot: i.slot,
      offset: i.offset,
      variable: i.variable,
      blocking: i.blocking,
    })),
    initializationRisks: initializationRisks.map((r) => r.code),
    authorizationRisks: authorizationRisks.map((r) => r.code),
    slotRisks: slotRisks.map((r) => r.code),
    implementationComparison,
  };

  return {
    compatible,
    riskClassification,
    proxyType,
    proxyInspection: input.proxyInspection,
    storageIssues,
    initializationRisks,
    authorizationRisks,
    slotRisks,
    unsupportedPatterns,
    implementationComparison,
    summary: summaryParts.join(' '),
    evidenceHash: sha256Hex(canonicalJson(evidencePayload)),
  };
}
