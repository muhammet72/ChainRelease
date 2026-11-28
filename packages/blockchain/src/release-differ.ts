import type {
  PrivilegedRoleSummary,
  ReleaseComparisonReport,
  ReleaseManifest,
  RiskClassification,
  RoleChange,
  StorageLayout,
  StorageSlotChange,
} from '@chainrelease/shared';
import { computeManifestHash } from './hash';

export interface VersionSnapshot {
  version: string;
  sourceCodeHash: string;
  runtimeBytecode: string;
  runtimeBytecodeHash: string;
  executableBytecodeHash: string;
  storageLayout: StorageLayout;
  storageLayoutHash: string;
  privilegedRoles: PrivilegedRoleSummary[];
  compilerVersion: string;
  compilerSettings: Record<string, unknown>;
  gitCommitHash: string | null;
}

function byteLengthOfHex(hex: string): number {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  return Math.floor(clean.length / 2);
}

/**
 * Compares Solidity storage layouts slot-by-slot to detect safe appends vs dangerous slot collisions.
 */
export function compareStorageLayouts(
  baseline: StorageLayout | null,
  target: StorageLayout,
): StorageSlotChange[] {
  if (!baseline) {
    return target.storage.map((entry) => ({
      slot: entry.slot,
      offset: entry.offset,
      changeType: 'appended',
      classification: 'expected',
      current: entry,
      reason: `Initial baseline variable '${entry.label}' (${entry.type}) allocated at slot ${entry.slot}.`,
    }));
  }

  const changes: StorageSlotChange[] = [];
  const baseBySlotOffset = new Map<string, typeof baseline.storage[number]>();
  const targetBySlotOffset = new Map<string, typeof target.storage[number]>();

  for (const s of baseline.storage) {
    baseBySlotOffset.set(`${s.slot}:${s.offset}`, s);
  }
  for (const s of target.storage) {
    targetBySlotOffset.set(`${s.slot}:${s.offset}`, s);
  }

  let maxBaselineSlot = -1;
  for (const s of baseline.storage) {
    const slotNum = Number(s.slot);
    if (Number.isFinite(slotNum) && slotNum > maxBaselineSlot) {
      maxBaselineSlot = slotNum;
    }
  }

  for (const [key, prev] of baseBySlotOffset.entries()) {
    const curr = targetBySlotOffset.get(key);
    if (!curr) {
      changes.push({
        slot: prev.slot,
        offset: prev.offset,
        changeType: 'removed',
        classification: 'potentially_dangerous',
        previous: prev,
        reason: `Storage variable '${prev.label}' at slot ${prev.slot} (offset ${prev.offset}) was removed or shifted.`,
      });
      continue;
    }

    if (prev.label !== curr.label) {
      changes.push({
        slot: curr.slot,
        offset: curr.offset,
        changeType: 'mutated',
        classification: 'potentially_dangerous',
        previous: prev,
        current: curr,
        reason: `Storage slot ${curr.slot} collision: '${prev.label}' (${prev.type}) replaced by '${curr.label}' (${curr.type}).`,
      });
      continue;
    }

    if (prev.type !== curr.type) {
      changes.push({
        slot: curr.slot,
        offset: curr.offset,
        changeType: 'type_changed',
        classification: 'potentially_dangerous',
        previous: prev,
        current: curr,
        reason: `Variable '${curr.label}' at slot ${curr.slot} changed type from '${prev.type}' to '${curr.type}'.`,
      });
      continue;
    }
  }

  for (const [key, curr] of targetBySlotOffset.entries()) {
    if (baseBySlotOffset.has(key)) continue;
    const slotNum = Number(curr.slot);
    const isStrictAppend = Number.isFinite(slotNum) && slotNum > maxBaselineSlot;
    changes.push({
      slot: curr.slot,
      offset: curr.offset,
      changeType: 'appended',
      classification: isStrictAppend ? 'expected' : 'potentially_dangerous',
      current: curr,
      reason: isStrictAppend
        ? `New variable '${curr.label}' (${curr.type}) safely appended at slot ${curr.slot}.`
        : `New variable '${curr.label}' inserted at slot ${curr.slot} (offset ${curr.offset}) overlapping baseline range.`,
    });
  }

  return changes.sort((a, b) => Number(a.slot) - Number(b.slot) || a.offset - b.offset);
}

/**
 * Compares privileged functions & access-control modifiers between contract versions.
 */
export function comparePrivilegedRoles(
  baselineRoles: PrivilegedRoleSummary[] | null,
  targetRoles: PrivilegedRoleSummary[],
): RoleChange[] {
  if (!baselineRoles) return [];

  const changes: RoleChange[] = [];
  const baseMap = new Map(baselineRoles.map((r) => [r.signature, r]));
  const targetMap = new Map(targetRoles.map((r) => [r.signature, r]));

  for (const [sig, prev] of baseMap.entries()) {
    const curr = targetMap.get(sig);
    if (!curr) {
      changes.push({
        signature: sig,
        functionName: prev.functionName,
        changeType: 'removed',
        classification: 'expected',
        previousModifiers: prev.modifiers,
        currentModifiers: [],
        reason: `Privileged function '${sig}' was removed in the target version.`,
      });
      continue;
    }

    const prevMods = [...prev.modifiers].sort().join(',');
    const currMods = [...curr.modifiers].sort().join(',');
    if (prevMods !== currMods) {
      const lostProtection = prev.modifiers.length > curr.modifiers.length;
      changes.push({
        signature: sig,
        functionName: curr.functionName,
        changeType: 'modifiers_changed',
        classification: lostProtection ? 'potentially_dangerous' : 'expected',
        previousModifiers: prev.modifiers,
        currentModifiers: curr.modifiers,
        reason: lostProtection
          ? `Access-control modifiers reduced on '${sig}': [${prev.modifiers.join(', ')}] -> [${curr.modifiers.join(', ')}].`
          : `Access-control modifiers updated on '${sig}': [${prev.modifiers.join(', ')}] -> [${curr.modifiers.join(', ')}].`,
      });
    }
  }

  for (const [sig, curr] of targetMap.entries()) {
    if (baseMap.has(sig)) continue;
    const unprotected = curr.modifiers.length === 0;
    changes.push({
      signature: sig,
      functionName: curr.functionName,
      changeType: 'added',
      classification: unprotected ? 'potentially_dangerous' : 'expected',
      previousModifiers: [],
      currentModifiers: curr.modifiers,
      reason: unprotected
        ? `New privileged function '${sig}' exposed with NO access-control modifiers.`
        : `New guarded privileged function '${sig}' added with [${curr.modifiers.join(', ')}].`,
    });
  }

  return changes;
}

export function generateReleaseComparison(
  baseline: VersionSnapshot | null,
  target: VersionSnapshot,
): ReleaseComparisonReport {
  const storageChanges = compareStorageLayouts(baseline?.storageLayout ?? null, target.storageLayout);
  const roleChanges = comparePrivilegedRoles(baseline?.privilegedRoles ?? null, target.privilegedRoles);

  const bytecodeChanged = baseline
    ? baseline.runtimeBytecodeHash !== target.runtimeBytecodeHash
    : false;
  const executableBytecodeChanged = baseline
    ? baseline.executableBytecodeHash !== target.executableBytecodeHash
    : false;
  const bytecodeSizeDeltaBytes = baseline
    ? byteLengthOfHex(target.runtimeBytecode) - byteLengthOfHex(baseline.runtimeBytecode)
    : 0;
  const storageLayoutChanged = baseline
    ? baseline.storageLayoutHash !== target.storageLayoutHash
    : false;

  const hasDangerousStorage = storageChanges.some(
    (c) => c.classification === 'potentially_dangerous',
  );
  const hasDangerousRole = roleChanges.some((c) => c.classification === 'potentially_dangerous');

  let overallRisk: RiskClassification = 'safe_expected';
  if (hasDangerousStorage || hasDangerousRole) {
    overallRisk = 'potentially_dangerous';
  } else if (executableBytecodeChanged || storageChanges.length > 0 || roleChanges.length > 0) {
    overallRisk = baseline ? 'review_required' : 'safe_expected';
  }

  const summaryParts: string[] = [];
  if (!baseline) {
    summaryParts.push(`Initial release manifest for v${target.version}.`);
  } else {
    summaryParts.push(
      executableBytecodeChanged
        ? `Executable bytecode changed (${bytecodeSizeDeltaBytes >= 0 ? '+' : ''}${bytecodeSizeDeltaBytes} bytes).`
        : 'Executable bytecode matches baseline.',
    );
    if (hasDangerousStorage) {
      summaryParts.push('CRITICAL: Storage layout collision/mutation detected.');
    } else if (storageLayoutChanged) {
      summaryParts.push('Storage layout safely extended (append-only).');
    } else {
      summaryParts.push('Storage layout unchanged.');
    }
    if (hasDangerousRole) {
      summaryParts.push('WARNING: Potentially dangerous privileged role change detected.');
    }
  }

  return {
    baselineVersion: baseline?.version ?? null,
    targetVersion: target.version,
    bytecodeChanged,
    executableBytecodeChanged,
    bytecodeSizeDeltaBytes,
    previousRuntimeBytecodeHash: baseline?.runtimeBytecodeHash ?? null,
    currentRuntimeBytecodeHash: target.runtimeBytecodeHash,
    storageLayoutChanged,
    storageChanges,
    roleChanges,
    overallRisk,
    summary: summaryParts.join(' '),
  };
}

export function buildReleaseManifest(input: {
  projectId: string;
  onchainProjectId: string;
  contractId: string;
  contractName: string;
  contractAddress: string;
  chainId: number;
  version: string;
  snapshot: VersionSnapshot;
  proxyAddress: string | null;
  implementationAddress: string | null;
  approvals?: ReleaseManifest['approvals'];
}): { manifest: ReleaseManifest; manifestHash: `0x${string}` } {
  const manifest: ReleaseManifest = {
    schemaVersion: '1.0.0',
    projectId: input.projectId,
    onchainProjectId: input.onchainProjectId,
    contractId: input.contractId,
    contractName: input.contractName,
    contractAddress: input.contractAddress,
    chainId: input.chainId,
    version: input.version,
    gitCommitHash: input.snapshot.gitCommitHash,
    compilerVersion: input.snapshot.compilerVersion,
    compilerSettings: input.snapshot.compilerSettings,
    sourceCodeHash: input.snapshot.sourceCodeHash,
    runtimeBytecodeHash: input.snapshot.runtimeBytecodeHash,
    executableBytecodeHash: input.snapshot.executableBytecodeHash,
    storageLayoutHash: input.snapshot.storageLayoutHash,
    proxyAddress: input.proxyAddress,
    implementationAddress: input.implementationAddress,
    approvals: input.approvals ?? [],
    createdAt: new Date().toISOString(),
  };

  return {
    manifest,
    manifestHash: computeManifestHash(manifest),
  };
}
