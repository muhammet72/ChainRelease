import {
  compareSemver,
  getCompilerRelease,
  listSupportedCompilerVersions,
  normalizeCompilerVersion,
  parseSemver,
  UnsupportedCompilerVersionError,
} from './compiler-catalogue';

export interface PragmaDirective {
  file: string;
  raw: string;
  constraint: string;
}

export interface PragmaResolutionResult {
  resolvedVersion: string;
  detectedPragmas: PragmaDirective[];
  selectionMode: 'explicit' | 'pragma' | 'default';
}

export interface CompilationUnitPlan {
  compilerVersion: string;
  files: string[];
  pragmas: PragmaDirective[];
}

export class IncompatiblePragmaError extends Error {
  constructor(
    message: string,
    public readonly details: {
      pragmas: PragmaDirective[];
      requestedVersion?: string;
      conflictingFiles?: string[];
    },
  ) {
    super(message);
    this.name = 'IncompatiblePragmaError';
  }
}

/**
 * Strips single-line comments, multi-line comments, and string literals so pragma detection
 * never matches commented-out or string-embedded text.
 */
function stripCommentsAndStrings(source: string): string {
  let out = '';
  let i = 0;
  const len = source.length;

  while (i < len) {
    const ch = source[i];
    const next = source[i + 1];

    if (ch === '/' && next === '/') {
      i += 2;
      while (i < len && source[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < len && !(source[i] === '*' && source[i + 1] === '/')) {
        if (source[i] === '\n') out += '\n';
        i += 1;
      }
      i += 2;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i += 1;
      while (i < len) {
        if (source[i] === '\\') {
          i += 2;
          continue;
        }
        if (source[i] === quote) {
          i += 1;
          break;
        }
        i += 1;
      }
      out += '""';
      continue;
    }
    out += ch;
    i += 1;
  }

  return out;
}

/**
 * Detects all `pragma solidity ...;` declarations in a Solidity source file.
 */
export function extractSolidityPragmas(sourceCode: string, file = 'Contract.sol'): PragmaDirective[] {
  const sanitized = stripCommentsAndStrings(sourceCode);
  const regex = /\bpragma\s+solidity\s+([^;]+);/g;
  const directives: PragmaDirective[] = [];
  let match: RegExpExecArray | null;

  while ((match = regex.exec(sanitized)) !== null) {
    const constraint = match[1].trim().replace(/\s+/g, ' ');
    if (constraint.length > 0) {
      directives.push({
        file,
        raw: match[0].trim(),
        constraint,
      });
    }
  }

  return directives;
}

interface ParsedPartialVersion {
  major: number;
  minor: number | null;
  patch: number | null;
}

function parsePartialVersion(token: string): ParsedPartialVersion | null {
  const clean = token.trim().replace(/^v/i, '');
  const parts = clean.split('.');
  if (parts.length < 1 || parts.length > 3) return null;

  const parsePart = (p: string | undefined): number | null => {
    if (p === undefined || p === '*' || p.toLowerCase() === 'x') return null;
    if (!/^\d+$/.test(p)) return Number.NaN;
    return Number(p);
  };

  const major = parsePart(parts[0]);
  const minor = parts.length >= 2 ? parsePart(parts[1]) : null;
  const patch = parts.length === 3 ? parsePart(parts[2]) : null;

  if (major === null || Number.isNaN(major)) return null;
  if (minor !== null && Number.isNaN(minor)) return null;
  if (patch !== null && Number.isNaN(patch)) return null;

  return { major, minor, patch };
}

function evaluateSingleComparator(version: string, comparator: string): boolean {
  const v = parseSemver(version);
  if (!v) return false;

  const trimmed = comparator.trim();
  if (!trimmed || trimmed === '*' || trimmed.toLowerCase() === 'x') return true;

  // Caret range (^0.8.0, ^0.4.24, ^0.8)
  if (trimmed.startsWith('^')) {
    const base = parsePartialVersion(trimmed.slice(1));
    if (!base) return false;
    const lower = `${base.major}.${base.minor ?? 0}.${base.patch ?? 0}`;
    if (compareSemver(version, lower) < 0) return false;

    if (base.major > 0) {
      return compareSemver(version, `${base.major + 1}.0.0`) < 0;
    }
    if (base.minor === null) {
      return compareSemver(version, '1.0.0') < 0;
    }
    if (base.minor > 0) {
      return compareSemver(version, `0.${base.minor + 1}.0`) < 0;
    }
    // ^0.0.x
    if (base.patch === null) {
      return compareSemver(version, '0.1.0') < 0;
    }
    return compareSemver(version, `0.0.${base.patch + 1}`) < 0;
  }

  // Tilde range (~0.8.20, ~0.8)
  if (trimmed.startsWith('~')) {
    const base = parsePartialVersion(trimmed.slice(1));
    if (!base) return false;
    const lower = `${base.major}.${base.minor ?? 0}.${base.patch ?? 0}`;
    if (compareSemver(version, lower) < 0) return false;
    if (base.minor === null) {
      return compareSemver(version, `${base.major + 1}.0.0`) < 0;
    }
    return compareSemver(version, `${base.major}.${base.minor + 1}.0`) < 0;
  }

  // Relational operators (>=, <=, >, <, =)
  const opMatch = trimmed.match(/^(>=|<=|>|<|=)\s*(.+)$/);
  if (opMatch) {
    const op = opMatch[1];
    const base = parsePartialVersion(opMatch[2]);
    if (!base) return false;

    const lower = `${base.major}.${base.minor ?? 0}.${base.patch ?? 0}`;
    if (op === '>=') return compareSemver(version, lower) >= 0;
    if (op === '>') {
      if (base.minor === null) return compareSemver(version, `${base.major + 1}.0.0`) >= 0;
      if (base.patch === null) return compareSemver(version, `${base.major}.${base.minor + 1}.0`) >= 0;
      return compareSemver(version, lower) > 0;
    }
    if (op === '<') return compareSemver(version, lower) < 0;
    if (op === '<=') {
      if (base.minor === null) return compareSemver(version, `${base.major + 1}.0.0`) < 0;
      if (base.patch === null) return compareSemver(version, `${base.major}.${base.minor + 1}.0`) < 0;
      return compareSemver(version, lower) <= 0;
    }
    // '=' with optional wildcards
    if (base.minor === null) return v.major === base.major;
    if (base.patch === null) return v.major === base.major && v.minor === base.minor;
    return compareSemver(version, lower) === 0;
  }

  // Bare version or wildcard (0.8.24, 0.8.x, 0.8.*)
  const bare = parsePartialVersion(trimmed);
  if (!bare) return false;
  if (bare.minor === null) return v.major === bare.major;
  if (bare.patch === null) return v.major === bare.major && v.minor === bare.minor;
  return compareSemver(version, `${bare.major}.${bare.minor}.${bare.patch}`) === 0;
}

function evaluateAndClause(version: string, clause: string): boolean {
  let normalized = clause.trim();
  if (!normalized) return false;

  // Handle hyphen ranges: "0.6.0 - 0.6.12"
  normalized = normalized.replace(
    /\b(v?\d+(?:\.\d+|\.[xX*]){0,2})\s+-\s+(v?\d+(?:\.\d+|\.[xX*]){0,2})\b/g,
    '>=$1 <=$2',
  );

  // Normalize spaces after operators (e.g., ">= 0.8.0" -> ">=0.8.0")
  normalized = normalized.replace(/(>=|<=|>|<|=|\^|~)\s+/g, '$1');

  const tokens = normalized.split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return false;
  return tokens.every((tok) => evaluateSingleComparator(version, tok));
}

/**
 * Evaluates whether an exact semver string (e.g. '0.8.24') satisfies a Solidity pragma
 * version constraint (supporting exact, ^, ~, >=, <=, >, <, hyphen ranges, wildcards, and ||).
 */
export function satisfiesSolidityPragma(version: string, constraint: string): boolean {
  const orClauses = constraint
    .split('||')
    .map((c) => c.trim())
    .filter(Boolean);
  if (orClauses.length === 0) return false;
  return orClauses.some((clause) => evaluateAndClause(version, clause));
}

export function findCompatibleVersions(
  pragmas: PragmaDirective[],
  availableVersions: string[] = listSupportedCompilerVersions(),
): string[] {
  if (pragmas.length === 0) {
    return [...availableVersions];
  }
  return availableVersions.filter((ver) =>
    pragmas.every((p) => satisfiesSolidityPragma(ver, p.constraint)),
  );
}

export interface ResolveCompilerOptions {
  explicitVersion?: string;
  defaultVersion?: string;
  preferVersion?: string;
  availableVersions?: string[];
}

/**
 * Resolves the exact compiler version for a set of Solidity source files.
 * - Never silently compiles a legacy contract using a newer incompatible compiler.
 * - Explicitly explains incompatible pragma constraints or unsupported versions.
 */
export function resolveCompilerVersionForSources(
  sources: Record<string, string>,
  options: ResolveCompilerOptions = {},
): PragmaResolutionResult {
  const availableVersions = options.availableVersions ?? listSupportedCompilerVersions();
  const detectedPragmas: PragmaDirective[] = [];

  for (const [file, content] of Object.entries(sources)) {
    detectedPragmas.push(...extractSolidityPragmas(content, file));
  }

  if (options.explicitVersion) {
    const normalized = normalizeCompilerVersion(options.explicitVersion);
    const release = getCompilerRelease(normalized);
    if (!release && !availableVersions.includes(normalized)) {
      throw new UnsupportedCompilerVersionError(
        `Solidity compiler version '${options.explicitVersion}' is not an official supported stable release (>= 0.4.0)`,
      );
    }

    const incompatible = detectedPragmas.filter(
      (p) => !satisfiesSolidityPragma(normalized, p.constraint),
    );
    if (incompatible.length > 0) {
      const summary = incompatible.map((p) => `${p.file} (${p.raw})`).join(', ');
      throw new IncompatiblePragmaError(
        `Requested Solidity compiler '${normalized}' is incompatible with source pragma(s): ${summary}. Refusing to silently compile with a mismatched compiler.`,
        {
          pragmas: detectedPragmas,
          requestedVersion: normalized,
          conflictingFiles: [...new Set(incompatible.map((p) => p.file))],
        },
      );
    }

    return {
      resolvedVersion: normalized,
      detectedPragmas,
      selectionMode: 'explicit',
    };
  }

  if (detectedPragmas.length > 0) {
    const compatible = findCompatibleVersions(detectedPragmas, availableVersions);
    if (compatible.length === 0) {
      const summary = detectedPragmas.map((p) => `${p.file}: ${p.raw}`).join('; ');
      throw new IncompatiblePragmaError(
        `No official Solidity compiler release (>= 0.4.0) satisfies all pragma constraints simultaneously: ${summary}`,
        {
          pragmas: detectedPragmas,
          conflictingFiles: [...new Set(detectedPragmas.map((p) => p.file))],
        },
      );
    }

    const preferred = options.preferVersion
      ? normalizeCompilerVersion(options.preferVersion)
      : null;
    const chosen =
      preferred && compatible.includes(preferred) ? preferred : compatible[0];

    return {
      resolvedVersion: chosen,
      detectedPragmas,
      selectionMode: 'pragma',
    };
  }

  const fallback = normalizeCompilerVersion(options.defaultVersion ?? '0.8.24');
  return {
    resolvedVersion: fallback,
    detectedPragmas,
    selectionMode: 'default',
  };
}

/**
 * Plans one or more compilation units for a multi-file project.
 * When `allowMultipleCompilationUnits` is true and files have incompatible pragmas,
 * partitions them into minimal compatible compiler groups.
 */
export function planCompilationUnits(
  sources: Record<string, string>,
  options: {
    allowMultipleCompilationUnits?: boolean;
    explicitVersion?: string;
    defaultVersion?: string;
    availableVersions?: string[];
  } = {},
): CompilationUnitPlan[] {
  const fileNames = Object.keys(sources);
  if (fileNames.length === 0) {
    throw new Error('At least one Solidity source file is required');
  }

  // First try a single unified compilation unit
  try {
    const unified = resolveCompilerVersionForSources(sources, {
      explicitVersion: options.explicitVersion,
      defaultVersion: options.defaultVersion,
      availableVersions: options.availableVersions,
    });
    return [
      {
        compilerVersion: unified.resolvedVersion,
        files: fileNames,
        pragmas: unified.detectedPragmas,
      },
    ];
  } catch (err) {
    if (!options.allowMultipleCompilationUnits || options.explicitVersion) {
      throw err;
    }
  }

  // Partition files by their highest compatible compiler version
  const availableVersions = options.availableVersions ?? listSupportedCompilerVersions();
  const grouped = new Map<string, { files: string[]; pragmas: PragmaDirective[] }>();

  for (const file of fileNames) {
    const res = resolveCompilerVersionForSources(
      { [file]: sources[file] },
      { defaultVersion: options.defaultVersion, availableVersions },
    );
    const existing = grouped.get(res.resolvedVersion) ?? { files: [], pragmas: [] };
    existing.files.push(file);
    existing.pragmas.push(...res.detectedPragmas);
    grouped.set(res.resolvedVersion, existing);
  }

  return Array.from(grouped.entries()).map(([compilerVersion, group]) => ({
    compilerVersion,
    files: group.files,
    pragmas: group.pragmas,
  }));
}
