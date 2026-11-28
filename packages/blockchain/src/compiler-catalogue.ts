import catalogueData from './compiler-catalogue-data.json';

export const TRUSTED_SOLC_BASE_URL = 'https://binaries.soliditylang.org/bin/';
export const ALLOWED_COMPILER_HOSTS = new Set(['binaries.soliditylang.org']);

export interface CompilerReleaseEntry {
  version: string;
  longVersion: string;
  commit: string;
  path: string;
  sha256: string;
  keccak256: string;
}

export interface CompilerBugInfo {
  name: string;
  uid: string | null;
  summary: string;
  severity: string;
  introduced: string | null;
  fixed: string | null;
  link: string | null;
}

export interface CompilerCatalogue {
  source: string;
  bugsSource: string;
  generatedAt: string;
  minSupportedVersion: string;
  latestRelease: string;
  releases: Record<string, CompilerReleaseEntry>;
  bugs: Record<string, CompilerBugInfo>;
  bugsByVersion: Record<string, string[]>;
}

export class CompilerSecurityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CompilerSecurityError';
  }
}

export class CompilerIntegrityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CompilerIntegrityError';
  }
}

export class CompilerDownloadError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CompilerDownloadError';
  }
}

export class UnsupportedCompilerVersionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UnsupportedCompilerVersionError';
  }
}

const typedCatalogue = catalogueData as unknown as CompilerCatalogue;

export interface SemverTuple {
  major: number;
  minor: number;
  patch: number;
  raw: string;
}

export function normalizeCompilerVersion(rawVersion: string): string {
  const cleaned = rawVersion.trim().replace(/^v/i, '').split('+')[0].trim();
  const match = cleaned.match(/^(\d+)\.(\d+)\.(\d+)$/);
  if (!match) {
    return cleaned;
  }
  return `${Number(match[1])}.${Number(match[2])}.${Number(match[3])}`;
}

export function parseSemver(version: string): SemverTuple | null {
  const normalized = normalizeCompilerVersion(version);
  const match = normalized.match(/^(\d+)\.(\d+)\.(\d+)$/);
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    raw: normalized,
  };
}

export function compareSemver(a: string, b: string): number {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) {
    throw new Error(`Invalid semver comparison: '${a}' vs '${b}'`);
  }
  if (pa.major !== pb.major) return pa.major - pb.major;
  if (pa.minor !== pb.minor) return pa.minor - pb.minor;
  return pa.patch - pb.patch;
}

export function getCompilerCatalogue(): CompilerCatalogue {
  return typedCatalogue;
}

export function listSupportedCompilerVersions(): string[] {
  return Object.keys(typedCatalogue.releases).sort((a, b) => compareSemver(b, a));
}

export function getCompilerRelease(version: string): CompilerReleaseEntry | null {
  const normalized = normalizeCompilerVersion(version);
  return typedCatalogue.releases[normalized] ?? null;
}

export function getKnownCompilerBugs(version: string): CompilerBugInfo[] {
  const normalized = normalizeCompilerVersion(version);
  const names = typedCatalogue.bugsByVersion[normalized] ?? [];
  return names
    .map((name) => typedCatalogue.bugs[name])
    .filter((entry): entry is CompilerBugInfo => Boolean(entry));
}

/**
 * Validates that a compiler binary URL belongs strictly to the official trusted host,
 * uses HTTPS, has no embedded credentials, and references a valid soljson filename.
 */
export function validateCompilerDownloadUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new CompilerSecurityError(`Invalid compiler download URL: '${rawUrl}'`);
  }

  if (parsed.protocol !== 'https:') {
    throw new CompilerSecurityError(
      `Untrusted compiler download protocol '${parsed.protocol}'; only HTTPS is allowed`,
    );
  }

  if (parsed.username || parsed.password) {
    throw new CompilerSecurityError('Compiler download URL must not contain credentials');
  }

  if (!ALLOWED_COMPILER_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new CompilerSecurityError(
      `Arbitrary compiler download host '${parsed.hostname}' is blocked; only official binaries.soliditylang.org is permitted`,
    );
  }

  if (
    parsed.pathname.includes('..') ||
    parsed.pathname.includes('\0') ||
    !/^\/bin\/soljson-v\d+\.\d+\.\d+\+commit\.[a-f0-9]+\.js$/i.test(parsed.pathname)
  ) {
    throw new CompilerSecurityError(
      `Untrusted compiler binary path '${parsed.pathname}' rejected`,
    );
  }

  return parsed;
}

export function buildTrustedCompilerDownloadUrl(release: CompilerReleaseEntry): string {
  const candidate = `${TRUSTED_SOLC_BASE_URL}${release.path}`;
  return validateCompilerDownloadUrl(candidate).toString();
}
