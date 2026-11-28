import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { CompilerConfig, CompilerIntegrityInfo, ManagedCompiledResult } from './compiler-manager';
import { CompilerManager, defaultCompilerManager } from './compiler-manager';
import { canonicalJson, keccak256Text } from './hash';
import { satisfiesSolidityPragma } from './pragma-resolver';
import { extractZipBufferSafely, normalizeSafeArchivePath, type ZipExtractionLimits } from './zip-archive';

export type ProjectLayoutType = 'foundry' | 'hardhat' | 'standard';

export interface ProjectResourceLimits {
  maxFiles?: number;
  maxTotalBytes?: number;
  maxDependencyFiles?: number;
  maxDependencyBytes?: number;
}

export interface ResolvedDependencyFile {
  path: string;
  sha256: string;
  bytes: number;
}

export interface ResolvedDependencyRecord {
  name: string;
  version: string;
  lockfileVersion: string | null;
  source: 'project_node_modules' | 'project_lib' | 'host_openzeppelin';
  files: ResolvedDependencyFile[];
  aggregateHash: string;
}

export interface ParsedProjectMetadata {
  name: string;
  layout: ProjectLayoutType;
  sourceDirectories: string[];
  remappings: string[];
  compilerVersion?: string;
  compilerConfig: CompilerConfig;
  declaredDependencies: Record<string, string>;
  lockfileVersions: Record<string, string>;
  lockfiles: Array<{ path: string; sha256: string }>;
}

export interface ResolvedProjectGraph {
  metadata: ParsedProjectMetadata;
  entryFile: string;
  sources: Record<string, string>;
  sourceFileHashes: Array<{ path: string; sha256: string; bytes: number }>;
  dependencies: ResolvedDependencyRecord[];
}

export interface ReproducibleBuildManifest {
  schemaVersion: '1.0.0';
  project: {
    name: string;
    layout: ProjectLayoutType;
    sourceDirectories: string[];
    entryFile: string;
    targetContract: string;
  };
  sourceFiles: Array<{ path: string; sha256: string; bytes: number }>;
  dependencies: ResolvedDependencyRecord[];
  lockfiles: Array<{ path: string; sha256: string }>;
  compilerVersion: string;
  compilerCommit: string;
  compilerIntegrity: CompilerIntegrityInfo;
  compilerSettings: Record<string, unknown>;
  remappings: string[];
  linkedLibraries: Record<string, Record<string, string>>;
  buildOutputs: {
    contractName: string;
    abiHash: string;
    creationBytecodeHash: string;
    runtimeBytecodeHash: string;
    executableBytecodeHash: string;
    storageLayoutHash: string;
    metadataHash: string | null;
  };
  buildManifestHash: string;
}

export interface ProjectCompileInput {
  files?: Record<string, string>;
  zipBuffer?: Buffer;
  zipBase64?: string;
  directoryPath?: string;
  entryFile?: string;
  targetContractName?: string;
  compilerVersion?: string;
  compilerConfig?: CompilerConfig;
  remappings?: string[];
  limits?: ProjectResourceLimits;
  zipLimits?: ZipExtractionLimits;
  timeoutMs?: number;
  memoryLimitMb?: number;
}

export interface ProjectCompileResult {
  compiled: ManagedCompiledResult;
  graph: ResolvedProjectGraph;
  buildManifest: ReproducibleBuildManifest;
}

export class ProjectSecurityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ProjectSecurityError';
  }
}

export class MissingDependencyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MissingDependencyError';
  }
}

export class IncompatibleDependencyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'IncompatibleDependencyError';
  }
}

export class ProjectResourceLimitError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ProjectResourceLimitError';
  }
}

const DEFAULT_PROJECT_LIMITS: Required<ProjectResourceLimits> = {
  maxFiles: 500,
  maxTotalBytes: 25 * 1024 * 1024,
  maxDependencyFiles: 300,
  maxDependencyBytes: 15 * 1024 * 1024,
};

function sha256String(content: string): string {
  return `0x${crypto.createHash('sha256').update(content, 'utf8').digest('hex')}`;
}

function normalizePosix(p: string): string {
  const parts = p.replace(/\\/g, '/').split('/');
  const stack: string[] = [];
  for (const part of parts) {
    if (!part || part === '.') continue;
    if (part === '..') {
      if (stack.length === 0) {
        throw new ProjectSecurityError(
          `Relative import escapes project root: '${p}'`,
        );
      }
      stack.pop();
    } else {
      stack.push(part);
    }
  }
  return stack.join('/');
}

/**
 * Extracts all Solidity import paths from source code, ignoring comments.
 */
export function extractSolidityImports(sourceCode: string): string[] {
  const stripped = sourceCode
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/[^\n]*/g, '');
  const imports: string[] = [];
  const regex =
    /\bimport\s+(?:(?:"([^"]+)"|'([^']+)')|(?:[^;]*?\bfrom\s+(?:"([^"]+)"|'([^']+)')))/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(stripped)) !== null) {
    const p = match[1] ?? match[2] ?? match[3] ?? match[4];
    if (p) imports.push(p.trim());
  }
  return imports;
}

function parseFoundryToml(content: string): {
  src?: string;
  libs: string[];
  remappings: string[];
  solcVersion?: string;
  compilerConfig: CompilerConfig;
} {
  const libs: string[] = [];
  const remappings: string[] = [];
  const compilerConfig: CompilerConfig = {};
  let src: string | undefined;
  let solcVersion: string | undefined;

  const srcMatch = content.match(/^\s*src\s*=\s*["']([^"']+)["']/m);
  if (srcMatch) src = srcMatch[1].replace(/^\.\//, '').replace(/\/+$/, '');

  const solcMatch = content.match(/^\s*(?:solc|solc_version)\s*=\s*["']([^"']+)["']/m);
  if (solcMatch) solcVersion = solcMatch[1].trim();

  const optMatch = content.match(/^\s*optimizer\s*=\s*(true|false)/m);
  const runsMatch = content.match(/^\s*optimizer_runs\s*=\s*(\d+)/m);
  if (optMatch || runsMatch) {
    compilerConfig.optimizer = {
      enabled: optMatch ? optMatch[1] === 'true' : true,
      runs: runsMatch ? Number(runsMatch[1]) : 200,
    };
  }

  const viaIrMatch = content.match(/^\s*via_ir\s*=\s*(true|false)/m);
  if (viaIrMatch) compilerConfig.viaIR = viaIrMatch[1] === 'true';

  const evmMatch = content.match(/^\s*evm_version\s*=\s*["']([^"']+)["']/m);
  if (evmMatch) compilerConfig.evmVersion = evmMatch[1].trim();

  const libsBlock = content.match(/libs\s*=\s*\[([^\]]*)\]/m);
  if (libsBlock) {
    for (const m of libsBlock[1].matchAll(/["']([^"']+)["']/g)) {
      libs.push(m[1].replace(/^\.\//, '').replace(/\/+$/, ''));
    }
  }

  const remapsBlock = content.match(/remappings\s*=\s*\[([^\]]*)\]/ms);
  if (remapsBlock) {
    for (const m of remapsBlock[1].matchAll(/["']([^"']+)["']/g)) {
      remappings.push(m[1].trim());
    }
  }

  return { src, libs, remappings, solcVersion, compilerConfig };
}

function parseHardhatConfigStatic(content: string): {
  sourcesDir?: string;
  solcVersion?: string;
  compilerConfig: CompilerConfig;
} {
  const compilerConfig: CompilerConfig = {};
  let solcVersion: string | undefined;
  let sourcesDir: string | undefined;

  const verMatch = content.match(/(?:solidity\s*:\s*["'](\d+\.\d+\.\d+)["']|version\s*:\s*["'](\d+\.\d+\.\d+)["'])/);
  if (verMatch) solcVersion = verMatch[1] ?? verMatch[2];

  const optMatch = content.match(/optimizer\s*:\s*\{[^}]*enabled\s*:\s*(true|false)/s);
  const runsMatch = content.match(/optimizer\s*:\s*\{[^}]*runs\s*:\s*(\d+)/s);
  if (optMatch || runsMatch) {
    compilerConfig.optimizer = {
      enabled: optMatch ? optMatch[1] === 'true' : true,
      runs: runsMatch ? Number(runsMatch[1]) : 200,
    };
  }

  const viaIrMatch = content.match(/viaIR\s*:\s*(true|false)/);
  if (viaIrMatch) compilerConfig.viaIR = viaIrMatch[1] === 'true';

  const evmMatch = content.match(/evmVersion\s*:\s*["']([^"']+)["']/);
  if (evmMatch) compilerConfig.evmVersion = evmMatch[1].trim();

  const srcMatch = content.match(/paths\s*:\s*\{[^}]*sources\s*:\s*["']([^"']+)["']/s);
  if (srcMatch) sourcesDir = srcMatch[1].replace(/^\.\//, '').replace(/\/+$/, '');

  return { sourcesDir, solcVersion, compilerConfig };
}

function parseLockfileVersions(files: Record<string, string>): {
  versions: Record<string, string>;
  lockfiles: Array<{ path: string; sha256: string }>;
} {
  const versions: Record<string, string> = {};
  const lockfiles: Array<{ path: string; sha256: string }> = [];

  if (files['package-lock.json']) {
    lockfiles.push({
      path: 'package-lock.json',
      sha256: sha256String(files['package-lock.json']),
    });
    try {
      const parsed = JSON.parse(files['package-lock.json']) as {
        packages?: Record<string, { version?: string }>;
        dependencies?: Record<string, { version?: string }>;
      };
      for (const [pkgPath, meta] of Object.entries(parsed.packages ?? {})) {
        if (!meta?.version) continue;
        const cleanName = pkgPath.replace(/^.*node_modules\//, '');
        if (cleanName) versions[cleanName] = meta.version;
      }
      for (const [pkgName, meta] of Object.entries(parsed.dependencies ?? {})) {
        if (meta?.version && !versions[pkgName]) versions[pkgName] = meta.version;
      }
    } catch {
      // Ignore malformed lockfile JSON
    }
  }

  if (files['yarn.lock']) {
    lockfiles.push({ path: 'yarn.lock', sha256: sha256String(files['yarn.lock']) });
  }
  if (files['pnpm-lock.yaml']) {
    lockfiles.push({ path: 'pnpm-lock.yaml', sha256: sha256String(files['pnpm-lock.yaml']) });
  }
  if (files['.gitmodules']) {
    lockfiles.push({ path: '.gitmodules', sha256: sha256String(files['.gitmodules']) });
  }

  return { versions, lockfiles };
}

function applyRemappings(importPath: string, remappings: string[]): string {
  // Longest-prefix match (standard solc remapping semantics)
  const parsed = remappings
    .map((r) => {
      const eq = r.indexOf('=');
      if (eq <= 0) return null;
      return { prefix: r.slice(0, eq), target: r.slice(eq + 1) };
    })
    .filter((x): x is { prefix: string; target: string } => Boolean(x))
    .sort((a, b) => b.prefix.length - a.prefix.length);

  for (const { prefix, target } of parsed) {
    if (importPath.startsWith(prefix)) {
      return `${target}${importPath.slice(prefix.length)}`;
    }
  }
  return importPath;
}

function getHostOpenZeppelinInfo(): { root: string; version: string } | null {
  try {
    const pkgPath = require.resolve('@openzeppelin/contracts/package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { version?: string };
    return {
      root: path.dirname(pkgPath),
      version: pkg.version ?? '5.1.0',
    };
  } catch {
    return null;
  }
}

function readPackageNameFromPath(depPath: string): string {
  const withoutNodeModules = depPath.replace(/^node_modules\//, '');
  if (withoutNodeModules.startsWith('@')) {
    const parts = withoutNodeModules.split('/');
    return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : withoutNodeModules;
  }
  if (depPath.startsWith('lib/')) {
    const parts = depPath.split('/');
    return parts[1] ?? 'lib';
  }
  return withoutNodeModules.split('/')[0] ?? depPath;
}

/**
 * Loads a project directory from disk safely, enforcing file count, byte limits,
 * and rejecting symlinks or paths escaping the root directory.
 */
export function loadProjectFromDirectory(
  directoryPath: string,
  limits: ProjectResourceLimits = {},
): Record<string, string> {
  const effective = { ...DEFAULT_PROJECT_LIMITS, ...limits };
  const absRoot = path.resolve(directoryPath);
  if (!fs.existsSync(absRoot) || !fs.statSync(absRoot).isDirectory()) {
    throw new Error(`Project directory does not exist: '${directoryPath}'`);
  }

  const files: Record<string, string> = {};
  let fileCount = 0;
  let totalBytes = 0;

  const SKIP_DIRS = new Set(['.git', 'out', 'cache', 'artifacts', 'typechain-types', 'dist', '.next']);

  const walk = (currentDir: string) => {
    const entries = fs.readdirSync(currentDir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = path.join(currentDir, entry.name);
      if (entry.isSymbolicLink()) {
        throw new ProjectSecurityError(
          `Symlink '${path.relative(absRoot, fullPath)}' is forbidden inside project directory`,
        );
      }
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        walk(fullPath);
        continue;
      }
      if (!entry.isFile()) continue;

      const rel = path.relative(absRoot, fullPath).replace(/\\/g, '/');
      if (
        !rel.endsWith('.sol') &&
        !rel.endsWith('.json') &&
        !rel.endsWith('.toml') &&
        !rel.endsWith('.txt') &&
        !rel.endsWith('.ts') &&
        !rel.endsWith('.js') &&
        !rel.endsWith('.cjs') &&
        !rel.endsWith('.mjs') &&
        !rel.endsWith('.lock') &&
        !rel.endsWith('.yaml') &&
        rel !== '.gitmodules'
      ) {
        continue;
      }

      const stat = fs.statSync(fullPath);
      fileCount += 1;
      totalBytes += stat.size;
      if (fileCount > effective.maxFiles) {
        throw new ProjectResourceLimitError(
          `Project exceeds maximum file count (${effective.maxFiles})`,
        );
      }
      if (totalBytes > effective.maxTotalBytes) {
        throw new ProjectResourceLimitError(
          `Project exceeds maximum total size (${effective.maxTotalBytes} bytes)`,
        );
      }
      files[rel] = fs.readFileSync(fullPath, 'utf8');
    }
  };

  walk(absRoot);
  return files;
}

/**
 * Resolves a multi-file Solidity project's structure, remappings, dependencies, and
 * dependency hashes while enforcing strict filesystem isolation and size limits.
 */
export function resolveSolidityProject(
  rawFiles: Record<string, string>,
  options: {
    entryFile?: string;
    remappings?: string[];
    compilerVersion?: string;
    compilerConfig?: CompilerConfig;
    limits?: ProjectResourceLimits;
  } = {},
): ResolvedProjectGraph {
  const limits = { ...DEFAULT_PROJECT_LIMITS, ...options.limits };

  // Normalize and validate all project file paths
  const projectFiles: Record<string, string> = {};
  let totalBytes = 0;
  const rawKeys = Object.keys(rawFiles);
  if (rawKeys.length === 0) {
    throw new Error('Project contains no files');
  }
  if (rawKeys.length > limits.maxFiles) {
    throw new ProjectResourceLimitError(
      `Project file count (${rawKeys.length}) exceeds limit (${limits.maxFiles})`,
    );
  }

  for (const [k, content] of Object.entries(rawFiles)) {
    const safeKey = normalizeSafeArchivePath(k);
    if (!safeKey) continue;
    totalBytes += Buffer.byteLength(content, 'utf8');
    if (totalBytes > limits.maxTotalBytes) {
      throw new ProjectResourceLimitError(
        `Project total size (${totalBytes} bytes) exceeds limit (${limits.maxTotalBytes} bytes)`,
      );
    }
    projectFiles[safeKey] = content;
  }

  // Parse package.json & lockfiles
  let projectName = 'ChainReleaseProject';
  const declaredDependencies: Record<string, string> = {};
  if (projectFiles['package.json']) {
    try {
      const pkg = JSON.parse(projectFiles['package.json']) as {
        name?: string;
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      if (pkg.name) projectName = pkg.name;
      Object.assign(declaredDependencies, pkg.devDependencies ?? {}, pkg.dependencies ?? {});
    } catch {
      // Ignore malformed package.json
    }
  }
  const { versions: lockfileVersions, lockfiles } = parseLockfileVersions(projectFiles);

  // Detect project layout & parse configs (Foundry / Hardhat / Standard)
  let layout: ProjectLayoutType = 'standard';
  const remappings: string[] = [];
  let configSolcVersion: string | undefined;
  let mergedCompilerConfig: CompilerConfig = {};
  const sourceDirsSet = new Set<string>();

  if (projectFiles['foundry.toml']) {
    layout = 'foundry';
    const parsed = parseFoundryToml(projectFiles['foundry.toml']);
    if (parsed.src) sourceDirsSet.add(parsed.src);
    remappings.push(...parsed.remappings);
    configSolcVersion = parsed.solcVersion;
    mergedCompilerConfig = { ...parsed.compilerConfig };
  }

  const hardhatFile = ['hardhat.config.ts', 'hardhat.config.js', 'hardhat.config.cjs', 'hardhat.config.mjs'].find(
    (f) => Boolean(projectFiles[f]),
  );
  if (hardhatFile) {
    if (layout === 'standard') layout = 'hardhat';
    const parsed = parseHardhatConfigStatic(projectFiles[hardhatFile]);
    if (parsed.sourcesDir) sourceDirsSet.add(parsed.sourcesDir);
    if (!configSolcVersion && parsed.solcVersion) configSolcVersion = parsed.solcVersion;
    mergedCompilerConfig = { ...parsed.compilerConfig, ...mergedCompilerConfig };
  }

  if (projectFiles['remappings.txt']) {
    if (layout === 'standard') layout = 'foundry';
    for (const line of projectFiles['remappings.txt'].split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed && !trimmed.startsWith('#') && trimmed.includes('=')) {
        remappings.push(trimmed);
      }
    }
  }

  // Merge user-provided remappings & compilerConfig (user overrides config file)
  if (options.remappings) remappings.push(...options.remappings);
  if (options.compilerConfig?.remappings) remappings.push(...options.compilerConfig.remappings);
  if (options.compilerConfig) {
    mergedCompilerConfig = {
      ...mergedCompilerConfig,
      ...options.compilerConfig,
      optimizer: options.compilerConfig.optimizer ?? mergedCompilerConfig.optimizer,
      metadata: options.compilerConfig.metadata ?? mergedCompilerConfig.metadata,
      libraries: options.compilerConfig.libraries ?? mergedCompilerConfig.libraries,
    };
  }
  const uniqueRemappings = Array.from(new Set(remappings));
  if (uniqueRemappings.length > 0) {
    mergedCompilerConfig.remappings = uniqueRemappings;
  }

  // Discover all non-dependency project .sol files
  const isDepPath = (p: string) => p.startsWith('node_modules/') || p.startsWith('lib/');
  const projectSolFiles = Object.keys(projectFiles)
    .filter((p) => p.endsWith('.sol') && !isDepPath(p))
    .sort();

  if (projectSolFiles.length === 0) {
    throw new Error('No Solidity (.sol) source files found in project');
  }

  for (const solPath of projectSolFiles) {
    const firstSlash = solPath.indexOf('/');
    sourceDirsSet.add(firstSlash > 0 ? solPath.slice(0, firstSlash) : '.');
  }

  const entryFile = options.entryFile
    ? normalizeSafeArchivePath(options.entryFile)
    : projectSolFiles[projectSolFiles.length - 1];

  if (!projectFiles[entryFile]) {
    throw new Error(`Entry Solidity file '${entryFile}' not found in project`);
  }

  // Recursively resolve all imports starting from project .sol files
  const resolvedSources: Record<string, string> = {};
  const depGroups = new Map<
    string,
    {
      name: string;
      version: string;
      lockfileVersion: string | null;
      source: ResolvedDependencyRecord['source'];
      files: Map<string, ResolvedDependencyFile>;
    }
  >();

  let depFileCount = 0;
  let depBytes = 0;
  const hostOz = getHostOpenZeppelinInfo();

  const recordDependencyFile = (
    depName: string,
    depSource: ResolvedDependencyRecord['source'],
    resolvedKey: string,
    content: string,
    explicitVersion?: string,
  ) => {
    const bytes = Buffer.byteLength(content, 'utf8');
    if (!resolvedSources[resolvedKey]) {
      depFileCount += 1;
      depBytes += bytes;
      if (depFileCount > limits.maxDependencyFiles) {
        throw new ProjectResourceLimitError(
          `Resolved dependency file count (${depFileCount}) exceeds limit (${limits.maxDependencyFiles})`,
        );
      }
      if (depBytes > limits.maxDependencyBytes) {
        throw new ProjectResourceLimitError(
          `Resolved dependency total size (${depBytes} bytes) exceeds limit (${limits.maxDependencyBytes} bytes)`,
        );
      }
    }

    const lockVer = lockfileVersions[depName] ?? null;
    const version = explicitVersion ?? lockVer ?? declaredDependencies[depName] ?? 'bundled';
    const existing = depGroups.get(depName) ?? {
      name: depName,
      version,
      lockfileVersion: lockVer,
      source: depSource,
      files: new Map<string, ResolvedDependencyFile>(),
    };
    existing.files.set(resolvedKey, {
      path: resolvedKey,
      sha256: sha256String(content),
      bytes,
    });
    depGroups.set(depName, existing);
  };

  const queue: string[] = [...projectSolFiles];
  for (const f of projectSolFiles) {
    resolvedSources[f] = projectFiles[f];
  }

  const visited = new Set<string>();
  while (queue.length > 0) {
    const currentFile = queue.shift()!;
    if (visited.has(currentFile)) continue;
    visited.add(currentFile);

    const content = resolvedSources[currentFile];
    const imports = extractSolidityImports(content);

    for (const rawImport of imports) {
      if (rawImport.includes('\0') || path.isAbsolute(rawImport) || /^[a-zA-Z]:/.test(rawImport)) {
        throw new ProjectSecurityError(
          `Unsafe import path '${rawImport}' in '${currentFile}' rejected`,
        );
      }

      // 1. Relative import (./ or ../)
      if (rawImport.startsWith('./') || rawImport.startsWith('../')) {
        const currentDir = currentFile.includes('/')
          ? currentFile.slice(0, currentFile.lastIndexOf('/'))
          : '';
        const targetKey = normalizePosix(currentDir ? `${currentDir}/${rawImport}` : rawImport);

        if (resolvedSources[targetKey]) {
          continue;
        }
        if (projectFiles[targetKey]) {
          resolvedSources[targetKey] = projectFiles[targetKey];
          if (isDepPath(targetKey)) {
            const depName = readPackageNameFromPath(targetKey);
            const depSource = targetKey.startsWith('lib/') ? 'project_lib' : 'project_node_modules';
            let pkgVer: string | undefined;
            const pkgJsonKey = targetKey.startsWith('node_modules/')
              ? `node_modules/${depName}/package.json`
              : `lib/${depName}/package.json`;
            if (projectFiles[pkgJsonKey]) {
              try {
                pkgVer = (JSON.parse(projectFiles[pkgJsonKey]) as { version?: string }).version;
              } catch {
                // ignore
              }
            }
            recordDependencyFile(depName, depSource, targetKey, projectFiles[targetKey], pkgVer);
          }
          queue.push(targetKey);
          continue;
        }

        const bundledNodeModTarget = normalizePosix(`node_modules/${targetKey}`);
        if (projectFiles[bundledNodeModTarget]) {
          const depName = readPackageNameFromPath(bundledNodeModTarget);
          let pkgVer: string | undefined;
          const pkgJsonKey = `node_modules/${depName}/package.json`;
          if (projectFiles[pkgJsonKey]) {
            try {
              pkgVer = (JSON.parse(projectFiles[pkgJsonKey]) as { version?: string }).version;
            } catch {
              // ignore
            }
          }
          recordDependencyFile(depName, 'project_node_modules', targetKey, projectFiles[bundledNodeModTarget], pkgVer);
          resolvedSources[targetKey] = projectFiles[bundledNodeModTarget];
          queue.push(targetKey);
          continue;
        }

        // If currentFile itself came from host OpenZeppelin, resolve relative imports inside host OZ root
        if (currentFile.startsWith('@openzeppelin/contracts/') && hostOz) {
          const relSub = targetKey.slice('@openzeppelin/contracts/'.length);
          const absCandidate = path.resolve(hostOz.root, relSub);
          if (!absCandidate.startsWith(hostOz.root + path.sep)) {
            throw new ProjectSecurityError(
              `OpenZeppelin relative import traversal blocked: '${rawImport}' in '${currentFile}'`,
            );
          }
          if (fs.existsSync(absCandidate)) {
            const ozContent = fs.readFileSync(absCandidate, 'utf8');
            recordDependencyFile('@openzeppelin/contracts', 'host_openzeppelin', targetKey, ozContent, hostOz.version);
            resolvedSources[targetKey] = ozContent;
            queue.push(targetKey);
            continue;
          }
        }

        throw new MissingDependencyError(
          `Unresolved relative import '${rawImport}' (resolved to '${targetKey}') from '${currentFile}'`,
        );
      }

      // 2. Non-relative import: apply remappings first
      const remapped = applyRemappings(rawImport, uniqueRemappings);
      const cleanRemapped = normalizePosix(remapped);

      // 2a. Direct match in uploaded project files (via remapping or root-relative)
      if (projectFiles[cleanRemapped]) {
        const depSource = cleanRemapped.startsWith('lib/')
          ? 'project_lib'
          : cleanRemapped.startsWith('node_modules/')
            ? 'project_node_modules'
            : null;
        if (depSource) {
          const depName = readPackageNameFromPath(cleanRemapped);
          let pkgVer: string | undefined;
          const pkgJsonKey =
            depSource === 'project_node_modules'
              ? `node_modules/${depName}/package.json`
              : `lib/${depName}/package.json`;
          if (projectFiles[pkgJsonKey]) {
            try {
              pkgVer = (JSON.parse(projectFiles[pkgJsonKey]) as { version?: string }).version;
            } catch {
              // ignore
            }
          }
          recordDependencyFile(depName, depSource, cleanRemapped, projectFiles[cleanRemapped], pkgVer);
        }
        resolvedSources[cleanRemapped] = projectFiles[cleanRemapped];
        queue.push(cleanRemapped);
        continue;
      }

      // 2b. Project-bundled node_modules/<rawImport>
      const nodeModCandidate = normalizePosix(`node_modules/${rawImport}`);
      if (projectFiles[nodeModCandidate]) {
        const depName = readPackageNameFromPath(nodeModCandidate);
        let pkgVer: string | undefined;
        const pkgJsonKey = `node_modules/${depName}/package.json`;
        if (projectFiles[pkgJsonKey]) {
          try {
            pkgVer = (JSON.parse(projectFiles[pkgJsonKey]) as { version?: string }).version;
          } catch {
            // ignore
          }
        }
        // Key by rawImport in Standard JSON so `import "@pkg/..."` resolves directly in solc
        recordDependencyFile(depName, 'project_node_modules', rawImport, projectFiles[nodeModCandidate], pkgVer);
        resolvedSources[rawImport] = projectFiles[nodeModCandidate];
        queue.push(rawImport);
        continue;
      }

      // 2c. Host @openzeppelin/contracts/* fallback (strictly version-checked against declared deps)
      if (rawImport.startsWith('@openzeppelin/contracts/') && hostOz) {
        const declaredOz =
          lockfileVersions['@openzeppelin/contracts'] ??
          declaredDependencies['@openzeppelin/contracts'];
        if (declaredOz && !satisfiesSolidityPragma(hostOz.version, declaredOz)) {
          throw new IncompatibleDependencyError(
            `Project declares '@openzeppelin/contracts@${declaredOz}', which is incompatible with host fallback '${hostOz.version}'. Bundle the required OpenZeppelin version in project node_modules/ or lib/.`,
          );
        }

        const relSub = rawImport.slice('@openzeppelin/contracts/'.length);
        const absCandidate = path.resolve(hostOz.root, relSub);
        if (!absCandidate.startsWith(hostOz.root + path.sep)) {
          throw new ProjectSecurityError(
            `OpenZeppelin import path traversal blocked: '${rawImport}'`,
          );
        }
        if (fs.existsSync(absCandidate)) {
          const ozContent = fs.readFileSync(absCandidate, 'utf8');
          recordDependencyFile('@openzeppelin/contracts', 'host_openzeppelin', rawImport, ozContent, hostOz.version);
          resolvedSources[rawImport] = ozContent;
          queue.push(rawImport);
          continue;
        }
      }

      throw new MissingDependencyError(
        `Missing dependency '${rawImport}' imported by '${currentFile}' (remapped: '${cleanRemapped}')`,
      );
    }
  }

  const sourceFileHashes = projectSolFiles.map((p) => ({
    path: p,
    sha256: sha256String(projectFiles[p]),
    bytes: Buffer.byteLength(projectFiles[p], 'utf8'),
  }));

  const dependencies: ResolvedDependencyRecord[] = Array.from(depGroups.values())
    .map((group) => {
      const filesArr = Array.from(group.files.values()).sort((a, b) =>
        a.path.localeCompare(b.path),
      );
      return {
        name: group.name,
        version: group.version,
        lockfileVersion: group.lockfileVersion,
        source: group.source,
        files: filesArr,
        aggregateHash: keccak256Text(canonicalJson(filesArr)),
      };
    })
    .sort((a, b) => a.name.localeCompare(b.name));

  return {
    metadata: {
      name: projectName,
      layout,
      sourceDirectories: Array.from(sourceDirsSet).sort(),
      remappings: uniqueRemappings,
      compilerVersion: options.compilerVersion ?? configSolcVersion,
      compilerConfig: mergedCompilerConfig,
      declaredDependencies,
      lockfileVersions,
      lockfiles,
    },
    entryFile,
    sources: resolvedSources,
    sourceFileHashes,
    dependencies,
  };
}

/**
 * Compiles a real multi-file Solidity project (from files map, directory, or ZIP archive)
 * using the isolated CompilerManager and produces a reproducible build manifest.
 */
export async function compileSolidityProjectPackage(
  input: ProjectCompileInput,
  manager: CompilerManager = defaultCompilerManager,
): Promise<ProjectCompileResult> {
  let rawFiles: Record<string, string>;

  if (input.zipBuffer || input.zipBase64) {
    const zipBuf = input.zipBuffer ?? Buffer.from(input.zipBase64!, 'base64');
    const extracted = extractZipBufferSafely(zipBuf, input.zipLimits);
    rawFiles = {};
    for (const [k, buf] of Object.entries(extracted)) {
      rawFiles[k] = buf.toString('utf8');
    }
  } else if (input.directoryPath) {
    rawFiles = loadProjectFromDirectory(input.directoryPath, input.limits);
  } else if (input.files) {
    rawFiles = input.files;
  } else {
    throw new Error('One of files, zipBuffer, zipBase64, or directoryPath must be provided');
  }

  const graph = resolveSolidityProject(rawFiles, {
    entryFile: input.entryFile,
    remappings: input.remappings,
    compilerVersion: input.compilerVersion,
    compilerConfig: input.compilerConfig,
    limits: input.limits,
  });

  const additionalSources: Record<string, string> = {};
  for (const [k, v] of Object.entries(graph.sources)) {
    if (k !== graph.entryFile) {
      additionalSources[k] = v;
    }
  }

  const compiled = await manager.compile({
    fileName: graph.entryFile,
    sourceCode: graph.sources[graph.entryFile],
    additionalSources,
    targetContractName: input.targetContractName,
    compilerVersion: graph.metadata.compilerVersion,
    compilerConfig: graph.metadata.compilerConfig,
    timeoutMs: input.timeoutMs,
    memoryLimitMb: input.memoryLimitMb,
  });

  const manifestCore = {
    schemaVersion: '1.0.0' as const,
    project: {
      name: graph.metadata.name,
      layout: graph.metadata.layout,
      sourceDirectories: graph.metadata.sourceDirectories,
      entryFile: graph.entryFile,
      targetContract: compiled.contractName,
    },
    sourceFiles: graph.sourceFileHashes,
    dependencies: graph.dependencies,
    lockfiles: graph.metadata.lockfiles,
    compilerVersion: compiled.compilerVersion,
    compilerCommit: compiled.compilerCommit,
    compilerIntegrity: compiled.compilerIntegrity,
    compilerSettings: compiled.compilerSettings,
    remappings: graph.metadata.remappings,
    linkedLibraries: graph.metadata.compilerConfig.libraries ?? {},
    buildOutputs: {
      contractName: compiled.contractName,
      abiHash: keccak256Text(canonicalJson(compiled.abi)),
      creationBytecodeHash: compiled.creationBytecodeHash,
      runtimeBytecodeHash: compiled.runtimeBytecodeHash,
      executableBytecodeHash: compiled.executableBytecodeHash,
      storageLayoutHash: compiled.storageLayoutHash,
      metadataHash: compiled.rawMetadata ? keccak256Text(compiled.rawMetadata) : null,
    },
  };

  const buildManifest: ReproducibleBuildManifest = {
    ...manifestCore,
    buildManifestHash: keccak256Text(canonicalJson(manifestCore)),
  };

  return {
    compiled,
    graph,
    buildManifest,
  };
}
