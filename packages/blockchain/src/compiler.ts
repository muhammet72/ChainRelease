import fs from 'node:fs';
import path from 'node:path';
import solc from 'solc';
import type {
  PrivilegedRoleSummary,
  StorageLayout,
  VerificationStatus,
} from '@chainrelease/shared';
import { canonicalJson, keccak256HexBytes, keccak256Text } from './hash';

export interface CompilerDiagnostic {
  severity: 'error' | 'warning' | 'info';
  message: string;
  formattedMessage: string;
  sourceLocation?: {
    start: number;
    end: number;
  };
}

export interface CompileSolidityOptions {
  additionalSources?: Record<string, string>;
  compilerOverrides?: Record<string, { compile: (input: string) => string; version: () => string }>;
}

export interface CompiledContractResult {
  contractName: string;
  compilerVersion: string;
  compilerSettings: Record<string, unknown>;
  abi: Array<Record<string, unknown>>;
  creationBytecode: string;
  creationBytecodeHash: string;
  runtimeBytecode: string;
  runtimeBytecodeHash: string;
  executableBytecode: string;
  executableBytecodeHash: string;
  sourceCodeHash: string;
  storageLayout: StorageLayout;
  storageLayoutHash: string;
  privilegedRoles: PrivilegedRoleSummary[];
  diagnostics: CompilerDiagnostic[];
  ast: Record<string, unknown> | null;
  asts?: Record<string, Record<string, unknown>>;
}

function getInstalledSolcSemver(versionFn?: () => string): string {
  const raw = versionFn?.() ?? solc.version?.() ?? '0.8.24';
  const match = raw.match(/(\d+\.\d+\.\d+)/);
  return match ? match[1] : raw;
}

function resolveSafeOpenZeppelinImport(importPath: string): { contents: string } | { error: string } {
  if (!importPath.startsWith('@openzeppelin/contracts/')) {
    return { error: `Import '${importPath}' is not allowed; only @openzeppelin/contracts/* or local additionalSources are permitted` };
  }
  if (importPath.includes('\0') || importPath.includes('..') || path.isAbsolute(importPath)) {
    return { error: `Unsafe import path '${importPath}' rejected` };
  }

  try {
    const ozPkgPath = require.resolve('@openzeppelin/contracts/package.json');
    const ozRoot = path.dirname(ozPkgPath);
    const relSubPath = importPath.slice('@openzeppelin/contracts/'.length);
    const resolved = path.resolve(ozRoot, relSubPath);

    if (!resolved.startsWith(ozRoot + path.sep)) {
      return { error: `Path traversal blocked for import '${importPath}'` };
    }
    if (!fs.existsSync(resolved)) {
      return { error: `OpenZeppelin contract not found: '${importPath}'` };
    }
    return { contents: fs.readFileSync(resolved, 'utf8') };
  } catch (err) {
    return {
      error: `Failed to resolve '${importPath}': ${err instanceof Error ? err.message : 'unknown error'}`,
    };
  }
}

/**
 * Strips the Solidity CBOR-encoded IPFS/Swarm metadata suffix from runtime bytecode
 * so bytecode equivalence verification works even when compiler metadata comments differ.
 */
export function stripCborMetadata(bytecodeHex: string): string {
  const clean = bytecodeHex.startsWith('0x') ? bytecodeHex.slice(2).toLowerCase() : bytecodeHex.toLowerCase();
  if (clean.length < 4) {
    return `0x${clean}`;
  }
  const lenBytes = parseInt(clean.slice(-4), 16);
  const totalMetaChars = lenBytes * 2 + 4;
  if (Number.isFinite(lenBytes) && lenBytes > 0 && lenBytes <= 128 && clean.length > totalMetaChars) {
    const candidate = clean.slice(clean.length - totalMetaChars, clean.length - 4);
    // Solidity CBOR metadata starts with 0xa2 or 0xa1 map prefix
    if (candidate.startsWith('a264') || candidate.startsWith('a165')) {
      return `0x${clean.slice(0, clean.length - totalMetaChars)}`;
    }
  }
  return `0x${clean}`;
}

/**
 * Extracts privileged function signatures and declared modifiers from ABI + Solidity source.
 */
export function extractPrivilegedRoles(
  abi: Array<Record<string, unknown>>,
  sourceCode: string,
): PrivilegedRoleSummary[] {
  const results: PrivilegedRoleSummary[] = [];
  const privilegedKeywords: Array<{
    pattern: RegExp;
    category: PrivilegedRoleSummary['category'];
  }> = [
    { pattern: /owner|ownership/i, category: 'ownership' },
    { pattern: /role|grant|revoke|renounce|admin|guardian|pauser/i, category: 'access_control' },
    { pattern: /upgrade|implementation|proxiable/i, category: 'upgrade' },
    { pattern: /withdraw|sweep|rescue|mint|burn|treasury|fee/i, category: 'treasury' },
    { pattern: /^set[A-Z]|pause|unpause|initialize/i, category: 'admin_setter' },
  ];

  for (const item of abi) {
    if (item.type !== 'function') continue;
    const stateMutability = String(item.stateMutability ?? '');
    if (stateMutability === 'view' || stateMutability === 'pure') continue;

    const fnName = String(item.name ?? '');
    const inputs = Array.isArray(item.inputs)
      ? item.inputs.map((inp: Record<string, unknown>) => String(inp.type ?? '')).join(',')
      : '';
    const signature = `${fnName}(${inputs})`;

    const fnHeaderRegex = new RegExp(
      `function\\s+${fnName}\\s*\\([^)]*\\)\\s*([^{;]+)`,
      'm',
    );
    const match = sourceCode.match(fnHeaderRegex);
    const headerModifiers: string[] = [];
    if (match?.[1]) {
      const tokens = match[1]
        .replace(/returns\s*\([^)]*\)/g, '')
        .split(/\s+/)
        .map((t) => t.trim())
        .filter(
          (t) =>
            t.length > 0 &&
            !['external', 'public', 'internal', 'private', 'payable', 'virtual', 'override'].includes(t),
        );
      for (const t of tokens) {
        const cleanMod = t.replace(/\(.*$/, '');
        if (cleanMod) headerModifiers.push(cleanMod);
      }
    }

    const matchedCategory = privilegedKeywords.find(
      (k) =>
        k.pattern.test(fnName) ||
        headerModifiers.some((m) => /only|auth|role|owner|admin|guard/i.test(m)),
    );

    if (matchedCategory) {
      results.push({
        functionName: fnName,
        signature,
        modifiers: headerModifiers,
        category: matchedCategory.category,
      });
    }
  }

  return results.sort((a, b) => a.signature.localeCompare(b.signature));
}

/**
 * Compiles Solidity source using `solc` Standard JSON Input with multi-file + safe OpenZeppelin
 * import resolution, compiler version enforcement, AST, storage layout, and privileged roles.
 */
export function compileSolidityContract(
  sourceCode: string,
  targetContractName?: string,
  compilerVersion = '0.8.24',
  options: CompileSolidityOptions = {},
): CompiledContractResult {
  const requestedSemver = compilerVersion.replace(/^v/, '').split('+')[0];
  const overrideCompiler = options.compilerOverrides?.[requestedSemver];
  const activeCompiler = overrideCompiler ?? solc;
  const installedSemver = getInstalledSolcSemver(activeCompiler.version);

  if (!overrideCompiler && requestedSemver && requestedSemver !== installedSemver) {
    throw new Error(
      `Requested Solidity compiler version '${compilerVersion}' does not match installed solc '${installedSemver}'`,
    );
  }

  const fileName = 'Contract.sol';
  const compilerSettings = {
    optimizer: { enabled: true, runs: 200 },
    outputSelection: {
      '*': {
        '*': [
          'abi',
          'evm.bytecode.object',
          'evm.deployedBytecode.object',
          'storageLayout',
          'metadata',
        ],
        '': ['ast'],
      },
    },
  };

  const additionalSources = options.additionalSources ?? {};
  const normalizedAdditional: Record<string, string> = {};
  const sources: Record<string, { content: string }> = {
    [fileName]: { content: sourceCode },
  };
  for (const [extraPath, extraContent] of Object.entries(additionalSources)) {
    if (extraPath.includes('\0') || extraPath.includes('..') || path.isAbsolute(extraPath)) {
      throw new Error(`Unsafe additional source path '${extraPath}'`);
    }
    const cleanKey = extraPath.replace(/^\.\//, '');
    normalizedAdditional[cleanKey] = extraContent;
    sources[cleanKey] = { content: extraContent };
  }

  const standardInput = {
    language: 'Solidity',
    sources,
    settings: compilerSettings,
  };

  const importCallback = (importPath: string): { contents: string } | { error: string } => {
    const cleanImport = importPath.replace(/^\.\//, '');
    if (Object.prototype.hasOwnProperty.call(normalizedAdditional, cleanImport)) {
      return { contents: normalizedAdditional[cleanImport] };
    }
    return resolveSafeOpenZeppelinImport(importPath);
  };

  const rawOutput = activeCompiler.compile(JSON.stringify(standardInput), {
    import: importCallback,
  });

  const parsed = JSON.parse(rawOutput) as {
    errors?: Array<{
      severity: 'error' | 'warning' | 'info';
      message: string;
      formattedMessage: string;
      sourceLocation?: { start: number; end: number };
    }>;
    contracts?: Record<string, Record<string, Record<string, unknown>>>;
    sources?: Record<string, { ast?: Record<string, unknown> }>;
  };

  const diagnostics: CompilerDiagnostic[] = (parsed.errors ?? []).map((err) => ({
    severity: err.severity,
    message: err.message,
    formattedMessage: err.formattedMessage,
    sourceLocation: err.sourceLocation,
  }));

  const fatalErrors = diagnostics.filter((d) => d.severity === 'error');
  if (fatalErrors.length > 0) {
    throw new Error(`Solidity compilation failed: ${fatalErrors.map((e) => e.message).join('; ')}`);
  }

  const fileContracts = parsed.contracts?.[fileName] ?? {};
  const availableNames = Object.keys(fileContracts);
  if (availableNames.length === 0) {
    throw new Error('No contract artifacts produced from Solidity source');
  }

  const chosenName =
    targetContractName && fileContracts[targetContractName]
      ? targetContractName
      : availableNames[availableNames.length - 1];

  const artifact = fileContracts[chosenName] as {
    abi?: Array<Record<string, unknown>>;
    evm?: {
      bytecode?: { object?: string };
      deployedBytecode?: { object?: string };
    };
    storageLayout?: StorageLayout;
  };

  const abi = artifact.abi ?? [];
  const creationHex = `0x${artifact.evm?.bytecode?.object ?? ''}`;
  const runtimeHex = `0x${artifact.evm?.deployedBytecode?.object ?? ''}`;
  const executableHex = stripCborMetadata(runtimeHex);
  const storageLayout: StorageLayout = artifact.storageLayout ?? { storage: [], types: {} };

  const asts: Record<string, Record<string, unknown>> = {};
  for (const [srcPath, srcObj] of Object.entries(parsed.sources ?? {})) {
    if (srcObj?.ast) {
      asts[srcPath] = srcObj.ast;
    }
  }

  const combinedSourceForHash =
    Object.keys(additionalSources).length > 0
      ? canonicalJson({ [fileName]: sourceCode, ...additionalSources })
      : sourceCode;

  return {
    contractName: chosenName,
    compilerVersion: activeCompiler.version?.() ?? compilerVersion,
    compilerSettings,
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
    privilegedRoles: extractPrivilegedRoles(abi, sourceCode),
    diagnostics,
    ast: parsed.sources?.[fileName]?.ast ?? null,
    asts,
  };
}

export function verifyRuntimeBytecodeMatch(
  compiledRuntimeBytecode: string,
  deployedRuntimeBytecode: string,
): {
  status: VerificationStatus;
  exactMatch: boolean;
  executableMatch: boolean;
  compiledHash: string;
  deployedHash: string;
} {
  const normCompiled = compiledRuntimeBytecode.toLowerCase();
  const normDeployed = deployedRuntimeBytecode.toLowerCase();
  const compiledHash = keccak256HexBytes(normCompiled);
  const deployedHash = keccak256HexBytes(normDeployed);

  if (normCompiled === normDeployed) {
    return {
      status: 'verified',
      exactMatch: true,
      executableMatch: true,
      compiledHash,
      deployedHash,
    };
  }

  const execCompiled = stripCborMetadata(normCompiled);
  const execDeployed = stripCborMetadata(normDeployed);
  if (execCompiled === execDeployed && execCompiled.length > 2) {
    return {
      status: 'partial_match',
      exactMatch: false,
      executableMatch: true,
      compiledHash,
      deployedHash,
    };
  }

  return {
    status: 'mismatch',
    exactMatch: false,
    executableMatch: false,
    compiledHash,
    deployedHash,
  };
}
