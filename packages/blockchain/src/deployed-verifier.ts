import { createPublicClient, getAddress, http, isAddress, type Address, type Hex } from 'viem';
import { stripCborMetadata } from './compiler';
import {
  compileSolidityWithManager,
  type CompilerConfig,
  type ImmutableReferencesMap,
} from './compiler-manager';
import { canonicalJson, keccak256HexBytes, keccak256Text } from './hash';
import { compileSolidityProjectPackage } from './project-resolver';
import { createSafeRpcFetch, validateRpcUrl } from './rpc-security';

export type DeployedVerificationStatus =
  | 'verified'
  | 'partial_match'
  | 'mismatch'
  | 'unverified'
  | 'failed';

export interface RuntimeVerificationDetail {
  status: 'verified' | 'partial_match' | 'mismatch';
  exactMatch: boolean;
  executableMatch: boolean;
  metadataMatched: boolean;
  immutableMatch: boolean;
  extractedImmutables: Record<string, string>;
  compiledHash: string;
  deployedHash: string;
  mismatches: string[];
}

export interface CreationVerificationDetail {
  checked: boolean;
  creationMatch: boolean;
  constructorArgsMatch: boolean;
  expectedConstructorArgs: string | null;
  actualConstructorArgs: string | null;
  mismatches: string[];
}

export interface SourcifyCheckResult {
  checked: boolean;
  status: 'perfect' | 'partial' | 'not_found' | 'error';
  chainId: number;
  address: string;
  error?: string;
}

export interface ExplorerCheckResult {
  checked: boolean;
  status: 'verified' | 'unverified' | 'error';
  explorerUrl: string;
  contractName?: string;
  compilerVersion?: string;
  optimizationUsed?: boolean;
  runs?: number;
  error?: string;
}

export interface DeployedVerificationRequest {
  address: string;
  expectedChainId: number;
  rpcUrl?: string;
  deployedRuntimeBytecode?: string;
  deployedCreationTxInput?: string;
  deploymentTxHash?: string;
  constructorArgsHex?: string;
  // Either provide precompiled artifacts OR source/project to compile
  compiledRuntimeBytecode?: string;
  compiledCreationBytecode?: string;
  immutableReferences?: ImmutableReferencesMap;
  compilerVersion?: string;
  compilerSettings?: Record<string, unknown>;
  sourceCode?: string;
  files?: Record<string, string>;
  entryFile?: string;
  targetContractName?: string;
  compilerConfig?: CompilerConfig;
  // Optional external explorer / Sourcify cross-checks
  checkSourcify?: boolean;
  explorerApiUrl?: string;
  explorerApiKey?: string;
  fetchFn?: typeof fetch;
}

export interface DeployedVerificationReport {
  status: DeployedVerificationStatus;
  address: string;
  chainIdExpected: number;
  chainIdActual: number | null;
  chainIdMatched: boolean;
  compilerVersion: string | null;
  compilerSettings: Record<string, unknown> | null;
  runtimeCheck: RuntimeVerificationDetail | null;
  creationCheck: CreationVerificationDetail;
  sourcify: SourcifyCheckResult | null;
  explorer: ExplorerCheckResult | null;
  rpcReachable: boolean;
  mismatches: string[];
  notes: string[];
  verificationEvidenceHash: string;
}

function normalizeHex(hex: string): string {
  const clean = hex.trim().toLowerCase();
  return clean.startsWith('0x') ? clean.slice(2) : clean;
}

/**
 * Masks immutable reference byte ranges in compiled & deployed runtime bytecode and checks:
 * 1. Unlinked library placeholders (`__$...$__`)
 * 2. Consistency of repeated immutable slots for the same AST ID
 * 3. Exact match (with metadata) vs partial_match (executable-only, CBOR metadata differs) vs mismatch
 */
export function verifyRuntimeWithImmutables(params: {
  compiledRuntimeBytecode: string;
  deployedRuntimeBytecode: string;
  immutableReferences?: ImmutableReferencesMap;
}): RuntimeVerificationDetail {
  const mismatches: string[] = [];
  const extractedImmutables: Record<string, string> = {};

  const compiledHex = normalizeHex(params.compiledRuntimeBytecode);
  const deployedHex = normalizeHex(params.deployedRuntimeBytecode);
  const compiledHash = keccak256HexBytes(`0x${compiledHex}`);
  const deployedHash = keccak256HexBytes(`0x${deployedHex}`);

  if (compiledHex.includes('__$') || compiledHex.includes('__')) {
    mismatches.push(
      'Compiled runtime bytecode contains unlinked library placeholders (__$...$__); provide exact linked library addresses.',
    );
    return {
      status: 'mismatch',
      exactMatch: false,
      executableMatch: false,
      metadataMatched: false,
      immutableMatch: false,
      extractedImmutables,
      compiledHash,
      deployedHash,
      mismatches,
    };
  }

  if (!deployedHex || deployedHex.length === 0) {
    mismatches.push('Deployed runtime bytecode is empty (no contract code at target address).');
    return {
      status: 'mismatch',
      exactMatch: false,
      executableMatch: false,
      metadataMatched: false,
      immutableMatch: false,
      extractedImmutables,
      compiledHash,
      deployedHash,
      mismatches,
    };
  }

  // Direct exact match (no immutables or identical values)
  if (compiledHex === deployedHex) {
    return {
      status: 'verified',
      exactMatch: true,
      executableMatch: true,
      metadataMatched: true,
      immutableMatch: true,
      extractedImmutables,
      compiledHash,
      deployedHash,
      mismatches,
    };
  }

  const immRefs = params.immutableReferences ?? {};
  const hasImmutables = Object.keys(immRefs).length > 0;

  const maskImmutables = (
    comp: string,
    depl: string,
  ): { maskedComp: string; maskedDepl: string; consistent: boolean } => {
    if (!hasImmutables) {
      return { maskedComp: comp, maskedDepl: depl, consistent: true };
    }
    const compArr = comp.split('');
    const deplArr = depl.split('');
    let consistent = true;

    for (const [astId, slices] of Object.entries(immRefs)) {
      let seenValue: string | null = null;
      for (const slice of slices) {
        const charStart = slice.start * 2;
        const charLen = slice.length * 2;
        if (charStart + charLen > comp.length || charStart + charLen > depl.length) {
          consistent = false;
          mismatches.push(
            `Immutable reference #${astId} (byte ${slice.start}, len ${slice.length}) exceeds bytecode length.`,
          );
          continue;
        }
        const deployedVal = `0x${depl.slice(charStart, charStart + charLen)}`;
        if (seenValue === null) {
          seenValue = deployedVal;
          extractedImmutables[astId] = deployedVal;
        } else if (seenValue !== deployedVal) {
          consistent = false;
          mismatches.push(
            `Inconsistent deployed immutable value for AST node #${astId}: expected ${seenValue}, found ${deployedVal} at byte offset ${slice.start}.`,
          );
        }
        for (let i = charStart; i < charStart + charLen; i += 1) {
          compArr[i] = '0';
          deplArr[i] = '0';
        }
      }
    }

    return {
      maskedComp: compArr.join(''),
      maskedDepl: deplArr.join(''),
      consistent,
    };
  };

  // Full runtime comparison with immutables masked
  const fullMask = maskImmutables(compiledHex, deployedHex);
  if (fullMask.consistent && fullMask.maskedComp === fullMask.maskedDepl) {
    return {
      status: 'verified',
      exactMatch: true,
      executableMatch: true,
      metadataMatched: true,
      immutableMatch: true,
      extractedImmutables,
      compiledHash,
      deployedHash,
      mismatches,
    };
  }

  // Executable-only comparison (strip CBOR metadata suffix)
  const execComp = normalizeHex(stripCborMetadata(`0x${compiledHex}`));
  const execDepl = normalizeHex(stripCborMetadata(`0x${deployedHex}`));
  const execMask = maskImmutables(execComp, execDepl);

  if (execMask.consistent && execMask.maskedComp === execMask.maskedDepl && execComp.length > 0) {
    mismatches.push(
      'Executable runtime bytecode matches, but CBOR compiler metadata suffix differs (partial_match; compiler settings, file paths, or comments differ).',
    );
    return {
      status: 'partial_match',
      exactMatch: false,
      executableMatch: true,
      metadataMatched: false,
      immutableMatch: true,
      extractedImmutables,
      compiledHash,
      deployedHash,
      mismatches,
    };
  }

  if (compiledHex.length !== deployedHex.length) {
    mismatches.push(
      `Runtime bytecode length mismatch: compiled ${compiledHex.length / 2} bytes vs deployed ${deployedHex.length / 2} bytes (source, compiler version, optimizer, or EVM version differs).`,
    );
  } else if (mismatches.length === 0) {
    mismatches.push(
      'Runtime bytecode differs from compiled output (source code, compiler version, optimizer runs, linked libraries, or immutable values do not match).',
    );
  }

  return {
    status: 'mismatch',
    exactMatch: false,
    executableMatch: false,
    metadataMatched: false,
    immutableMatch: fullMask.consistent,
    extractedImmutables,
    compiledHash,
    deployedHash,
    mismatches,
  };
}

/**
 * Verifies creation bytecode and ABI-encoded constructor arguments against deployment tx input.
 */
export function verifyCreationBytecodeAndArgs(params: {
  compiledCreationBytecode: string;
  deployedCreationTxInput: string;
  expectedConstructorArgsHex?: string;
}): CreationVerificationDetail {
  const mismatches: string[] = [];
  const compHex = normalizeHex(params.compiledCreationBytecode);
  const txHex = normalizeHex(params.deployedCreationTxInput);
  const expectedArgs =
    params.expectedConstructorArgsHex !== undefined
      ? normalizeHex(params.expectedConstructorArgsHex)
      : null;

  if (compHex.includes('__$')) {
    mismatches.push('Compiled creation bytecode contains unlinked library placeholders.');
    return {
      checked: true,
      creationMatch: false,
      constructorArgsMatch: false,
      expectedConstructorArgs: expectedArgs !== null ? `0x${expectedArgs}` : null,
      actualConstructorArgs: null,
      mismatches,
    };
  }

  const creationMatch = txHex.startsWith(compHex) && compHex.length > 0;
  const actualArgsHex = creationMatch ? txHex.slice(compHex.length) : null;

  if (!creationMatch) {
    mismatches.push(
      'Creation bytecode prefix does not match deployment transaction input (source, compiler version, optimizer, or linked library differs).',
    );
    return {
      checked: true,
      creationMatch: false,
      constructorArgsMatch: false,
      expectedConstructorArgs: expectedArgs !== null ? `0x${expectedArgs}` : null,
      actualConstructorArgs: null,
      mismatches,
    };
  }

  let constructorArgsMatch = true;
  if (expectedArgs !== null && actualArgsHex !== expectedArgs) {
    constructorArgsMatch = false;
    mismatches.push(
      `Constructor arguments mismatch: expected 0x${expectedArgs || '(empty)'}, deployed transaction used 0x${actualArgsHex || '(empty)'}.`,
    );
  }

  return {
    checked: true,
    creationMatch: true,
    constructorArgsMatch,
    expectedConstructorArgs: expectedArgs !== null ? `0x${expectedArgs}` : null,
    actualConstructorArgs: actualArgsHex !== null ? `0x${actualArgsHex}` : null,
    mismatches,
  };
}

/**
 * Queries Sourcify verification status for a deployed contract address & chainId.
 */
export async function querySourcifyVerification(
  chainId: number,
  address: string,
  fetchFn: typeof fetch = fetch,
): Promise<SourcifyCheckResult> {
  const checksumAddr = getAddress(address);
  const url = `https://sourcify.dev/server/check-all-by-addresses?addresses=${checksumAddr}&chainIds=${chainId}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetchFn(url, { method: 'GET', signal: controller.signal });
    if (!res.ok) {
      return {
        checked: true,
        status: 'error',
        chainId,
        address: checksumAddr,
        error: `Sourcify API HTTP ${res.status}`,
      };
    }
    const data = (await res.json()) as Array<{
      address?: string;
      chainIds?: Array<{ chainId?: string; status?: string }>;
    }>;
    const chainEntry = data?.[0]?.chainIds?.find((c) => Number(c.chainId) === chainId);
    const rawStatus = chainEntry?.status;
    if (rawStatus === 'perfect') {
      return { checked: true, status: 'perfect', chainId, address: checksumAddr };
    }
    if (rawStatus === 'partial') {
      return { checked: true, status: 'partial', chainId, address: checksumAddr };
    }
    return { checked: true, status: 'not_found', chainId, address: checksumAddr };
  } catch (err) {
    return {
      checked: true,
      status: 'error',
      chainId,
      address: checksumAddr,
      error: err instanceof Error ? err.message : String(err),
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Queries an Etherscan-compatible explorer API for source verification metadata (SSRF-validated).
 */
export async function queryExplorerVerification(
  explorerApiUrl: string,
  address: string,
  apiKey?: string,
  fetchFn?: typeof fetch,
): Promise<ExplorerCheckResult> {
  const checksumAddr = getAddress(address);
  try {
    await validateRpcUrl(explorerApiUrl, {
      nodeEnv: process.env.NODE_ENV,
      allowLocalhost: process.env.NODE_ENV !== 'production',
    });
  } catch (err) {
    return {
      checked: true,
      status: 'error',
      explorerUrl: explorerApiUrl,
      error: err instanceof Error ? err.message : 'Invalid explorer URL',
    };
  }

  const base = explorerApiUrl.includes('?') ? `${explorerApiUrl}&` : `${explorerApiUrl}?`;
  const url = `${base}module=contract&action=getsourcecode&address=${checksumAddr}${apiKey ? `&apikey=${encodeURIComponent(apiKey)}` : ''}`;
  const activeFetch = fetchFn ?? createSafeRpcFetch();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);

  try {
    const res = await activeFetch(url, { method: 'GET', signal: controller.signal });
    if (!res.ok) {
      return {
        checked: true,
        status: 'error',
        explorerUrl: explorerApiUrl,
        error: `Explorer API HTTP ${res.status}`,
      };
    }
    const json = (await res.json()) as {
      status?: string;
      message?: string;
      result?: Array<{
        SourceCode?: string;
        ContractName?: string;
        CompilerVersion?: string;
        OptimizationUsed?: string;
        Runs?: string;
      }>;
    };
    const first = Array.isArray(json.result) ? json.result[0] : undefined;
    if (!first || !first.SourceCode || first.SourceCode.trim().length === 0) {
      return {
        checked: true,
        status: 'unverified',
        explorerUrl: explorerApiUrl,
      };
    }
    return {
      checked: true,
      status: 'verified',
      explorerUrl: explorerApiUrl,
      contractName: first.ContractName,
      compilerVersion: first.CompilerVersion,
      optimizationUsed: first.OptimizationUsed === '1',
      runs: first.Runs ? Number(first.Runs) : undefined,
    };
  } catch (err) {
    return {
      checked: true,
      status: 'error',
      explorerUrl: explorerApiUrl,
      error: err instanceof Error ? err.message : String(err),
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Full end-to-end deployed contract verification:
 * - Validates address & chain ID against real RPC
 * - Retrieves deployed bytecode & optional creation tx from RPC
 * - Compiles source/project with exact settings when needed
 * - Verifies runtime bytecode (with immutableReferences & CBOR metadata), creation bytecode, and constructor args
 * - Optionally cross-checks Sourcify and Etherscan-compatible explorers
 * - Never declares full `verified` on partial metadata matches or mismatches.
 */
export async function verifyDeployedContract(
  req: DeployedVerificationRequest,
): Promise<DeployedVerificationReport> {
  const mismatches: string[] = [];
  const notes: string[] = [];

  if (!isAddress(req.address)) {
    const core = {
      status: 'failed' as const,
      address: req.address,
      chainIdExpected: req.expectedChainId,
      chainIdActual: null,
      chainIdMatched: false,
      mismatches: [`Invalid deployed contract address: '${req.address}'`],
    };
    return {
      ...core,
      compilerVersion: null,
      compilerSettings: null,
      runtimeCheck: null,
      creationCheck: {
        checked: false,
        creationMatch: false,
        constructorArgsMatch: false,
        expectedConstructorArgs: null,
        actualConstructorArgs: null,
        mismatches: [],
      },
      sourcify: null,
      explorer: null,
      rpcReachable: false,
      notes,
      verificationEvidenceHash: keccak256Text(canonicalJson(core)),
    };
  }

  const checksumAddr = getAddress(req.address) as Address;
  let chainIdActual: number | null = null;
  let chainIdMatched = true;
  let rpcReachable = false;
  let deployedRuntime = req.deployedRuntimeBytecode ?? null;
  let deployedCreationInput = req.deployedCreationTxInput ?? null;

  // 1. Real RPC retrieval & chain ID verification
  if (req.rpcUrl) {
    try {
      await validateRpcUrl(req.rpcUrl, {
        nodeEnv: process.env.NODE_ENV,
        allowLocalhost: process.env.NODE_ENV !== 'production',
      });
      const client = createPublicClient({
        transport: http(req.rpcUrl, {
          timeout: 5000,
          retryCount: 1,
          fetchFn: req.fetchFn ?? createSafeRpcFetch(),
        }),
      });
      const actualId = await client.getChainId();
      rpcReachable = true;
      chainIdActual = actualId;

      if (actualId !== req.expectedChainId) {
        chainIdMatched = false;
        mismatches.push(
          `Chain ID mismatch: expected chain ${req.expectedChainId}, but RPC returned chain ${actualId}.`,
        );
      }

      if (!deployedRuntime) {
        const code = await client.getBytecode({ address: checksumAddr });
        deployedRuntime = code ?? '0x';
      }

      if (!deployedCreationInput && req.deploymentTxHash) {
        const tx = await client.getTransaction({ hash: req.deploymentTxHash as Hex });
        deployedCreationInput = tx.input;
      }
    } catch (err) {
      mismatches.push(
        `RPC retrieval failed: ${err instanceof Error ? err.message : String(err)}`,
      );
      notes.push('RPC endpoint unreachable or returned an error.');
    }
  }

  // 2. Compile source/project if precompiled bytecode was not supplied
  let compiledRuntime = req.compiledRuntimeBytecode ?? null;
  let compiledCreation = req.compiledCreationBytecode ?? null;
  let immutableRefs = req.immutableReferences ?? {};
  let compilerVersion = req.compilerVersion ?? null;
  let compilerSettings = req.compilerSettings ?? null;

  if (!compiledRuntime && (req.files || req.sourceCode)) {
    try {
      if (req.files && Object.keys(req.files).length > 0) {
        const proj = await compileSolidityProjectPackage({
          files: req.files,
          entryFile: req.entryFile,
          targetContractName: req.targetContractName,
          compilerVersion: req.compilerVersion,
          compilerConfig: req.compilerConfig,
        });
        compiledRuntime = proj.compiled.runtimeBytecode;
        compiledCreation = proj.compiled.creationBytecode;
        immutableRefs = proj.compiled.immutableReferences;
        compilerVersion = proj.compiled.compilerVersion;
        compilerSettings = proj.compiled.compilerSettings;
      } else if (req.sourceCode) {
        const comp = await compileSolidityWithManager({
          sourceCode: req.sourceCode,
          targetContractName: req.targetContractName,
          compilerVersion: req.compilerVersion,
          compilerConfig: req.compilerConfig,
        });
        compiledRuntime = comp.runtimeBytecode;
        compiledCreation = comp.creationBytecode;
        immutableRefs = comp.immutableReferences;
        compilerVersion = comp.compilerVersion;
        compilerSettings = comp.compilerSettings;
      }
    } catch (err) {
      mismatches.push(
        `Source compilation failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  // 3. Optional Sourcify & Explorer checks
  const sourcify = req.checkSourcify
    ? await querySourcifyVerification(req.expectedChainId, checksumAddr, req.fetchFn)
    : null;
  const explorer = req.explorerApiUrl
    ? await queryExplorerVerification(
        req.explorerApiUrl,
        checksumAddr,
        req.explorerApiKey,
        req.fetchFn,
      )
    : null;

  // 4. Evaluate Chain ID failure or missing deployed bytecode
  const creationCheck: CreationVerificationDetail = {
    checked: false,
    creationMatch: false,
    constructorArgsMatch: false,
    expectedConstructorArgs: req.constructorArgsHex ?? null,
    actualConstructorArgs: null,
    mismatches: [],
  };

  if (!chainIdMatched) {
    const reportCore = {
      status: 'failed' as const,
      address: checksumAddr,
      chainIdExpected: req.expectedChainId,
      chainIdActual,
      chainIdMatched,
      compilerVersion,
      compilerSettings,
      runtimeCheck: null,
      creationCheck,
      sourcify,
      explorer,
      rpcReachable,
      mismatches,
      notes,
    };
    return {
      ...reportCore,
      verificationEvidenceHash: keccak256Text(canonicalJson(reportCore)),
    };
  }

  if (!deployedRuntime || deployedRuntime === '0x') {
    if (mismatches.length === 0) {
      mismatches.push(`No deployed contract bytecode found at ${checksumAddr} on chain ${req.expectedChainId}.`);
    }
    const status: DeployedVerificationStatus = req.rpcUrl && !rpcReachable ? 'failed' : 'unverified';
    const reportCore = {
      status,
      address: checksumAddr,
      chainIdExpected: req.expectedChainId,
      chainIdActual,
      chainIdMatched,
      compilerVersion,
      compilerSettings,
      runtimeCheck: null,
      creationCheck,
      sourcify,
      explorer,
      rpcReachable,
      mismatches,
      notes,
    };
    return {
      ...reportCore,
      verificationEvidenceHash: keccak256Text(canonicalJson(reportCore)),
    };
  }

  if (!compiledRuntime) {
    mismatches.push('No compiled runtime bytecode available for comparison.');
    const reportCore = {
      status: 'failed' as const,
      address: checksumAddr,
      chainIdExpected: req.expectedChainId,
      chainIdActual,
      chainIdMatched,
      compilerVersion,
      compilerSettings,
      runtimeCheck: null,
      creationCheck,
      sourcify,
      explorer,
      rpcReachable,
      mismatches,
      notes,
    };
    return {
      ...reportCore,
      verificationEvidenceHash: keccak256Text(canonicalJson(reportCore)),
    };
  }

  // 5. Runtime bytecode verification (with immutables + CBOR metadata)
  const runtimeCheck = verifyRuntimeWithImmutables({
    compiledRuntimeBytecode: compiledRuntime,
    deployedRuntimeBytecode: deployedRuntime,
    immutableReferences: immutableRefs,
  });
  mismatches.push(...runtimeCheck.mismatches);

  // 6. Creation bytecode & constructor args verification (when creation input provided)
  let finalCreationCheck = creationCheck;
  if (compiledCreation && deployedCreationInput) {
    finalCreationCheck = verifyCreationBytecodeAndArgs({
      compiledCreationBytecode: compiledCreation,
      deployedCreationTxInput: deployedCreationInput,
      expectedConstructorArgsHex: req.constructorArgsHex,
    });
    mismatches.push(...finalCreationCheck.mismatches);
  }

  // 7. Determine final status (NEVER claim verified if creation/constructor/metadata failed!)
  let finalStatus: DeployedVerificationStatus = runtimeCheck.status;
  if (finalCreationCheck.checked && (!finalCreationCheck.creationMatch || !finalCreationCheck.constructorArgsMatch)) {
    finalStatus = 'mismatch';
  }

  const reportCore = {
    status: finalStatus,
    address: checksumAddr,
    chainIdExpected: req.expectedChainId,
    chainIdActual,
    chainIdMatched,
    compilerVersion,
    compilerSettings,
    runtimeCheck,
    creationCheck: finalCreationCheck,
    sourcify,
    explorer,
    rpcReachable,
    mismatches,
    notes,
  };

  return {
    ...reportCore,
    verificationEvidenceHash: keccak256Text(canonicalJson(reportCore)),
  };
}
