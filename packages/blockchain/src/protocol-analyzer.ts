import type { FindingConfidence, FindingSeverity } from '@chainrelease/shared';
import type { AnalyzedContractInfo, AnalyzedFunctionInfo, AstAnalysisReport } from './ast-engine';
import type {
  AnalysisMethod,
  DetectedSecurityFinding,
  FindingCompilerInfo,
} from './security-analyzer';

export type TokenStandardName = 'ERC-20' | 'ERC-721' | 'ERC-1155';

export type UpgradeableFamily =
  | 'none'
  | 'transparent'
  | 'uups'
  | 'beacon'
  | 'eip1967'
  | 'eip1167'
  | 'diamond_eip2535';

export const SUPPORTED_PROTOCOL_CATEGORIES = [
  'general',
  'erc20',
  'erc721',
  'erc1155',
  'proxy_upgradeable',
  'multisig',
  'staking',
  'vesting',
  'escrow',
  'dex_amm',
  'lending',
  'dao_governance',
  'rwa',
  'bridge',
] as const;

export type SupportedProtocolCategory = (typeof SUPPORTED_PROTOCOL_CATEGORIES)[number];
export type ProtocolCategory = SupportedProtocolCategory | 'ambiguous' | 'unsupported';

export interface StandardComplianceResult {
  standard: TokenStandardName;
  status: 'compliant' | 'non_compliant' | 'not_applicable';
  missingFunctions: string[];
  signatureMismatches: string[];
  missingEvents: string[];
  detectedExtensions: string[];
  evidence: string[];
}

export interface CategoryDetectionResult {
  contractKind: string;
  detectedCategory: ProtocolCategory;
  effectiveCategory: ProtocolCategory;
  overriddenByUser: boolean;
  confidence: 'high' | 'medium' | 'low';
  upgradeableFamily: UpgradeableFamily;
  isProxy: boolean;
  candidateCategories: SupportedProtocolCategory[];
  evidence: string[];
}

export interface ProtocolAnalysisReport {
  classification: CategoryDetectionResult;
  standards: StandardComplianceResult[];
  appliedRulePack: ProtocolCategory;
  manualReviewChecklist: string[];
  testTemplate: string;
}

interface AbiItem {
  type?: string;
  name?: string;
  inputs?: Array<{ type?: string; name?: string }>;
  outputs?: Array<{ type?: string; name?: string }>;
}

function normalizeAbiType(t: string | undefined): string {
  if (!t) return '';
  if (t === 'uint') return 'uint256';
  if (t === 'int') return 'int256';
  return t;
}

function getAbiFunctionMap(abi: Array<Record<string, unknown>>): Map<string, AbiItem> {
  const map = new Map<string, AbiItem>();
  for (const raw of abi) {
    const item = raw as AbiItem;
    if (item.type !== 'function' || !item.name) continue;
    const params = (item.inputs ?? []).map((i) => normalizeAbiType(i.type)).join(',');
    map.set(`${item.name}(${params})`, item);
  }
  return map;
}

function getAbiEventNames(abi: Array<Record<string, unknown>>): Set<string> {
  const set = new Set<string>();
  for (const raw of abi) {
    const item = raw as AbiItem;
    if (item.type === 'event' && item.name) set.add(item.name);
  }
  return set;
}

/**
 * Checks actual compiled ABI signatures, return types, and events against official
 * ERC-20, ERC-721, and ERC-1155 specifications. Never trusts contract names alone.
 */
export function checkTokenStandardsCompliance(
  abi: Array<Record<string, unknown>>,
): StandardComplianceResult[] {
  const fnMap = getAbiFunctionMap(abi);
  const fnNames = new Set(Array.from(fnMap.values()).map((i) => i.name ?? ''));
  const events = getAbiEventNames(abi);
  const results: StandardComplianceResult[] = [];

  const checkSpec = (
    standard: TokenStandardName,
    triggerSignatures: string[],
    requiredFunctions: Array<{ sig: string; expectedReturn?: string }>,
    requiredEvents: string[],
    extensionChecks: Array<{ name: string; indicator: () => boolean }>,
  ): StandardComplianceResult => {
    const matchedTriggers = triggerSignatures.filter((sig) => fnMap.has(sig));
    if (matchedTriggers.length === 0) {
      return {
        standard,
        status: 'not_applicable',
        missingFunctions: [],
        signatureMismatches: [],
        missingEvents: [],
        detectedExtensions: [],
        evidence: [],
      };
    }

    const missingFunctions: string[] = [];
    const signatureMismatches: string[] = [];
    const missingEvents: string[] = [];

    for (const req of requiredFunctions) {
      const found = fnMap.get(req.sig);
      if (!found) {
        missingFunctions.push(req.sig);
      } else if (req.expectedReturn) {
        const actualReturns = (found.outputs ?? []).map((o) => normalizeAbiType(o.type)).join(',');
        if (actualReturns !== req.expectedReturn) {
          signatureMismatches.push(
            `${req.sig} expected return (${req.expectedReturn}), got (${actualReturns || 'void'})`,
          );
        }
      }
    }

    for (const ev of requiredEvents) {
      if (!events.has(ev)) missingEvents.push(ev);
    }

    const detectedExtensions = extensionChecks.filter((e) => e.indicator()).map((e) => e.name);
    const compliant =
      missingFunctions.length === 0 &&
      signatureMismatches.length === 0 &&
      missingEvents.length === 0;

    return {
      standard,
      status: compliant ? 'compliant' : 'non_compliant',
      missingFunctions,
      signatureMismatches,
      missingEvents,
      detectedExtensions,
      evidence: [
        `Matched ${requiredFunctions.length - missingFunctions.length}/${requiredFunctions.length} required ${standard} ABI signatures`,
        ...(detectedExtensions.length > 0 ? [`Extensions: ${detectedExtensions.join(', ')}`] : []),
      ],
    };
  };

  // ERC-20
  results.push(
    checkSpec(
      'ERC-20',
      ['transfer(address,uint256)', 'allowance(address,address)', 'transferFrom(address,address,uint256)'],
      [
        { sig: 'totalSupply()', expectedReturn: 'uint256' },
        { sig: 'balanceOf(address)', expectedReturn: 'uint256' },
        { sig: 'transfer(address,uint256)', expectedReturn: 'bool' },
        { sig: 'allowance(address,address)', expectedReturn: 'uint256' },
        { sig: 'approve(address,uint256)', expectedReturn: 'bool' },
        { sig: 'transferFrom(address,address,uint256)', expectedReturn: 'bool' },
      ],
      ['Transfer', 'Approval'],
      [
        { name: 'ERC-20 Metadata', indicator: () => fnMap.has('name()') && fnMap.has('symbol()') && fnMap.has('decimals()') },
        { name: 'ERC-2612 Permit', indicator: () => fnNames.has('permit') && fnNames.has('DOMAIN_SEPARATOR') },
        { name: 'Burnable', indicator: () => fnNames.has('burn') || fnNames.has('burnFrom') },
        { name: 'Mintable', indicator: () => fnNames.has('mint') },
        { name: 'Pausable', indicator: () => fnNames.has('pause') && fnNames.has('unpause') },
        { name: 'ERC-20Votes', indicator: () => fnNames.has('delegate') && fnNames.has('getPastVotes') },
      ],
    ),
  );

  // ERC-721
  results.push(
    checkSpec(
      'ERC-721',
      ['ownerOf(uint256)', 'safeTransferFrom(address,address,uint256)'],
      [
        { sig: 'balanceOf(address)', expectedReturn: 'uint256' },
        { sig: 'ownerOf(uint256)', expectedReturn: 'address' },
        { sig: 'safeTransferFrom(address,address,uint256)' },
        { sig: 'transferFrom(address,address,uint256)' },
        { sig: 'approve(address,uint256)' },
        { sig: 'setApprovalForAll(address,bool)' },
        { sig: 'getApproved(uint256)', expectedReturn: 'address' },
        { sig: 'isApprovedForAll(address,address)', expectedReturn: 'bool' },
      ],
      ['Transfer', 'Approval', 'ApprovalForAll'],
      [
        { name: 'ERC-165', indicator: () => fnMap.has('supportsInterface(bytes4)') },
        { name: 'ERC-721 Metadata', indicator: () => fnMap.has('tokenURI(uint256)') },
        { name: 'ERC-721 Enumerable', indicator: () => fnMap.has('tokenOfOwnerByIndex(address,uint256)') },
        { name: 'ERC-2981 Royalty', indicator: () => fnMap.has('royaltyInfo(uint256,uint256)') },
      ],
    ),
  );

  // ERC-1155
  results.push(
    checkSpec(
      'ERC-1155',
      ['balanceOf(address,uint256)', 'safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)'],
      [
        { sig: 'balanceOf(address,uint256)', expectedReturn: 'uint256' },
        { sig: 'balanceOfBatch(address[],uint256[])', expectedReturn: 'uint256[]' },
        { sig: 'setApprovalForAll(address,bool)' },
        { sig: 'isApprovedForAll(address,address)', expectedReturn: 'bool' },
        { sig: 'safeTransferFrom(address,address,uint256,uint256,bytes)' },
        { sig: 'safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)' },
      ],
      ['TransferSingle', 'TransferBatch', 'ApprovalForAll'],
      [
        { name: 'ERC-165', indicator: () => fnMap.has('supportsInterface(bytes4)') },
        { name: 'ERC-1155 MetadataURI', indicator: () => fnMap.has('uri(uint256)') },
      ],
    ),
  );

  return results;
}

/**
 * Detects upgradeable proxy family strictly from structural evidence (ABI selectors,
 * EIP-1967 storage slots, EIP-1167 bytecode pattern, EIP-2535 diamondCut/facets).
 * Ordinary contracts return 'none' and isProxy = false.
 */
export function detectUpgradeableFamily(options: {
  abi: Array<Record<string, unknown>>;
  sourceCode: string;
  runtimeBytecode?: string;
  contract?: AnalyzedContractInfo;
}): { family: UpgradeableFamily; isProxy: boolean; evidence: string[] } {
  const fnNames = new Set(
    options.abi.filter((i) => i.type === 'function').map((i) => String(i.name ?? '')),
  );
  const src = options.sourceCode;
  const evidence: string[] = [];

  // EIP-1167 minimal proxy clone runtime bytecode signature
  const bc = (options.runtimeBytecode ?? '').toLowerCase().replace(/^0x/, '');
  if (bc.includes('363d3d373d3d3d363d73') && bc.includes('5af43d82803e903d91602b57fd5bf3')) {
    evidence.push('Matched canonical EIP-1167 minimal proxy clone bytecode');
    return { family: 'eip1167', isProxy: true, evidence };
  }

  // EIP-2535 Diamond
  if (fnNames.has('diamondCut') && (fnNames.has('facets') || fnNames.has('facetAddress') || fnNames.has('facetAddresses'))) {
    evidence.push('Matched EIP-2535 Diamond interface (diamondCut + loupe functions)');
    return { family: 'diamond_eip2535', isProxy: true, evidence };
  }

  // UUPS
  const hasAuthorizeUpgrade =
    options.contract?.functions.some((f) => f.name === '_authorizeUpgrade') ||
    /function\s+_authorizeUpgrade\s*\(/.test(src);
  if (fnNames.has('proxiableUUID') || hasAuthorizeUpgrade) {
    evidence.push('Matched UUPS upgradeability (proxiableUUID / _authorizeUpgrade)');
    return { family: 'uups', isProxy: true, evidence };
  }

  // Beacon Proxy
  if (
    /0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50/i.test(src) ||
    (fnNames.has('implementation') && (fnNames.has('beacon') || /BeaconProxy/.test(src)))
  ) {
    evidence.push('Matched Beacon Proxy slot or beacon implementation pattern');
    return { family: 'beacon', isProxy: true, evidence };
  }

  // Transparent Proxy
  if (
    (fnNames.has('upgradeTo') || fnNames.has('upgradeToAndCall')) &&
    (fnNames.has('changeAdmin') || fnNames.has('admin') || /TransparentUpgradeableProxy/.test(src))
  ) {
    evidence.push('Matched Transparent Proxy admin + upgradeTo interface');
    return { family: 'transparent', isProxy: true, evidence };
  }

  // Generic EIP-1967 Proxy (canonical implementation slot + delegatecall)
  const hasEip1967Slot =
    /0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc/i.test(src);
  const hasDelegatecallInFallback =
    options.contract?.functions.some(
      (f) =>
        (f.kind === 'fallback' || f.name === '_delegate') &&
        f.externalCalls.some((c) => c.callKind === 'delegatecall'),
    ) ?? false;

  if (hasEip1967Slot || hasDelegatecallInFallback) {
    evidence.push(
      hasEip1967Slot
        ? 'Matched canonical EIP-1967 implementation storage slot'
        : 'Detected delegatecall forwarding inside fallback/_delegate',
    );
    return { family: 'eip1967', isProxy: true, evidence };
  }

  return { family: 'none', isProxy: false, evidence: [] };
}

/**
 * Classifies a contract based on structural AST/ABI/bytecode evidence (never solely by name)
 * and supports explicit user category selection/override.
 */
export function detectContractCategory(options: {
  abi: Array<Record<string, unknown>>;
  sourceCode: string;
  runtimeBytecode?: string;
  contract?: AnalyzedContractInfo;
  standards: StandardComplianceResult[];
  userSelectedCategory?: string;
}): CategoryDetectionResult {
  const contractKind = options.contract?.kind ?? 'contract';
  const fnNames = new Set(
    [
      ...options.abi.filter((i) => i.type === 'function').map((i) => String(i.name ?? '')),
      ...(options.contract?.functions.map((f) => f.name) ?? []),
    ].filter(Boolean),
  );
  const stateNames = new Set(options.contract?.stateVariables.map((v) => v.name) ?? []);
  const evidence: string[] = [];

  const proxyInfo = detectUpgradeableFamily({
    abi: options.abi,
    sourceCode: options.sourceCode,
    runtimeBytecode: options.runtimeBytecode,
    contract: options.contract,
  });

  const scores = new Map<SupportedProtocolCategory, number>();
  const addScore = (cat: SupportedProtocolCategory, pts: number, reason: string) => {
    scores.set(cat, (scores.get(cat) ?? 0) + pts);
    evidence.push(`[${cat}] ${reason}`);
  };

  // Token standards (structural ABI match)
  const erc1155 = options.standards.find((s) => s.standard === 'ERC-1155');
  const erc721 = options.standards.find((s) => s.standard === 'ERC-721');
  const erc20 = options.standards.find((s) => s.standard === 'ERC-20');

  if (erc1155 && erc1155.status !== 'not_applicable') {
    addScore('erc1155', 5, `ERC-1155 ABI signatures (${erc1155.status})`);
  }
  if (erc721 && erc721.status !== 'not_applicable') {
    addScore('erc721', 5, `ERC-721 ABI signatures (${erc721.status})`);
  }
  if (erc20 && erc20.status !== 'not_applicable' && (!erc721 || erc721.status === 'not_applicable')) {
    addScore('erc20', 5, `ERC-20 ABI signatures (${erc20.status})`);
  }

  // Upgradeable proxy
  if (proxyInfo.isProxy) {
    addScore('proxy_upgradeable', 4, proxyInfo.evidence.join('; '));
  }

  // Multisig
  if (
    (fnNames.has('submitTransaction') || fnNames.has('confirmTransaction') || fnNames.has('approveTransaction')) &&
    (fnNames.has('executeTransaction') || stateNames.has('required') || stateNames.has('threshold'))
  ) {
    addScore('multisig', 5, 'Detected multi-signature submission/confirmation/execution workflow');
  }

  // Staking
  if (
    (fnNames.has('stake') || fnNames.has('unstake') || fnNames.has('claimReward') || fnNames.has('getReward')) &&
    (fnNames.has('earned') || fnNames.has('rewardPerToken') || fnNames.has('notifyRewardAmount') || stateNames.has('rewardRate') || stateNames.has('totalStaked'))
  ) {
    addScore('staking', 5, 'Detected staking/reward accrual functions and state');
  }

  // Vesting
  if (
    (fnNames.has('release') || fnNames.has('claimVested') || fnNames.has('vestedAmount')) &&
    (stateNames.has('cliff') || stateNames.has('duration') || stateNames.has('vestingDuration') || fnNames.has('vestedAmount'))
  ) {
    addScore('vesting', 5, 'Detected vesting schedule (cliff/duration/vestedAmount/release)');
  }

  // Escrow
  if (
    (fnNames.has('release') || fnNames.has('refund')) &&
    (stateNames.has('arbiter') || stateNames.has('buyer') || stateNames.has('seller') || stateNames.has('depositor') || stateNames.has('beneficiary')) &&
    !scores.has('vesting')
  ) {
    addScore('escrow', 4, 'Detected escrow participant roles and release/refund settlement');
  }

  // DEX / AMM
  if (
    (fnNames.has('swap') || fnNames.has('addLiquidity') || fnNames.has('removeLiquidity')) &&
    (fnNames.has('getReserves') || stateNames.has('reserve0') || stateNames.has('reserve1'))
  ) {
    addScore('dex_amm', 5, 'Detected AMM swap/liquidity and reserve mechanics');
  }

  // Lending / Borrowing
  if (
    (fnNames.has('borrow') || fnNames.has('repay') || fnNames.has('liquidate')) &&
    (fnNames.has('depositCollateral') || fnNames.has('collateral') || stateNames.has('collateral') || stateNames.has('debt') || fnNames.has('liquidate'))
  ) {
    addScore('lending', 5, 'Detected lending/borrowing/liquidation mechanics');
  }

  // DAO Governance
  if (
    (fnNames.has('propose') || fnNames.has('castVote') || fnNames.has('vote')) &&
    (fnNames.has('execute') || fnNames.has('queue') || stateNames.has('proposals') || stateNames.has('quorum'))
  ) {
    addScore('dao_governance', 5, 'Detected governance proposal/voting/execution lifecycle');
  }

  // RWA (Real-World Assets)
  if (
    (fnNames.has('freeze') || fnNames.has('forceTransfer') || fnNames.has('setCompliance')) &&
    (fnNames.has('whitelist') || fnNames.has('isVerified') || stateNames.has('frozen') || stateNames.has('compliance'))
  ) {
    addScore('rwa', 4, 'Detected RWA compliance/freeze/forced-transfer controls');
  }

  // Bridge
  if (
    (fnNames.has('lock') || fnNames.has('unlock') || fnNames.has('processMessage') || fnNames.has('mintFromBridge') || fnNames.has('relayMessage')) &&
    (stateNames.has('processedMessages') || stateNames.has('relayer') || stateNames.has('bridgeValidator') || fnNames.has('processMessage'))
  ) {
    addScore('bridge', 5, 'Detected cross-chain bridge lock/unlock/message-relay workflow');
  }

  const ranked = Array.from(scores.entries()).sort((a, b) => b[1] - a[1]);
  const candidates = ranked.map(([cat]) => cat);

  let detectedCategory: ProtocolCategory = 'general';
  let confidence: 'high' | 'medium' | 'low' = 'high';

  if (ranked.length === 0) {
    detectedCategory = 'general';
    confidence = 'high';
    evidence.push('[general] Standard Solidity contract/library/interface with no specialized protocol indicators');
  } else if (ranked.length >= 2 && ranked[0][1] === ranked[1][1]) {
    detectedCategory = 'ambiguous';
    confidence = 'low';
    evidence.push(`Ambiguous classification between: ${ranked.filter((r) => r[1] === ranked[0][1]).map((r) => r[0]).join(', ')}`);
  } else {
    detectedCategory = ranked[0][0];
    confidence = ranked[0][1] >= 5 ? 'high' : 'medium';
  }

  // Apply user category selection / override if provided
  let effectiveCategory: ProtocolCategory = detectedCategory;
  let overriddenByUser = false;
  if (options.userSelectedCategory) {
    overriddenByUser = true;
    const isSupported = (SUPPORTED_PROTOCOL_CATEGORIES as readonly string[]).includes(
      options.userSelectedCategory,
    );
    effectiveCategory = isSupported
      ? (options.userSelectedCategory as SupportedProtocolCategory)
      : 'unsupported';
    evidence.push(
      isSupported
        ? `User selected/overrode category to '${effectiveCategory}'`
        : `User requested unsupported category '${options.userSelectedCategory}'`,
    );
  }

  return {
    contractKind,
    detectedCategory,
    effectiveCategory,
    overriddenByUser,
    confidence,
    upgradeableFamily: proxyInfo.family,
    isProxy: proxyInfo.isProxy,
    candidateCategories: candidates,
    evidence,
  };
}

function getManualReviewChecklist(category: ProtocolCategory): string[] {
  const base = [
    'Verify all privileged roles, multisig signers, and emergency pause/recovery procedures.',
    'Review economic invariants and cross-protocol integrations not provable via static analysis.',
  ];
  const map: Partial<Record<ProtocolCategory, string[]>> = {
    erc20: ['Verify fee-on-transfer / rebasing compatibility with downstream DeFi integrations.', 'Check supply cap and mint/burn accounting invariants.'],
    erc721: ['Verify onERC721Received reentrancy safety and royalty (ERC-2981) recipient integrity.'],
    erc1155: ['Verify batch transfer atomicity and onERC1155BatchReceived reentrancy handling.'],
    proxy_upgradeable: ['Verify storage layout compatibility across upgrades and confirm initializer is disabled on implementation.'],
    multisig: ['Verify threshold >= 2, owner rotation atomicity, and EIP-712 replay protection across chains.'],
    staking: ['Verify reward distribution math under 0-staker, first-depositor, and dust-stake edge cases.'],
    vesting: ['Verify cliff/linear math precision, revocability rights, and beneficiary transfer rules.'],
    escrow: ['Verify arbiter collusion / liveness timeouts and dispute resolution paths.'],
    dex_amm: ['Verify k-invariant, fee accounting, TWAP manipulation cost, and flash-swap callback reentrancy.'],
    lending: ['Verify liquidation bonus, bad-debt socialization, oracle staleness/L2 sequencer checks, and interest accrual precision.'],
    dao_governance: ['Verify quorum thresholds, timelock delay sufficiency, and flash-loan vote snapshot protection.'],
    rwa: ['Verify regulatory freeze/clawback governance controls and off-chain legal/custodian redemption parity.'],
    bridge: ['Verify validator quorum/light-client proofs, message replay protection across chain forks, and rate limits.'],
  };
  return [...(map[category] ?? []), ...base];
}

function getCategoryTestTemplate(category: ProtocolCategory, contractName: string): string {
  const safeName = contractName.replace(/[^A-Za-z0-9_]/g, '') || 'TargetContract';
  switch (category) {
    case 'erc20':
      return `// SPDX-License-Identifier: MIT\npragma solidity 0.8.24;\ncontract ${safeName}ERC20Test {\n    function test_TransferAndAllowanceCompliance() public { /* verify transfer, approve, transferFrom & events */ }\n    function testFuzz_BalanceConservation(uint256 amount) public { /* verify totalSupply invariant */ }\n}`;
    case 'proxy_upgradeable':
      return `// SPDX-License-Identifier: MIT\npragma solidity 0.8.24;\ncontract ${safeName}UpgradeTest {\n    function test_UnauthorizedUpgradeReverts() public { /* verify non-admin upgrade fails */ }\n    function test_StoragePreservedAcrossUpgrade() public { /* verify EIP-1967 slot & state preservation */ }\n}`;
    case 'dex_amm':
      return `// SPDX-License-Identifier: MIT\npragma solidity 0.8.24;\ncontract ${safeName}AMMTest {\n    function test_SlippageProtectionReverts() public { /* verify minAmountOut enforcement */ }\n    function invariant_ConstantProductK() public view { /* verify reserve0 * reserve1 >= k */ }\n}`;
    case 'lending':
      return `// SPDX-License-Identifier: MIT\npragma solidity 0.8.24;\ncontract ${safeName}LendingTest {\n    function test_UndercollateralizedBorrowReverts() public { /* verify health factor check */ }\n    function test_StaleOracleReverts() public { /* verify oracle freshness check */ }\n}`;
    case 'staking':
      return `// SPDX-License-Identifier: MIT\npragma solidity 0.8.24;\ncontract ${safeName}StakingTest {\n    function test_StakeAccrueAndWithdraw() public { /* verify reward precision & conservation */ }\n}`;
    default:
      return `// SPDX-License-Identifier: MIT\npragma solidity 0.8.24;\ncontract ${safeName}SecurityTest {\n    function test_AccessControlBoundaries() public { /* verify privileged functions revert for non-admin */ }\n    function test_CriticalStateTransitions() public { /* verify expected state invariants */ }\n}`;
  }
}

/**
 * Runs protocol-specific and standard-compliance rules strictly scoped to the contract's
 * effective category (and upgradeable family if proxy). Never applies irrelevant category rules.
 */
export function runProtocolAwareAnalysis(options: {
  abi: Array<Record<string, unknown>>;
  sourceCode: string;
  runtimeBytecode?: string;
  contractName: string;
  astAnalysis?: AstAnalysisReport;
  compilerInfo: FindingCompilerInfo;
  userSelectedCategory?: string;
  now: string;
}): {
  report: ProtocolAnalysisReport;
  findings: DetectedSecurityFinding[];
} {
  const targetContract =
    options.astAnalysis?.contracts.find((c) => c.name === options.contractName) ??
    options.astAnalysis?.contracts[options.astAnalysis.contracts.length - 1];

  const standards = checkTokenStandardsCompliance(options.abi);
  const classification = detectContractCategory({
    abi: options.abi,
    sourceCode: options.sourceCode,
    runtimeBytecode: options.runtimeBytecode,
    contract: targetContract,
    standards,
    userSelectedCategory: options.userSelectedCategory,
  });

  const findings: DetectedSecurityFinding[] = [];
  const src = options.sourceCode;
  const lines = src.split('\n');
  const file = targetContract?.sourceFile ?? 'Contract.sol';
  const cName = targetContract?.name ?? options.contractName;

  const add = (params: {
    ruleId: string;
    title: string;
    severity: FindingSeverity;
    confidence: FindingConfidence;
    method: AnalysisMethod;
    category: string;
    fn?: AnalyzedFunctionInfo | null;
    description: string;
    attackScenario: string;
    remediation: string;
    evidence?: string;
  }) => {
    const line = params.fn?.location.line ?? targetContract?.location.line ?? 1;
    const col = params.fn?.location.column ?? 1;
    const endLine = params.fn?.location.endLine ?? line;
    findings.push({
      ruleId: params.ruleId,
      findingCode: params.ruleId,
      title: params.title,
      severity: params.severity,
      confidence: params.confidence,
      verificationTier: params.method === 'ast' ? 'verified' : 'heuristic',
      category: params.category,
      description: params.description,
      affectedContract: cName,
      affectedFunction: params.fn?.name ?? null,
      functionName: params.fn?.name ?? null,
      sourceFile: file,
      line,
      column: col,
      lineStart: line,
      lineEnd: endLine,
      evidence: params.evidence ?? `${line}: ${lines[line - 1] ?? ''}`,
      attackScenario: params.attackScenario,
      remediation: params.remediation,
      analysisTool: params.method === 'ast' ? 'solc-ast' : 'heuristics',
      analysisMethod: params.method,
      compilerInfo: options.compilerInfo,
      detectedAt: options.now,
    });
  };

  const fns = targetContract?.functions ?? [];
  const cat = classification.effectiveCategory;

  // === TOKEN STANDARDS PACKS ===
  if (cat === 'erc20') {
    const erc20 = standards.find((s) => s.standard === 'ERC-20');
    if (erc20 && erc20.status === 'non_compliant') {
      const issues = [
        ...erc20.missingFunctions.map((f) => `missing ${f}`),
        ...erc20.signatureMismatches,
        ...erc20.missingEvents.map((e) => `missing event ${e}`),
      ];
      add({
        ruleId: 'CR-ERC20-NONCOMPLIANT',
        title: 'Non-Compliant ERC-20 Token Implementation',
        severity: 'high',
        confidence: 'high',
        method: 'ast',
        category: 'token-standard',
        description: `ERC-20 compliance check failed: ${issues.join('; ')}.`,
        attackScenario: 'DEXs, aggregators, and wallets expecting standard ERC-20 return values or events will revert or misaccount transfers.',
        remediation: 'Implement all required ERC-20 functions (returning bool on transfer/approve/transferFrom) and emit Transfer/Approval events.',
        evidence: issues.join('; '),
      });
    }
    const mintFn = fns.find((f) => f.name === 'mint' && (f.visibility === 'public' || f.visibility === 'external'));
    if (mintFn && !mintFn.accessControl.hasAccessControl) {
      add({
        ruleId: 'CR-ERC20-UNPROTECTED-MINT',
        title: 'Unprotected ERC-20 mint() Function',
        severity: 'critical',
        confidence: 'high',
        method: 'ast',
        category: 'token-standard',
        fn: mintFn,
        description: `ERC-20 mint() in '${cName}' has no access-control modifier or msg.sender check.`,
        attackScenario: 'Any external account can mint unlimited tokens and drain liquidity pools.',
        remediation: 'Restrict mint() with `onlyOwner` or `onlyRole(MINTER_ROLE)`.',
      });
    }
  }

  if (cat === 'erc721') {
    const erc721 = standards.find((s) => s.standard === 'ERC-721');
    if (erc721 && erc721.status === 'non_compliant') {
      const issues = [
        ...erc721.missingFunctions.map((f) => `missing ${f}`),
        ...erc721.signatureMismatches,
        ...erc721.missingEvents.map((e) => `missing event ${e}`),
      ];
      add({
        ruleId: 'CR-ERC721-NONCOMPLIANT',
        title: 'Non-Compliant ERC-721 NFT Implementation',
        severity: 'high',
        confidence: 'high',
        method: 'ast',
        category: 'token-standard',
        description: `ERC-721 compliance check failed: ${issues.join('; ')}.`,
        attackScenario: 'NFT marketplaces and wallets cannot reliably query ownership or execute safe transfers.',
        remediation: 'Implement all required ERC-721 functions and Transfer/Approval/ApprovalForAll events.',
        evidence: issues.join('; '),
      });
    }
    if (/\b_mint\s*\(/.test(src) && !/\b_safeMint\s*\(/.test(src)) {
      add({
        ruleId: 'CR-ERC721-UNSAFE-MINT',
        title: 'ERC-721 Uses _mint Instead of _safeMint',
        severity: 'medium',
        confidence: 'medium',
        method: 'heuristic',
        category: 'token-standard',
        description: 'Contract calls `_mint()` without `_safeMint()` receiver check.',
        attackScenario: 'NFTs minted to contracts that do not implement IERC721Receiver can be permanently locked.',
        remediation: 'Prefer `_safeMint()` when minting to arbitrary recipient addresses.',
      });
    }
  }

  if (cat === 'erc1155') {
    const erc1155 = standards.find((s) => s.standard === 'ERC-1155');
    if (erc1155 && erc1155.status === 'non_compliant') {
      const issues = [
        ...erc1155.missingFunctions.map((f) => `missing ${f}`),
        ...erc1155.signatureMismatches,
        ...erc1155.missingEvents.map((e) => `missing event ${e}`),
      ];
      add({
        ruleId: 'CR-ERC1155-NONCOMPLIANT',
        title: 'Non-Compliant ERC-1155 Multi-Token Implementation',
        severity: 'high',
        confidence: 'high',
        method: 'ast',
        category: 'token-standard',
        description: `ERC-1155 compliance check failed: ${issues.join('; ')}.`,
        attackScenario: 'Batch transfers and balance queries will break marketplace/wallet integrations.',
        remediation: 'Implement all required ERC-1155 functions and TransferSingle/TransferBatch/ApprovalForAll events.',
        evidence: issues.join('; '),
      });
    }
  }

  // === UPGRADEABLE PROXY PACK ===
  if (cat === 'proxy_upgradeable' || classification.isProxy) {
    if (classification.upgradeableFamily === 'uups') {
      const authUp = fns.find((f) => f.name === '_authorizeUpgrade' || f.name === 'upgradeTo');
      if (authUp && !authUp.accessControl.hasAccessControl) {
        add({
          ruleId: 'CR-PROXY-UUPS-UNPROTECTED-UPGRADE',
          title: 'Unprotected UUPS Upgrade Authorization',
          severity: 'critical',
          confidence: 'high',
          method: 'ast',
          category: 'upgradeability',
          fn: authUp,
          description: `UUPS upgrade hook '${authUp.name}' lacks access-control guard.`,
          attackScenario: 'Any attacker can upgrade the proxy implementation to a malicious contract and steal all funds.',
          remediation: 'Restrict `_authorizeUpgrade` / `upgradeTo` with `onlyOwner` or governance timelock.',
        });
      }
    }
    if (classification.upgradeableFamily === 'diamond_eip2535') {
      const cutFn = fns.find((f) => f.name === 'diamondCut');
      if (cutFn && !cutFn.accessControl.hasAccessControl) {
        add({
          ruleId: 'CR-PROXY-DIAMOND-UNPROTECTED-CUT',
          title: 'Unprotected EIP-2535 diamondCut() Function',
          severity: 'critical',
          confidence: 'high',
          method: 'ast',
          category: 'upgradeability',
          fn: cutFn,
          description: 'EIP-2535 `diamondCut()` has no access-control guard.',
          attackScenario: 'Any external caller can add/replace facets and hijack the entire Diamond proxy.',
          remediation: 'Enforce contract owner / governance role on `diamondCut()`.',
        });
      }
    }
    if (fns.some((f) => f.name === 'initialize') && !/_disableInitializers\s*\(/.test(src)) {
      add({
        ruleId: 'CR-PROXY-MISSING-DISABLE-INIT',
        title: 'Implementation Contract Missing _disableInitializers() in Constructor',
        severity: 'high',
        confidence: 'medium',
        method: 'heuristic',
        category: 'upgradeability',
        description: 'Upgradeable implementation defines `initialize()` without calling `_disableInitializers()` in its constructor.',
        attackScenario: 'An attacker can initialize the logic implementation contract directly and execute privileged/selfdestruct paths.',
        remediation: 'Add `constructor() { _disableInitializers(); }` to the implementation contract.',
      });
    }
  }

  // === PROTOCOL-SPECIFIC PACKS ===
  if (cat === 'multisig') {
    const execFn = fns.find((f) => f.name === 'executeTransaction');
    if (execFn && execFn.externalCalls.length > 0 && !execFn.stateModifications.some((m) => /executed/i.test(m.stateVarName))) {
      add({
        ruleId: 'CR-MULTISIG-NO-EXEC-REPLAY-GUARD',
        title: 'Multisig executeTransaction Missing Executed-State Replay Guard',
        severity: 'critical',
        confidence: 'high',
        method: 'ast',
        category: 'multisig',
        fn: execFn,
        description: 'Multisig `executeTransaction` performs an external call without marking an `executed` state flag.',
        attackScenario: 'An approved multisig transaction can be re-executed repeatedly to drain treasury funds.',
        remediation: 'Set `executed[txId] = true` before making the external call.',
      });
    }
  }

  if (cat === 'staking') {
    const rateFn = fns.find((f) => /^(setRewardRate|notifyRewardAmount|setRewardsDuration)$/i.test(f.name));
    if (rateFn && !rateFn.accessControl.hasAccessControl) {
      add({
        ruleId: 'CR-STAKING-UNPROTECTED-REWARD-RATE',
        title: 'Unprotected Staking Reward Configuration',
        severity: 'critical',
        confidence: 'high',
        method: 'ast',
        category: 'staking',
        fn: rateFn,
        description: `Staking reward setter '${rateFn.name}' has no access-control guard.`,
        attackScenario: 'An attacker can set an inflated reward rate to drain the entire reward pool.',
        remediation: 'Guard reward configuration with `onlyOwner` or `REWARD_DISTRIBUTOR_ROLE`.',
      });
    }
  }

  if (cat === 'vesting') {
    const revokeFn = fns.find((f) => /^(revoke|clawback|cancelVesting)$/i.test(f.name));
    if (revokeFn && !revokeFn.accessControl.hasAccessControl) {
      add({
        ruleId: 'CR-VESTING-UNPROTECTED-REVOKE',
        title: 'Unprotected Vesting Revocation Function',
        severity: 'critical',
        confidence: 'high',
        method: 'ast',
        category: 'vesting',
        fn: revokeFn,
        description: `Vesting revocation '${revokeFn.name}' lacks access control.`,
        attackScenario: 'Any account can revoke beneficiary vesting schedules and seize unvested tokens.',
        remediation: 'Restrict vesting revocation to `onlyOwner` / treasury governance.',
      });
    }
  }

  if (cat === 'escrow') {
    const settleFn = fns.find((f) => /^(release|refund)$/i.test(f.name));
    if (settleFn && !settleFn.accessControl.hasAccessControl) {
      add({
        ruleId: 'CR-ESCROW-UNPROTECTED-RELEASE',
        title: 'Unprotected Escrow Settlement Function',
        severity: 'critical',
        confidence: 'high',
        method: 'ast',
        category: 'escrow',
        fn: settleFn,
        description: `Escrow settlement '${settleFn.name}' has no depositor/arbiter/beneficiary authorization guard.`,
        attackScenario: 'Any third party can prematurely release or refund escrowed funds.',
        remediation: 'Verify `msg.sender` is the authorized arbiter, buyer, or seller.',
      });
    }
  }

  if (cat === 'dex_amm') {
    const swapFn = fns.find((f) => /^swap/i.test(f.name));
    if (swapFn) {
      const hasSlippageParam = swapFn.parameters.some((p) => /min|slippage|limit/i.test(p.name));
      if (!hasSlippageParam) {
        add({
          ruleId: 'CR-AMM-NO-SLIPPAGE-CHECK',
          title: 'AMM Swap Function Missing Minimum Output Slippage Protection',
          severity: 'high',
          confidence: 'medium',
          method: 'heuristic',
          category: 'dex-amm',
          fn: swapFn,
          description: `Swap function '${swapFn.name}' does not accept a minimum output (slippage) parameter.`,
          attackScenario: 'MEV searchers can sandwich swaps with 100% slippage, extracting nearly all user value.',
          remediation: 'Require an explicit `minAmountOut` parameter and revert if `amountOut < minAmountOut`.',
        });
      }
    }
  }

  if (cat === 'lending') {
    const borrowFn = fns.find((f) => /^borrow$/i.test(f.name));
    if (borrowFn && !/health|collateral|ltv|maxBorrow/i.test(src.slice(borrowFn.location.startOffset, borrowFn.location.startOffset + borrowFn.location.length))) {
      add({
        ruleId: 'CR-LENDING-NO-HEALTH-CHECK',
        title: 'Lending borrow() Missing Collateral / Health-Factor Check',
        severity: 'critical',
        confidence: 'medium',
        method: 'heuristic',
        category: 'lending',
        fn: borrowFn,
        description: 'Borrow function lacks a visible collateralization or health-factor verification.',
        attackScenario: 'An attacker can borrow protocol liquidity without posting sufficient collateral.',
        remediation: 'Enforce strict collateralization / health-factor checks before disbursing borrowed assets.',
      });
    }
    if (/latestRoundData\s*\(\s*\)/.test(src) && !/updatedAt|answeredInRound/i.test(src)) {
      add({
        ruleId: 'CR-LENDING-ORACLE-STALENESS',
        title: 'Chainlink Oracle latestRoundData() Missing Staleness Check',
        severity: 'high',
        confidence: 'medium',
        method: 'heuristic',
        category: 'lending',
        description: 'Contract calls `latestRoundData()` without validating `updatedAt` freshness.',
        attackScenario: 'Stale prices during network congestion allow undercollateralized borrowing or unfair liquidations.',
        remediation: 'Validate `answer > 0`, `updatedAt > 0`, and `block.timestamp - updatedAt <= MAX_STALENESS`.',
      });
    }
  }

  if (cat === 'dao_governance') {
    const voteFn = fns.find((f) => /^(vote|castVote)$/i.test(f.name));
    if (voteFn && /\.balanceOf\s*\(\s*msg\.sender\s*\)/.test(src) && !/getPastVotes|checkpoint|snapshot/i.test(src)) {
      add({
        ruleId: 'CR-GOV-FLASHLOAN-VOTING',
        title: 'Governance Voting Uses Spot balanceOf Instead of Historical Snapshots',
        severity: 'critical',
        confidence: 'medium',
        method: 'heuristic',
        category: 'dao-governance',
        fn: voteFn,
        description: 'Governance voting reads live `balanceOf(msg.sender)` rather than block-checkpointed voting power.',
        attackScenario: 'An attacker flash-loans governance tokens, votes to pass a malicious proposal in one transaction, and returns the tokens.',
        remediation: 'Use ERC20Votes `getPastVotes(msg.sender, proposalSnapshot)` for voting power.',
      });
    }
  }

  if (cat === 'rwa') {
    const compFn = fns.find((f) => /^(freeze|forceTransfer|setCompliance|whitelist)$/i.test(f.name));
    if (compFn && !compFn.accessControl.hasAccessControl) {
      add({
        ruleId: 'CR-RWA-UNPROTECTED-COMPLIANCE',
        title: 'Unprotected RWA Compliance / Freeze Control',
        severity: 'critical',
        confidence: 'high',
        method: 'ast',
        category: 'rwa',
        fn: compFn,
        description: `RWA compliance control '${compFn.name}' has no access-control guard.`,
        attackScenario: 'Any external account can freeze user accounts or force-transfer regulated assets.',
        remediation: 'Restrict RWA compliance functions to `COMPLIANCE_OFFICER_ROLE` / regulated multisig.',
      });
    }
  }

  if (cat === 'bridge') {
    const relayerFn = fns.find((f) => /^(unlock|mintFromBridge|processMessage|relayMessage)$/i.test(f.name));
    if (relayerFn && !relayerFn.accessControl.hasAccessControl) {
      add({
        ruleId: 'CR-BRIDGE-REPLAY-OR-AUTH',
        title: 'Unprotected Cross-Chain Bridge Mint/Unlock Handler',
        severity: 'critical',
        confidence: 'high',
        method: 'ast',
        category: 'bridge',
        fn: relayerFn,
        description: `Bridge settlement handler '${relayerFn.name}' lacks relayer/validator authorization.`,
        attackScenario: 'An attacker can forge cross-chain messages to mint unbacked tokens or drain locked bridge liquidity.',
        remediation: 'Verify threshold validator signatures or light-client proofs and mark message nonces as processed.',
      });
    }
  }

  const report: ProtocolAnalysisReport = {
    classification,
    standards,
    appliedRulePack: cat,
    manualReviewChecklist: getManualReviewChecklist(cat),
    testTemplate: getCategoryTestTemplate(cat, cName),
  };

  return { report, findings };
}
