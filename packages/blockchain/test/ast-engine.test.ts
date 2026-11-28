import { describe, expect, it } from 'vitest';
import {
  analyzeSolidityAst,
  analyzeSoliditySecurity,
  compileSolidityWithManager,
  normalizeSolcAst,
} from '../src/index';

const COMPLEX_INHERITED_CONTRACT = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract OwnableBase {
    address public owner;
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }
}

contract ComplexVault is OwnableBase {
    mapping(address => uint256) public balances;
    uint256 public totalDeposits;
    bool private locked;

    event Deposited(address indexed user, uint256 amount);
    event Withdrawn(address indexed user, uint256 amount);

    modifier nonReentrant() {
        require(!locked, "Reentrant");
        locked = true;
        _;
        locked = false;
    }

    function deposit() external payable {
        require(msg.value > 0, "Zero");
        uint256 added = msg.value;
        balances[msg.sender] += added;
        totalDeposits += added;
        emit Deposited(msg.sender, added);
    }

    function batchCredit(address[] calldata recipients, uint256 amount) external onlyOwner {
        for (uint256 i = 0; i < recipients.length; i++) {
            if (recipients[i] != address(0)) {
                _credit(recipients[i], amount);
            }
        }
    }

    function _credit(address user, uint256 amount) internal {
        balances[user] += amount;
        totalDeposits += amount;
    }

    function unsafeDelegate(address implTarget, bytes calldata payload) external {
        address target = implTarget;
        (bool ok, ) = target.delegatecall(payload);
        require(ok, "Delegate failed");
    }

    function safeWithdraw(uint256 amount) external nonReentrant {
        require(balances[msg.sender] >= amount, "Insufficient");
        balances[msg.sender] -= amount;
        totalDeposits -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "Transfer failed");
        emit Withdrawn(msg.sender, amount);
    }
}`;

const LEGACY_04_VULNERABLE = `pragma solidity 0.4.11;
contract Legacy04 {
    address public owner;
    mapping(address => uint256) public balances;
    event Withdrew(address user, uint256 amount);
    function withdraw(uint256 amount) public {
        if (balances[msg.sender] >= amount) {
            if (!msg.sender.call.value(amount)()) throw;
            balances[msg.sender] -= amount;
            Withdrew(msg.sender, amount);
        }
    }
}`;

const SOLIDITY_06_VULNERABLE = `// SPDX-License-Identifier: MIT
pragma solidity 0.6.12;
contract Legacy06 {
    address payable public owner;
    constructor() public { owner = msg.sender; }
    function terminate() external {
        require(msg.sender == owner, "not owner");
        selfdestruct(owner);
    }
}`;

describe('Task 04 — Real Solidity AST Analysis Engine (CFG, DFG, Call Graph, Multi-Version & Stability)', () => {
  it('extracts all AST structures, inheritance, call graph, CFG, data-flow, state dependencies, and access-control boundaries', async () => {
    const res = await analyzeSoliditySecurity({
      sourceCode: COMPLEX_INHERITED_CONTRACT,
      contractName: 'ComplexVault',
      compilerVersion: '0.8.24',
    });

    const ast = res.astAnalysis!;
    expect(ast).toBeDefined();
    expect(ast.normalizedNodeCount).toBeGreaterThan(50);

    const base = ast.contracts.find((c) => c.name === 'OwnableBase')!;
    const vault = ast.contracts.find((c) => c.name === 'ComplexVault')!;
    expect(base).toBeDefined();
    expect(vault).toBeDefined();

    // Inheritance, state variables, modifiers, events
    expect(vault.baseContracts).toContain('OwnableBase');
    expect(vault.stateVariables.map((v) => v.name)).toEqual(
      expect.arrayContaining(['balances', 'totalDeposits', 'locked']),
    );
    expect(base.modifiers.find((m) => m.name === 'onlyOwner')?.checksSender).toBe(true);
    expect(vault.modifiers.find((m) => m.name === 'nonReentrant')?.isReentrancyGuard).toBe(true);
    expect(vault.events.map((e) => e.name)).toEqual(
      expect.arrayContaining(['Deposited', 'Withdrawn']),
    );

    // Function call graph: batchCredit -> _credit
    expect(
      ast.callGraph.edges.some(
        (e) => e.from === 'ComplexVault.batchCredit' && e.to === 'ComplexVault._credit',
      ),
    ).toBe(true);

    // Access-control boundary inherited from OwnableBase.onlyOwner
    const batchCredit = vault.functions.find((f) => f.name === 'batchCredit')!;
    expect(batchCredit.accessControl.hasAccessControl).toBe(true);
    expect(batchCredit.accessControl.guards).toContain('modifier:onlyOwner');

    // CFG contains loop and branch nodes
    expect(batchCredit.cfg.nodes.some((n) => n.kind === 'loop')).toBe(true);
    expect(batchCredit.cfg.nodes.some((n) => n.kind === 'branch')).toBe(true);

    // Data-flow tracks tainted parameter implTarget -> local target -> delegatecall target
    const unsafeDel = vault.functions.find((f) => f.name === 'unsafeDelegate')!;
    expect(unsafeDel.dataFlow.variableDependencies.target).toContain('implTarget');
    expect(unsafeDel.externalCalls[0].callKind).toBe('delegatecall');
    expect(unsafeDel.externalCalls[0].isTargetTainted).toBe(true);
    expect(unsafeDel.externalCalls[0].taintSources).toContain('param:implTarget');
    expect(
      unsafeDel.dataFlow.externalInputFlows.some(
        (f) => f.source === 'param:implTarget' && f.sinkKind === 'delegatecall_target',
      ),
    ).toBe(true);

    // State dependencies & sensitive state tracking
    const totalDep = ast.stateDependencies.find(
      (d) => d.contractName === 'ComplexVault' && d.stateVariable === 'totalDeposits',
    )!;
    expect(totalDep.isSensitive).toBe(true);
    expect(totalDep.writtenBy).toEqual(
      expect.arrayContaining([
        'ComplexVault.deposit',
        'ComplexVault._credit',
        'ComplexVault.safeWithdraw',
      ]),
    );

    // Negative check: safeWithdraw (nonReentrant + CEI) must NOT trigger reentrancy
    expect(
      res.findings.some(
        (f) => f.ruleId === 'CR-VERIFIED-REENTRANCY' && f.functionName === 'safeWithdraw',
      ),
    ).toBe(false);

    // Positive check: unsafeDelegate triggers AST delegatecall finding with full required structure
    const dcFinding = res.findings.find(
      (f) => f.ruleId === 'CR-VERIFIED-DELEGATECALL' && f.functionName === 'unsafeDelegate',
    )!;
    expect(dcFinding).toBeDefined();
    expect(dcFinding.analysisMethod).toBe('ast');
    expect(dcFinding.verificationTier).toBe('verified');
    expect(dcFinding.severity).toBe('critical'); // tainted + no access control
    expect(dcFinding.sourceFile).toBe('Contract.sol');
    expect(dcFinding.line).toBeGreaterThan(45);
    expect(dcFinding.column).toBeGreaterThan(0);
    expect(dcFinding.attackScenario.length).toBeGreaterThan(20);
    expect(dcFinding.remediation.length).toBeGreaterThan(20);
    expect(dcFinding.compilerInfo.compilerVersion).toContain('0.8.24');
  }, 30_000);

  it('normalizes and analyzes real ASTs across legacy Solidity 0.4.11 (legacyAST) and 0.6.12', async () => {
    // 0.4.11 legacyAST
    const compiled04 = await compileSolidityWithManager({
      sourceCode: LEGACY_04_VULNERABLE,
      targetContractName: 'Legacy04',
      compilerVersion: '0.4.11',
    });
    const res04 = await analyzeSoliditySecurity({
      sourceCode: LEGACY_04_VULNERABLE,
      contractName: 'Legacy04',
      compilerVersion: '0.4.11',
      compiled: compiled04,
    });

    expect(res04.astAnalysis?.contracts.some((c) => c.name === 'Legacy04')).toBe(true);
    const reent04 = res04.findings.find((f) => f.ruleId === 'CR-VERIFIED-REENTRANCY');
    expect(reent04).toBeDefined();
    expect(reent04?.analysisMethod).toBe('ast');
    expect(reent04?.compilerInfo.compilerVersion).toContain('0.4.11');

    // 0.6.12 modern AST
    const compiled06 = await compileSolidityWithManager({
      sourceCode: SOLIDITY_06_VULNERABLE,
      targetContractName: 'Legacy06',
      compilerVersion: '0.6.12',
    });
    const res06 = await analyzeSoliditySecurity({
      sourceCode: SOLIDITY_06_VULNERABLE,
      contractName: 'Legacy06',
      compilerVersion: '0.6.12',
      compiled: compiled06,
    });

    const sd06 = res06.findings.find((f) => f.ruleId === 'CR-VERIFIED-SELFDESTRUCT');
    expect(sd06).toBeDefined();
    expect(sd06?.analysisMethod).toBe('ast');
    expect(sd06?.functionName).toBe('terminate');
    expect(sd06?.compilerInfo.compilerVersion).toContain('0.6.12');
  }, 60_000);

  it('clearly distinguishes AST-based findings from heuristic findings and populates all required fields on every finding', async () => {
    const mixedSrc = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
contract MixedFindings {
    address public owner;
    function authCheck() external view returns (bool) {
        return tx.origin == owner;
    }
    function initialize(address _owner) external {
        owner = _owner;
    }
}`;
    const res = await analyzeSoliditySecurity({
      sourceCode: mixedSrc,
      contractName: 'MixedFindings',
      compilerVersion: '0.8.24',
    });

    const astFinding = res.findings.find((f) => f.ruleId === 'CR-VERIFIED-UNPROTECTED-INIT')!;
    const heurFinding = res.findings.find((f) => f.ruleId === 'CR-HEUR-TX-ORIGIN')!;
    const pragmaFinding = res.findings.find((f) => f.ruleId === 'CR-HEUR-FLOATING-PRAGMA')!;

    expect(astFinding.analysisMethod).toBe('ast');
    expect(astFinding.verificationTier).toBe('verified');
    expect(heurFinding.analysisMethod).toBe('heuristic');
    expect(heurFinding.verificationTier).toBe('heuristic');
    expect(pragmaFinding.analysisMethod).toBe('heuristic');
    expect(pragmaFinding.verificationTier).toBe('heuristic');

    // Every single finding must satisfy the required Task 04 finding contract
    for (const f of res.findings) {
      expect(f.ruleId).toBeTruthy();
      expect(f.title).toBeTruthy();
      expect(f.severity).toBeTruthy();
      expect(f.confidence).toBeTruthy();
      expect(f.description).toBeTruthy();
      expect(f.sourceFile).toBeTruthy();
      expect(f.evidence).toBeTruthy();
      expect(f.attackScenario).toBeTruthy();
      expect(f.remediation).toBeTruthy();
      expect(['ast', 'heuristic', 'compiler-diagnostic', 'slither']).toContain(f.analysisMethod);
      expect(f.compilerInfo.compilerVersion).toBeTruthy();
    }
  }, 30_000);

  it('remains stable without crashing on malformed, cyclic, null, and deeply nested AST inputs', () => {
    // Cyclic object
    const cyclic: Record<string, unknown> = { nodeType: 'SourceUnit', nodes: [] };
    (cyclic.nodes as unknown[]).push(cyclic);
    expect(() => normalizeSolcAst(cyclic)).not.toThrow();

    // Malformed / null / primitive ASTs
    const report = analyzeSolidityAst(
      {
        'Null.sol': null,
        'Prim.sol': 'not-an-ast',
        'Cyclic.sol': cyclic,
        'Empty.sol': {},
      },
      { 'Null.sol': '', 'Prim.sol': '', 'Cyclic.sol': '', 'Empty.sol': '' },
    );
    expect(report.contracts).toEqual([]);
    expect(report.warnings.length).toBeGreaterThanOrEqual(2);
  });
});
