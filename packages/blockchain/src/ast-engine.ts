export interface SourceLocationInfo {
  file: string;
  startOffset: number;
  length: number;
  line: number;
  column: number;
  endLine: number;
  endColumn: number;
}

export interface NormalizedAstNode {
  id: number | null;
  nodeType: string;
  src: string | null;
  name?: string;
  kind?: string;
  visibility?: string;
  stateMutability?: string;
  stateVariable?: boolean;
  mutability?: string;
  operator?: string;
  memberName?: string;
  referencedDeclaration?: number | null;
  typeName?: string;
  nodes: NormalizedAstNode[];
  modifiers: NormalizedAstNode[];
  parameters: NormalizedAstNode[];
  returnParameters: NormalizedAstNode[];
  baseContracts: NormalizedAstNode[];
  body: NormalizedAstNode | null;
  statements: NormalizedAstNode[];
  expression: NormalizedAstNode | null;
  leftHandSide: NormalizedAstNode | null;
  rightHandSide: NormalizedAstNode | null;
  leftExpression: NormalizedAstNode | null;
  rightExpression: NormalizedAstNode | null;
  subExpression: NormalizedAstNode | null;
  baseExpression: NormalizedAstNode | null;
  indexExpression: NormalizedAstNode | null;
  arguments: NormalizedAstNode[];
  condition: NormalizedAstNode | null;
  trueBody: NormalizedAstNode | null;
  falseBody: NormalizedAstNode | null;
  initializationExpression: NormalizedAstNode | null;
  loopExpression: NormalizedAstNode | null;
  initialValue: NormalizedAstNode | null;
  declarations: NormalizedAstNode[];
  components: NormalizedAstNode[];
  modifierName: NormalizedAstNode | null;
  baseName: NormalizedAstNode | null;
  clauses: NormalizedAstNode[];
  raw: Record<string, unknown>;
}

export interface StateVariableInfo {
  id: number | null;
  name: string;
  contractName: string;
  visibility: string;
  mutability: string;
  typeName: string;
  isSensitive: boolean;
  location: SourceLocationInfo;
}

export interface ModifierInfo {
  id: number | null;
  name: string;
  contractName: string;
  checksSender: boolean;
  checksTxOrigin: boolean;
  isReentrancyGuard: boolean;
  isInitializerGuard: boolean;
  hasPlaceholder: boolean;
  location: SourceLocationInfo;
}

export interface EventInfo {
  id: number | null;
  name: string;
  contractName: string;
  parameters: Array<{ name: string; typeName: string }>;
  location: SourceLocationInfo;
}

export interface VariableDeclarationInfo {
  id: number | null;
  name: string;
  typeName: string;
  isParameter: boolean;
  location: SourceLocationInfo;
}

export interface ExternalCallInfo {
  callKind: 'call' | 'delegatecall' | 'staticcall' | 'send' | 'transfer' | 'high_level_external';
  targetExpression: string;
  memberName: string;
  isReturnCaptured: boolean;
  isTargetTainted: boolean;
  taintSources: string[];
  location: SourceLocationInfo;
}

export interface StateModificationInfo {
  stateVarId: number | null;
  stateVarName: string;
  operator: string;
  isSensitive: boolean;
  taintSources: string[];
  location: SourceLocationInfo;
}

export interface CfgNode {
  id: string;
  kind: 'entry' | 'statement' | 'branch' | 'loop' | 'return' | 'revert' | 'exit';
  nodeType: string;
  line: number;
  hasExternalCall: boolean;
  hasStateWrite: boolean;
  internalCalls: Array<{ id: number | null; name: string }>;
}

export interface CfgEdge {
  from: string;
  to: string;
  label: 'next' | 'true' | 'false' | 'loop_body' | 'loop_exit' | 'loop_back';
}

export interface FunctionCfg {
  functionName: string;
  nodes: CfgNode[];
  edges: CfgEdge[];
  hasExternalCallBeforeStateWrite: boolean;
}

export interface ExternalInputFlow {
  source: string;
  sinkKind: 'external_call_target' | 'state_write' | 'delegatecall_target' | 'selfdestruct_target';
  sinkName: string;
  line: number;
}

export interface FunctionDataFlow {
  functionName: string;
  taintedVariables: string[];
  variableDependencies: Record<string, string[]>;
  externalInputFlows: ExternalInputFlow[];
}

export interface AccessControlBoundary {
  hasAccessControl: boolean;
  guards: string[];
  usesTxOrigin: boolean;
  hasNonReentrant: boolean;
  hasInitializerGuard: boolean;
}

export interface AnalyzedFunctionInfo {
  id: number | null;
  name: string;
  contractName: string;
  sourceFile: string;
  kind: string;
  visibility: string;
  stateMutability: string;
  modifiers: string[];
  parameters: VariableDeclarationInfo[];
  localVariables: VariableDeclarationInfo[];
  externalCalls: ExternalCallInfo[];
  internalCalls: Array<{ calleeId: number | null; calleeName: string; location: SourceLocationInfo }>;
  selfdestructCalls: Array<{ targetTainted: boolean; location: SourceLocationInfo }>;
  stateReads: string[];
  stateModifications: StateModificationInfo[];
  accessControl: AccessControlBoundary;
  cfg: FunctionCfg;
  dataFlow: FunctionDataFlow;
  location: SourceLocationInfo;
}

export interface AnalyzedContractInfo {
  id: number | null;
  name: string;
  sourceFile: string;
  kind: string;
  baseContracts: string[];
  stateVariables: StateVariableInfo[];
  modifiers: ModifierInfo[];
  events: EventInfo[];
  functions: AnalyzedFunctionInfo[];
  location: SourceLocationInfo;
}

export interface FunctionCallGraph {
  nodes: Array<{ key: string; id: number | null; contractName: string; functionName: string }>;
  edges: Array<{ from: string; to: string; line: number }>;
}

export interface StateDependencyEntry {
  contractName: string;
  stateVariable: string;
  isSensitive: boolean;
  readBy: string[];
  writtenBy: string[];
  taintedByInputs: string[];
}

export interface AstAnalysisReport {
  contracts: AnalyzedContractInfo[];
  callGraph: FunctionCallGraph;
  stateDependencies: StateDependencyEntry[];
  warnings: string[];
  normalizedNodeCount: number;
}

const SENSITIVE_STATE_PATTERN =
  /owner|admin|guardian|pauser|impl|implementation|proxy|beacon|balance|balances|supply|total|treasury|fee|paused|initialized|locked|role|roles|signer|signers|allowance/i;

const MAX_AST_DEPTH = 200;

export function buildLineOffsetTable(sourceCode: string): number[] {
  const offsets = [0];
  for (let i = 0; i < sourceCode.length; i += 1) {
    if (sourceCode[i] === '\n') {
      offsets.push(i + 1);
    }
  }
  return offsets;
}

export function offsetToLineColumn(
  lineOffsets: number[],
  offset: number,
): { line: number; column: number } {
  const clamped = Math.max(0, offset);
  let low = 0;
  let high = lineOffsets.length - 1;
  while (low <= high) {
    const mid = (low + high) >> 1;
    if (lineOffsets[mid] <= clamped) {
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }
  const lineIdx = Math.max(0, high);
  return {
    line: lineIdx + 1,
    column: clamped - lineOffsets[lineIdx] + 1,
  };
}

export function computeSourceLocation(
  src: string | null | undefined,
  file: string,
  lineOffsets: number[],
): SourceLocationInfo {
  if (!src) {
    return {
      file,
      startOffset: 0,
      length: 0,
      line: 1,
      column: 1,
      endLine: 1,
      endColumn: 1,
    };
  }
  const [startStr, lenStr] = src.split(':');
  const startOffset = Number(startStr) || 0;
  const length = Number(lenStr) || 0;
  const startPos = offsetToLineColumn(lineOffsets, startOffset);
  const endPos = offsetToLineColumn(lineOffsets, startOffset + Math.max(0, length));
  return {
    file,
    startOffset,
    length,
    line: startPos.line,
    column: startPos.column,
    endLine: endPos.line,
    endColumn: endPos.column,
  };
}

/**
 * Normalizes both modern solc AST (0.4.12–0.8.x) and legacyAST (0.4.0–0.4.11)
 * into a unified, crash-safe tree with depth and cycle guards.
 */
export function normalizeSolcAst(
  raw: unknown,
  counter: { count: number } = { count: 0 },
  depth = 0,
  seen: WeakSet<object> = new WeakSet(),
): NormalizedAstNode | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  if (depth > MAX_AST_DEPTH) return null;
  if (seen.has(raw as object)) return null;
  seen.add(raw as object);

  const obj = raw as Record<string, unknown>;
  const attrs =
    obj.attributes && typeof obj.attributes === 'object'
      ? (obj.attributes as Record<string, unknown>)
      : null;

  // Legacy AST uses `name` for nodeType and `children` for child nodes
  const isLegacy = typeof obj.nodeType !== 'string' && typeof obj.name === 'string';
  const nodeType = isLegacy ? String(obj.name) : String(obj.nodeType ?? 'Unknown');
  counter.count += 1;

  const pick = (key: string, legacyKey?: string): unknown => {
    if (obj[key] !== undefined) return obj[key];
    if (attrs) {
      if (attrs[key] !== undefined) return attrs[key];
      if (legacyKey && attrs[legacyKey] !== undefined) return attrs[legacyKey];
    }
    return undefined;
  };

  const normChild = (val: unknown): NormalizedAstNode | null =>
    normalizeSolcAst(val, counter, depth + 1, seen);

  const normArray = (val: unknown): NormalizedAstNode[] => {
    if (!Array.isArray(val)) return [];
    const out: NormalizedAstNode[] = [];
    for (const item of val) {
      const n = normChild(item);
      if (n) out.push(n);
    }
    return out;
  };

  const legacyChildren = isLegacy ? normArray(obj.children) : [];

  let nodes = normArray(obj.nodes);
  let modifiers = normArray(obj.modifiers);
  let parameters = normArray((obj.parameters as Record<string, unknown> | undefined)?.parameters ?? obj.parameters);
  let returnParameters = normArray(
    (obj.returnParameters as Record<string, unknown> | undefined)?.parameters ?? obj.returnParameters,
  );
  let baseContracts = normArray(obj.baseContracts);
  let body = normChild(obj.body);
  let statements = normArray(obj.statements);
  let expression = normChild(obj.expression);
  let leftHandSide = normChild(obj.leftHandSide);
  let rightHandSide = normChild(obj.rightHandSide);
  let leftExpression = normChild(obj.leftExpression);
  let rightExpression = normChild(obj.rightExpression);
  let subExpression = normChild(obj.subExpression);
  let baseExpression = normChild(obj.baseExpression);
  let indexExpression = normChild(obj.indexExpression);
  let args = normArray(obj.arguments);
  let condition = normChild(obj.condition);
  let trueBody = normChild(obj.trueBody);
  let falseBody = normChild(obj.falseBody);
  let initializationExpression = normChild(obj.initializationExpression);
  let loopExpression = normChild(obj.loopExpression);
  let initialValue = normChild(obj.initialValue);
  let declarations = normArray(obj.declarations);
  let components = normArray(obj.components);
  let modifierName = normChild(obj.modifierName);
  let baseName = normChild(obj.baseName);
  const clauses = normArray(obj.clauses);

  // Map legacyAST children into structured slots
  if (isLegacy && legacyChildren.length > 0) {
    if (nodeType === 'SourceUnit' || nodeType === 'ContractDefinition') {
      baseContracts = legacyChildren.filter((c) => c.nodeType === 'InheritanceSpecifier');
      nodes = legacyChildren.filter((c) => c.nodeType !== 'InheritanceSpecifier');
    } else if (nodeType === 'Block') {
      statements = legacyChildren;
    } else if (nodeType === 'FunctionDefinition' || nodeType === 'ModifierDefinition') {
      const paramLists = legacyChildren.filter((c) => c.nodeType === 'ParameterList');
      if (paramLists[0]) parameters = paramLists[0].nodes;
      if (paramLists[1]) returnParameters = paramLists[1].nodes;
      modifiers = legacyChildren.filter((c) => c.nodeType === 'ModifierInvocation');
      body = legacyChildren.find((c) => c.nodeType === 'Block') ?? null;
    } else if (nodeType === 'ParameterList') {
      nodes = legacyChildren;
    } else if (nodeType === 'ModifierInvocation') {
      modifierName = legacyChildren[0] ?? null;
      args = legacyChildren.slice(1);
    } else if (nodeType === 'InheritanceSpecifier') {
      baseName = legacyChildren[0] ?? null;
    } else if (nodeType === 'EventDefinition') {
      const paramList = legacyChildren.find((c) => c.nodeType === 'ParameterList');
      if (paramList) parameters = paramList.nodes;
    } else if (nodeType === 'ExpressionStatement' || nodeType === 'Return') {
      expression = legacyChildren[0] ?? null;
    } else if (nodeType === 'Assignment') {
      leftHandSide = legacyChildren[0] ?? null;
      rightHandSide = legacyChildren[1] ?? null;
    } else if (nodeType === 'BinaryOperation') {
      leftExpression = legacyChildren[0] ?? null;
      rightExpression = legacyChildren[1] ?? null;
    } else if (nodeType === 'UnaryOperation') {
      subExpression = legacyChildren[0] ?? null;
    } else if (nodeType === 'FunctionCall') {
      expression = legacyChildren[0] ?? null;
      args = legacyChildren.slice(1);
    } else if (nodeType === 'MemberAccess') {
      expression = legacyChildren[0] ?? null;
    } else if (nodeType === 'IndexAccess') {
      baseExpression = legacyChildren[0] ?? null;
      indexExpression = legacyChildren[1] ?? null;
    } else if (nodeType === 'IfStatement') {
      condition = legacyChildren[0] ?? null;
      trueBody = legacyChildren[1] ?? null;
      falseBody = legacyChildren[2] ?? null;
    } else if (nodeType === 'VariableDeclarationStatement') {
      declarations = legacyChildren.filter((c) => c.nodeType === 'VariableDeclaration');
      initialValue = legacyChildren.find((c) => c.nodeType !== 'VariableDeclaration') ?? null;
    } else if (nodeType === 'TupleExpression') {
      components = legacyChildren;
    } else {
      nodes = legacyChildren;
    }
  }

  const rawTypeDesc = (obj.typeDescriptions as Record<string, unknown> | undefined)?.typeString;
  const legacyType = pick('type');

  return {
    id: typeof obj.id === 'number' ? obj.id : null,
    nodeType,
    src: typeof obj.src === 'string' ? obj.src : null,
    name:
      typeof pick('name') === 'string' && !isLegacy
        ? String(pick('name'))
        : typeof attrs?.name === 'string'
          ? String(attrs.name)
          : typeof attrs?.value === 'string' && nodeType === 'Identifier'
            ? String(attrs.value)
            : undefined,
    kind: typeof pick('kind') === 'string' ? String(pick('kind')) : typeof attrs?.contractKind === 'string' ? String(attrs.contractKind) : undefined,
    visibility: typeof pick('visibility') === 'string' ? String(pick('visibility')) : undefined,
    stateMutability: typeof pick('stateMutability') === 'string' ? String(pick('stateMutability')) : undefined,
    stateVariable: Boolean(pick('stateVariable')),
    mutability: typeof pick('mutability') === 'string' ? String(pick('mutability')) : Boolean(pick('constant')) ? 'constant' : 'mutable',
    operator: typeof pick('operator') === 'string' ? String(pick('operator')) : undefined,
    memberName: typeof pick('memberName', 'member_name') === 'string' ? String(pick('memberName', 'member_name')) : undefined,
    referencedDeclaration:
      typeof pick('referencedDeclaration') === 'number'
        ? Number(pick('referencedDeclaration'))
        : null,
    typeName:
      typeof rawTypeDesc === 'string'
        ? rawTypeDesc
        : typeof legacyType === 'string'
          ? legacyType
          : undefined,
    nodes,
    modifiers,
    parameters,
    returnParameters,
    baseContracts,
    body,
    statements,
    expression,
    leftHandSide,
    rightHandSide,
    leftExpression,
    rightExpression,
    subExpression,
    baseExpression,
    indexExpression,
    arguments: args,
    condition,
    trueBody,
    falseBody,
    initializationExpression,
    loopExpression,
    initialValue,
    declarations,
    components,
    modifierName,
    baseName,
    clauses,
    raw: obj,
  };
}

function walkNormalized(
  node: NormalizedAstNode | null | undefined,
  visitor: (n: NormalizedAstNode) => void,
): void {
  if (!node) return;
  visitor(node);
  for (const c of node.nodes) walkNormalized(c, visitor);
  for (const c of node.modifiers) walkNormalized(c, visitor);
  for (const c of node.parameters) walkNormalized(c, visitor);
  for (const c of node.returnParameters) walkNormalized(c, visitor);
  for (const c of node.baseContracts) walkNormalized(c, visitor);
  walkNormalized(node.body, visitor);
  for (const c of node.statements) walkNormalized(c, visitor);
  walkNormalized(node.expression, visitor);
  walkNormalized(node.leftHandSide, visitor);
  walkNormalized(node.rightHandSide, visitor);
  walkNormalized(node.leftExpression, visitor);
  walkNormalized(node.rightExpression, visitor);
  walkNormalized(node.subExpression, visitor);
  walkNormalized(node.baseExpression, visitor);
  walkNormalized(node.indexExpression, visitor);
  for (const c of node.arguments) walkNormalized(c, visitor);
  walkNormalized(node.condition, visitor);
  walkNormalized(node.trueBody, visitor);
  walkNormalized(node.falseBody, visitor);
  walkNormalized(node.initializationExpression, visitor);
  walkNormalized(node.loopExpression, visitor);
  walkNormalized(node.initialValue, visitor);
  for (const c of node.declarations) walkNormalized(c, visitor);
  for (const c of node.components) walkNormalized(c, visitor);
  walkNormalized(node.modifierName, visitor);
  walkNormalized(node.baseName, visitor);
  for (const c of node.clauses) walkNormalized(c, visitor);
}

function extractRootIdentifier(node: NormalizedAstNode | null): { id: number | null; name: string | null } {
  if (!node) return { id: null, name: null };
  if (node.nodeType === 'Identifier') {
    return { id: node.referencedDeclaration ?? null, name: node.name ?? null };
  }
  if (node.nodeType === 'IndexAccess') {
    return extractRootIdentifier(node.baseExpression);
  }
  if (node.nodeType === 'MemberAccess') {
    if (typeof node.referencedDeclaration === 'number') {
      return { id: node.referencedDeclaration, name: node.memberName ?? null };
    }
    return extractRootIdentifier(node.expression);
  }
  if (node.nodeType === 'TupleExpression') {
    for (const comp of node.components) {
      const res = extractRootIdentifier(comp);
      if (res.name || res.id !== null) return res;
    }
  }
  return { id: null, name: null };
}

function collectReferencedNames(node: NormalizedAstNode | null): string[] {
  const names = new Set<string>();
  walkNormalized(node, (n) => {
    if (n.nodeType === 'Identifier' && n.name) {
      names.add(n.name);
    } else if (n.nodeType === 'MemberAccess' && n.memberName) {
      if (n.expression?.nodeType === 'Identifier' && n.expression.name) {
        names.add(`${n.expression.name}.${n.memberName}`);
      }
    }
  });
  return Array.from(names);
}

function describeExpression(node: NormalizedAstNode | null): string {
  if (!node) return '<expr>';
  if (node.nodeType === 'Identifier') return node.name ?? '<id>';
  if (node.nodeType === 'MemberAccess') {
    return `${describeExpression(node.expression)}.${node.memberName ?? ''}`;
  }
  if (node.nodeType === 'IndexAccess') {
    return `${describeExpression(node.baseExpression)}[${describeExpression(node.indexExpression)}]`;
  }
  if (node.nodeType === 'FunctionCall') {
    return `${describeExpression(node.expression)}(...)`;
  }
  if (node.nodeType === 'FunctionCallOptions') {
    return describeExpression(node.expression);
  }
  return node.nodeType;
}

function classifyCallNode(callNode: NormalizedAstNode): {
  kind: ExternalCallInfo['callKind'] | 'internal' | 'builtin';
  targetExpr: NormalizedAstNode | null;
  memberName: string;
} {
  let expr = callNode.expression;
  // Unwrap modern {value: ..., gas: ...} FunctionCallOptions and legacy 0.4.x–0.6.x .call.value(...).gas(...)()
  while (expr) {
    if (expr.nodeType === 'FunctionCallOptions') {
      expr = expr.expression;
    } else if (
      expr.nodeType === 'FunctionCall' &&
      expr.expression?.nodeType === 'MemberAccess' &&
      (expr.expression.memberName === 'value' || expr.expression.memberName === 'gas')
    ) {
      expr = expr.expression.expression;
    } else {
      break;
    }
  }

  if (expr?.nodeType === 'MemberAccess') {
    const member = expr.memberName ?? '';
    const targetType = expr.expression?.typeName ?? '';
    const isContractTarget =
      targetType.startsWith('contract ') ||
      targetType.startsWith('interface ') ||
      (expr.expression?.nodeType === 'FunctionCall' &&
        (expr.expression.typeName ?? '').startsWith('contract '));

    if (isContractTarget) {
      return { kind: 'high_level_external', targetExpr: expr.expression, memberName: member };
    }
    if (
      member === 'call' ||
      member === 'delegatecall' ||
      member === 'staticcall' ||
      member === 'send' ||
      member === 'transfer'
    ) {
      return { kind: member, targetExpr: expr.expression, memberName: member };
    }
    return { kind: 'internal', targetExpr: expr.expression, memberName: member };
  }

  if (expr?.nodeType === 'Identifier') {
    const name = expr.name ?? '';
    if (
      ['require', 'assert', 'revert', 'keccak256', 'sha256', 'ecrecover', 'selfdestruct', 'suicide', 'addmod', 'mulmod', 'payable'].includes(
        name,
      )
    ) {
      return { kind: 'builtin', targetExpr: null, memberName: name };
    }
    return { kind: 'internal', targetExpr: expr, memberName: name };
  }

  return { kind: 'builtin', targetExpr: null, memberName: '' };
}

/**
 * Builds a statement-level Control Flow Graph (CFG) for a FunctionDefinition body
 * and checks whether any path executes an external call followed by a state write.
 */
function buildFunctionCfg(
  fnName: string,
  body: NormalizedAstNode | null,
  file: string,
  lineOffsets: number[],
  stateVarIds: Set<number>,
  stateVarNames: Set<string>,
): FunctionCfg {
  const nodes: CfgNode[] = [];
  const edges: CfgEdge[] = [];
  let seq = 0;

  const nextId = (prefix: string) => `${prefix}_${++seq}`;

  const entryNode: CfgNode = {
    id: 'entry',
    kind: 'entry',
    nodeType: 'Entry',
    line: 1,
    hasExternalCall: false,
    hasStateWrite: false,
    internalCalls: [],
  };
  const exitNode: CfgNode = {
    id: 'exit',
    kind: 'exit',
    nodeType: 'Exit',
    line: 1,
    hasExternalCall: false,
    hasStateWrite: false,
    internalCalls: [],
  };
  nodes.push(entryNode);

  const inspectStmt = (stmt: NormalizedAstNode): {
    hasExternalCall: boolean;
    hasStateWrite: boolean;
    internalCalls: Array<{ id: number | null; name: string }>;
  } => {
    let hasExternalCall = false;
    let hasStateWrite = false;
    const internalCalls: Array<{ id: number | null; name: string }> = [];

    walkNormalized(stmt, (n) => {
      if (n.nodeType === 'FunctionCall') {
        const cls = classifyCallNode(n);
        if (
          cls.kind === 'call' ||
          cls.kind === 'delegatecall' ||
          cls.kind === 'send' ||
          cls.kind === 'transfer' ||
          cls.kind === 'high_level_external'
        ) {
          hasExternalCall = true;
        } else if (cls.kind === 'internal' && cls.memberName) {
          internalCalls.push({
            id: n.expression?.referencedDeclaration ?? null,
            name: cls.memberName,
          });
        }
      } else if (n.nodeType === 'Assignment') {
        const root = extractRootIdentifier(n.leftHandSide);
        if (
          (root.id !== null && stateVarIds.has(root.id)) ||
          (root.id === null && root.name && stateVarNames.has(root.name))
        ) {
          hasStateWrite = true;
        }
      } else if (
        n.nodeType === 'UnaryOperation' &&
        (n.operator === '++' || n.operator === '--' || n.operator === 'delete')
      ) {
        const root = extractRootIdentifier(n.subExpression);
        if (
          (root.id !== null && stateVarIds.has(root.id)) ||
          (root.id === null && root.name && stateVarNames.has(root.name))
        ) {
          hasStateWrite = true;
        }
      }
    });

    return { hasExternalCall, hasStateWrite, internalCalls };
  };

  const buildList = (stmts: NormalizedAstNode[], incoming: string[]): string[] => {
    let current = incoming;
    for (const stmt of stmts) {
      if (current.length === 0) break;
      const loc = computeSourceLocation(stmt.src, file, lineOffsets);

      if (stmt.nodeType === 'Block') {
        current = buildList(stmt.statements, current);
      } else if (stmt.nodeType === 'IfStatement') {
        const condInfo = inspectStmt(stmt.condition ?? stmt);
        const branchId = nextId('if');
        nodes.push({
          id: branchId,
          kind: 'branch',
          nodeType: 'IfStatement',
          line: loc.line,
          ...condInfo,
        });
        for (const prev of current) edges.push({ from: prev, to: branchId, label: 'next' });

        const trueExits = stmt.trueBody
          ? buildList([stmt.trueBody], [branchId])
          : [branchId];
        const falseExits = stmt.falseBody
          ? buildList([stmt.falseBody], [branchId])
          : [branchId];
        current = [...trueExits, ...falseExits];
      } else if (
        stmt.nodeType === 'ForStatement' ||
        stmt.nodeType === 'WhileStatement' ||
        stmt.nodeType === 'DoWhileStatement'
      ) {
        const loopId = nextId('loop');
        nodes.push({
          id: loopId,
          kind: 'loop',
          nodeType: stmt.nodeType,
          line: loc.line,
          hasExternalCall: false,
          hasStateWrite: false,
          internalCalls: [],
        });
        for (const prev of current) edges.push({ from: prev, to: loopId, label: 'next' });
        const bodyExits = stmt.body ? buildList([stmt.body], [loopId]) : [loopId];
        for (const be of bodyExits) edges.push({ from: be, to: loopId, label: 'loop_back' });
        current = [loopId];
      } else if (stmt.nodeType === 'Return') {
        const info = inspectStmt(stmt);
        const retId = nextId('ret');
        nodes.push({ id: retId, kind: 'return', nodeType: 'Return', line: loc.line, ...info });
        for (const prev of current) edges.push({ from: prev, to: retId, label: 'next' });
        edges.push({ from: retId, to: 'exit', label: 'next' });
        current = [];
      } else if (stmt.nodeType === 'RevertStatement' || stmt.nodeType === 'Throw') {
        const revId = nextId('rev');
        nodes.push({
          id: revId,
          kind: 'revert',
          nodeType: stmt.nodeType,
          line: loc.line,
          hasExternalCall: false,
          hasStateWrite: false,
          internalCalls: [],
        });
        for (const prev of current) edges.push({ from: prev, to: revId, label: 'next' });
        current = [];
      } else {
        const info = inspectStmt(stmt);
        const stmtId = nextId('stmt');
        nodes.push({
          id: stmtId,
          kind: 'statement',
          nodeType: stmt.nodeType,
          line: loc.line,
          ...info,
        });
        for (const prev of current) edges.push({ from: prev, to: stmtId, label: 'next' });
        current = [stmtId];
      }
    }
    return current;
  };

  const finalExits = body ? buildList(body.statements, ['entry']) : ['entry'];
  nodes.push(exitNode);
  for (const prev of finalExits) edges.push({ from: prev, to: 'exit', label: 'next' });

  // Reachability check: can any CFG path reach a state write AFTER an external call?
  const adj = new Map<string, string[]>();
  for (const e of edges) {
    const list = adj.get(e.from) ?? [];
    list.push(e.to);
    adj.set(e.from, list);
  }
  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
  let hasExternalCallBeforeStateWrite = false;

  for (const startNode of nodes) {
    if (!startNode.hasExternalCall) continue;
    const visited = new Set<string>();
    const stack = [...(adj.get(startNode.id) ?? [])];
    while (stack.length > 0) {
      const curId = stack.pop()!;
      if (visited.has(curId)) continue;
      visited.add(curId);
      const cur = nodeMap.get(curId);
      if (cur?.hasStateWrite) {
        hasExternalCallBeforeStateWrite = true;
        break;
      }
      for (const nxt of adj.get(curId) ?? []) stack.push(nxt);
    }
    if (hasExternalCallBeforeStateWrite) break;
  }

  return {
    functionName: fnName,
    nodes,
    edges,
    hasExternalCallBeforeStateWrite,
  };
}

/**
 * Performs comprehensive, crash-safe Solidity AST analysis across one or more compiled files:
 * - Normalizes modern (0.4.12–0.8.x) and legacy (0.4.0–0.4.11) compiler ASTs
 * - Extracts contracts, inheritance, state variables, modifiers, events, functions, calls
 * - Builds function call graph, statement CFG, data-flow / taint tracking, state dependencies,
 *   and access-control boundaries with exact file/line/column locations.
 */
export function analyzeSolidityAst(
  astsByFile: Record<string, unknown>,
  sourcesByFile: Record<string, string>,
): AstAnalysisReport {
  const warnings: string[] = [];
  const counter = { count: 0 };
  const contracts: AnalyzedContractInfo[] = [];

  // Pass 1: Normalize ASTs & collect contract-level declarations (state vars, modifiers, events, inheritance)
  interface RawContractCtx {
    file: string;
    lineOffsets: number[];
    node: NormalizedAstNode;
    info: AnalyzedContractInfo;
    fnNodes: NormalizedAstNode[];
  }

  const rawContexts: RawContractCtx[] = [];
  const contractByName = new Map<string, RawContractCtx>();

  for (const [file, rawAst] of Object.entries(astsByFile)) {
    const sourceCode = sourcesByFile[file] ?? '';
    const lineOffsets = buildLineOffsetTable(sourceCode);
    const root = normalizeSolcAst(rawAst, counter);
    if (!root) {
      warnings.push(`AST for '${file}' was empty or malformed; skipped safely`);
      continue;
    }

    const contractNodes = root.nodes.filter((n) => n.nodeType === 'ContractDefinition');
    for (const cNode of contractNodes) {
      const contractName = cNode.name ?? 'UnnamedContract';
      const baseContracts = cNode.baseContracts
        .map((b) => b.baseName?.name ?? '')
        .filter(Boolean);

      const stateVariables: StateVariableInfo[] = [];
      const modifiers: ModifierInfo[] = [];
      const events: EventInfo[] = [];
      const fnNodes: NormalizedAstNode[] = [];

      for (const member of cNode.nodes) {
        if (member.nodeType === 'VariableDeclaration') {
          const varName = member.name ?? 'unnamed';
          stateVariables.push({
            id: member.id,
            name: varName,
            contractName,
            visibility: member.visibility ?? 'internal',
            mutability: member.mutability ?? 'mutable',
            typeName: member.typeName ?? 'unknown',
            isSensitive: SENSITIVE_STATE_PATTERN.test(varName),
            location: computeSourceLocation(member.src, file, lineOffsets),
          });
        } else if (member.nodeType === 'ModifierDefinition') {
          const modName = member.name ?? 'unnamed';
          let checksSender = false;
          let checksTxOrigin = false;
          let hasPlaceholder = false;
          walkNormalized(member.body, (n) => {
            if (n.nodeType === 'PlaceholderStatement') hasPlaceholder = true;
            if (n.nodeType === 'MemberAccess') {
              if (n.expression?.name === 'msg' && n.memberName === 'sender') checksSender = true;
              if (n.expression?.name === 'tx' && n.memberName === 'origin') checksTxOrigin = true;
            }
          });
          modifiers.push({
            id: member.id,
            name: modName,
            contractName,
            checksSender,
            checksTxOrigin,
            isReentrancyGuard: /nonReentrant|reentrancy|noReentrant/i.test(modName),
            isInitializerGuard: /\b(initializer|reinitializer)\b/i.test(modName),
            hasPlaceholder,
            location: computeSourceLocation(member.src, file, lineOffsets),
          });
        } else if (member.nodeType === 'EventDefinition') {
          events.push({
            id: member.id,
            name: member.name ?? 'UnnamedEvent',
            contractName,
            parameters: member.parameters.map((p) => ({
              name: p.name ?? '',
              typeName: p.typeName ?? 'unknown',
            })),
            location: computeSourceLocation(member.src, file, lineOffsets),
          });
        } else if (member.nodeType === 'FunctionDefinition') {
          fnNodes.push(member);
        }
      }

      const info: AnalyzedContractInfo = {
        id: cNode.id,
        name: contractName,
        sourceFile: file,
        kind: cNode.kind ?? 'contract',
        baseContracts,
        stateVariables,
        modifiers,
        events,
        functions: [],
        location: computeSourceLocation(cNode.src, file, lineOffsets),
      };

      const ctx: RawContractCtx = { file, lineOffsets, node: cNode, info, fnNodes };
      rawContexts.push(ctx);
      contractByName.set(contractName, ctx);
      contracts.push(info);
    }
  }

  // Resolve inherited state variables and modifiers for each contract
  const getInheritedContext = (
    contractName: string,
    visited: Set<string> = new Set(),
  ): { stateVars: StateVariableInfo[]; modifiers: ModifierInfo[] } => {
    if (visited.has(contractName)) return { stateVars: [], modifiers: [] };
    visited.add(contractName);
    const ctx = contractByName.get(contractName);
    if (!ctx) return { stateVars: [], modifiers: [] };

    const stateVars = [...ctx.info.stateVariables];
    const modifiers = [...ctx.info.modifiers];
    for (const baseName of ctx.info.baseContracts) {
      const parent = getInheritedContext(baseName, visited);
      stateVars.push(...parent.stateVars);
      modifiers.push(...parent.modifiers);
    }
    return { stateVars, modifiers };
  };

  const callGraphNodes: FunctionCallGraph['nodes'] = [];
  const callGraphEdges: FunctionCallGraph['edges'] = [];
  const fnKeyById = new Map<number, string>();
  const fnKeyByContractAndName = new Map<string, string>();

  // Pass 2: Analyze functions (data-flow, CFG, external calls, state writes, access control)
  for (const ctx of rawContexts) {
    const inherited = getInheritedContext(ctx.info.name);
    const stateVarIds = new Set<number>(
      inherited.stateVars.map((v) => v.id).filter((id): id is number => id !== null),
    );
    const stateVarById = new Map<number, StateVariableInfo>(
      inherited.stateVars
        .filter((v): v is StateVariableInfo & { id: number } => v.id !== null)
        .map((v) => [v.id, v]),
    );
    const stateVarByName = new Map<string, StateVariableInfo>(
      inherited.stateVars.map((v) => [v.name, v]),
    );
    const stateVarNames = new Set(inherited.stateVars.map((v) => v.name));
    const modifierByName = new Map(inherited.modifiers.map((m) => [m.name, m]));

    for (const fn of ctx.fnNodes) {
      const fnName = fn.name || (fn.kind === 'constructor' ? 'constructor' : fn.kind ?? 'fallback');
      const fnKey = `${ctx.info.name}.${fnName}`;
      if (fn.id !== null) fnKeyById.set(fn.id, fnKey);
      fnKeyByContractAndName.set(fnKey, fnKey);

      callGraphNodes.push({
        key: fnKey,
        id: fn.id,
        contractName: ctx.info.name,
        functionName: fnName,
      });

      const parameters: VariableDeclarationInfo[] = fn.parameters.map((p) => ({
        id: p.id,
        name: p.name ?? '',
        typeName: p.typeName ?? 'unknown',
        isParameter: true,
        location: computeSourceLocation(p.src, ctx.file, ctx.lineOffsets),
      }));

      const modifierNames = fn.modifiers
        .map((m) => m.modifierName?.name ?? m.name ?? '')
        .filter(Boolean);

      // Data-flow taint initialization from external/public inputs
      const tainted = new Map<string, Set<string>>();
      const variableDependencies: Record<string, string[]> = {};
      const externalInputFlows: ExternalInputFlow[] = [];

      const isEntryPoint =
        fn.visibility === 'external' || fn.visibility === 'public' || !fn.visibility;
      if (isEntryPoint) {
        for (const p of parameters) {
          if (p.name) {
            tainted.set(p.name, new Set([`param:${p.name}`]));
          }
        }
      }
      tainted.set('msg.sender', new Set(['msg.sender']));
      tainted.set('msg.value', new Set(['msg.value']));
      tainted.set('msg.data', new Set(['msg.data']));
      tainted.set('tx.origin', new Set(['tx.origin']));

      const getTaintSources = (node: NormalizedAstNode | null): string[] => {
        const refs = collectReferencedNames(node);
        const sources = new Set<string>();
        for (const ref of refs) {
          const s = tainted.get(ref);
          if (s) {
            for (const item of s) sources.add(item);
          }
        }
        return Array.from(sources);
      };

      const localVariables: VariableDeclarationInfo[] = [];
      const externalCalls: ExternalCallInfo[] = [];
      const internalCalls: AnalyzedFunctionInfo['internalCalls'] = [];
      const selfdestructCalls: AnalyzedFunctionInfo['selfdestructCalls'] = [];
      const stateReadsSet = new Set<string>();
      const stateModifications: StateModificationInfo[] = [];

      // Track whether any call's return value is captured by an enclosing assignment/var decl
      const capturedCallIds = new Set<NormalizedAstNode>();
      walkNormalized(fn.body, (n) => {
        if (n.nodeType === 'VariableDeclarationStatement' && n.initialValue) {
          walkNormalized(n.initialValue, (sub) => {
            if (sub.nodeType === 'FunctionCall') capturedCallIds.add(sub);
          });
        } else if (n.nodeType === 'Assignment' && n.rightHandSide) {
          walkNormalized(n.rightHandSide, (sub) => {
            if (sub.nodeType === 'FunctionCall') capturedCallIds.add(sub);
          });
        } else if (n.nodeType === 'FunctionCall' && n.expression?.name === 'require') {
          for (const arg of n.arguments) {
            walkNormalized(arg, (sub) => {
              if (sub.nodeType === 'FunctionCall') capturedCallIds.add(sub);
            });
          }
        }
      });

      // Access-control boundary detection
      const guards = new Set<string>();
      let usesTxOrigin = false;
      let hasNonReentrant = false;
      let hasInitializerGuard = false;

      for (const modName of modifierNames) {
        const modDef = modifierByName.get(modName);
        if (modDef?.isReentrancyGuard || /nonReentrant|reentrancy/i.test(modName)) {
          hasNonReentrant = true;
        }
        if (modDef?.isInitializerGuard || /\b(initializer|reinitializer)\b/i.test(modName)) {
          hasInitializerGuard = true;
        }
        if (modDef?.checksSender || /^only[A-Z]/i.test(modName) || /auth|admin|owner|role|guard/i.test(modName)) {
          guards.add(`modifier:${modName}`);
        }
        if (modDef?.checksTxOrigin) {
          usesTxOrigin = true;
        }
      }

      // Walk function body for statements, data-flow, calls, and state writes
      walkNormalized(fn.body, (node) => {
        const loc = computeSourceLocation(node.src, ctx.file, ctx.lineOffsets);

        if (node.nodeType === 'VariableDeclarationStatement') {
          const rhsRefs = collectReferencedNames(node.initialValue);
          const rhsTaint = getTaintSources(node.initialValue);
          for (const decl of node.declarations) {
            if (decl.name) {
              localVariables.push({
                id: decl.id,
                name: decl.name,
                typeName: decl.typeName ?? 'unknown',
                isParameter: false,
                location: computeSourceLocation(decl.src, ctx.file, ctx.lineOffsets),
              });
              variableDependencies[decl.name] = rhsRefs;
              if (rhsTaint.length > 0) {
                tainted.set(decl.name, new Set(rhsTaint));
              }
            }
          }
        } else if (node.nodeType === 'MemberAccess') {
          if (node.expression?.name === 'tx' && node.memberName === 'origin') {
            usesTxOrigin = true;
          }
        } else if (node.nodeType === 'Identifier') {
          if (
            (node.referencedDeclaration !== null &&
              node.referencedDeclaration !== undefined &&
              stateVarIds.has(node.referencedDeclaration)) ||
            (node.name && stateVarNames.has(node.name))
          ) {
            if (node.name) stateReadsSet.add(node.name);
          }
        } else if (node.nodeType === 'Assignment') {
          const root = extractRootIdentifier(node.leftHandSide);
          const rhsRefs = collectReferencedNames(node.rightHandSide);
          const rhsTaint = getTaintSources(node.rightHandSide);

          if (root.name) {
            variableDependencies[root.name] = Array.from(
              new Set([...(variableDependencies[root.name] ?? []), ...rhsRefs]),
            );
            if (rhsTaint.length > 0) {
              const existing = tainted.get(root.name) ?? new Set<string>();
              for (const t of rhsTaint) existing.add(t);
              tainted.set(root.name, existing);
            }
          }

          const stateVar =
            (root.id !== null ? stateVarById.get(root.id) : undefined) ??
            (root.id === null && root.name ? stateVarByName.get(root.name) : undefined);

          if (stateVar) {
            stateModifications.push({
              stateVarId: stateVar.id,
              stateVarName: stateVar.name,
              operator: node.operator ?? '=',
              isSensitive: stateVar.isSensitive,
              taintSources: rhsTaint,
              location: loc,
            });
            for (const t of rhsTaint) {
              externalInputFlows.push({
                source: t,
                sinkKind: 'state_write',
                sinkName: stateVar.name,
                line: loc.line,
              });
            }
          }
        } else if (
          node.nodeType === 'UnaryOperation' &&
          (node.operator === '++' || node.operator === '--' || node.operator === 'delete')
        ) {
          const root = extractRootIdentifier(node.subExpression);
          const stateVar =
            (root.id !== null ? stateVarById.get(root.id) : undefined) ??
            (root.id === null && root.name ? stateVarByName.get(root.name) : undefined);
          if (stateVar) {
            stateModifications.push({
              stateVarId: stateVar.id,
              stateVarName: stateVar.name,
              operator: node.operator,
              isSensitive: stateVar.isSensitive,
              taintSources: [],
              location: loc,
            });
          }
        } else if (node.nodeType === 'FunctionCall') {
          const cls = classifyCallNode(node);

          // Inline sender guard detection: require(msg.sender == ...) or _checkOwner() / _checkRole()
          if (cls.kind === 'builtin' && cls.memberName === 'require') {
            const condRefs = collectReferencedNames(node.arguments[0] ?? null);
            if (condRefs.includes('msg.sender')) {
              guards.add('inline:require(msg.sender)');
            }
          }
          if (
            cls.kind === 'internal' &&
            /^(_checkOwner|_checkRole|_onlyOwner|requireOwner|assertOwner)$/i.test(cls.memberName)
          ) {
            guards.add(`call:${cls.memberName}`);
          }

          if (cls.kind === 'builtin' && (cls.memberName === 'selfdestruct' || cls.memberName === 'suicide')) {
            const argTaint = getTaintSources(node.arguments[0] ?? null);
            selfdestructCalls.push({
              targetTainted: argTaint.length > 0,
              location: loc,
            });
            for (const t of argTaint) {
              externalInputFlows.push({
                source: t,
                sinkKind: 'selfdestruct_target',
                sinkName: cls.memberName,
                line: loc.line,
              });
            }
          } else if (
            cls.kind === 'call' ||
            cls.kind === 'delegatecall' ||
            cls.kind === 'staticcall' ||
            cls.kind === 'send' ||
            cls.kind === 'transfer' ||
            cls.kind === 'high_level_external'
          ) {
            const targetTaint = getTaintSources(cls.targetExpr);
            const targetText = describeExpression(cls.targetExpr);
            externalCalls.push({
              callKind: cls.kind,
              targetExpression: targetText,
              memberName: cls.memberName,
              isReturnCaptured: capturedCallIds.has(node) || cls.kind === 'transfer',
              isTargetTainted: targetTaint.length > 0,
              taintSources: targetTaint,
              location: loc,
            });
            for (const t of targetTaint) {
              externalInputFlows.push({
                source: t,
                sinkKind: cls.kind === 'delegatecall' ? 'delegatecall_target' : 'external_call_target',
                sinkName: `${targetText}.${cls.memberName}`,
                line: loc.line,
              });
            }
          } else if (cls.kind === 'internal' && cls.memberName) {
            internalCalls.push({
              calleeId: node.expression?.referencedDeclaration ?? null,
              calleeName: cls.memberName,
              location: loc,
            });
          }
        }
      });

      const cfg = buildFunctionCfg(
        fnName,
        fn.body,
        ctx.file,
        ctx.lineOffsets,
        stateVarIds,
        stateVarNames,
      );

      ctx.info.functions.push({
        id: fn.id,
        name: fnName,
        contractName: ctx.info.name,
        sourceFile: ctx.file,
        kind: fn.kind ?? 'function',
        visibility: fn.visibility ?? 'public',
        stateMutability: fn.stateMutability ?? 'nonpayable',
        modifiers: modifierNames,
        parameters,
        localVariables,
        externalCalls,
        internalCalls,
        selfdestructCalls,
        stateReads: Array.from(stateReadsSet),
        stateModifications,
        accessControl: {
          hasAccessControl: guards.size > 0,
          guards: Array.from(guards),
          usesTxOrigin,
          hasNonReentrant,
          hasInitializerGuard,
        },
        cfg,
        dataFlow: {
          functionName: fnName,
          taintedVariables: Array.from(tainted.keys()),
          variableDependencies,
          externalInputFlows,
        },
        location: computeSourceLocation(fn.src, ctx.file, ctx.lineOffsets),
      });
    }
  }

  // Pass 3: Wire Call Graph edges across all contracts & compute State Dependencies
  const stateDepMap = new Map<
    string,
    {
      contractName: string;
      stateVariable: string;
      isSensitive: boolean;
      readBy: Set<string>;
      writtenBy: Set<string>;
      taintedByInputs: Set<string>;
    }
  >();

  for (const c of contracts) {
    for (const sv of c.stateVariables) {
      stateDepMap.set(`${c.name}.${sv.name}`, {
        contractName: c.name,
        stateVariable: sv.name,
        isSensitive: sv.isSensitive,
        readBy: new Set(),
        writtenBy: new Set(),
        taintedByInputs: new Set(),
      });
    }
  }

  for (const c of contracts) {
    for (const fn of c.functions) {
      const fromKey = `${c.name}.${fn.name}`;
      for (const ic of fn.internalCalls) {
        const targetKey =
          (ic.calleeId !== null ? fnKeyById.get(ic.calleeId) : undefined) ??
          fnKeyByContractAndName.get(`${c.name}.${ic.calleeName}`) ??
          `${c.name}.${ic.calleeName}`;
        callGraphEdges.push({
          from: fromKey,
          to: targetKey,
          line: ic.location.line,
        });
      }

      for (const svName of fn.stateReads) {
        const dep = stateDepMap.get(`${c.name}.${svName}`);
        if (dep) dep.readBy.add(fromKey);
      }
      for (const sm of fn.stateModifications) {
        const dep = stateDepMap.get(`${c.name}.${sm.stateVarName}`);
        if (dep) {
          dep.writtenBy.add(fromKey);
          for (const t of sm.taintSources) dep.taintedByInputs.add(t);
        }
      }
    }
  }

  const stateDependencies: StateDependencyEntry[] = Array.from(stateDepMap.values()).map((d) => ({
    contractName: d.contractName,
    stateVariable: d.stateVariable,
    isSensitive: d.isSensitive,
    readBy: Array.from(d.readBy),
    writtenBy: Array.from(d.writtenBy),
    taintedByInputs: Array.from(d.taintedByInputs),
  }));

  return {
    contracts,
    callGraph: {
      nodes: callGraphNodes,
      edges: callGraphEdges,
    },
    stateDependencies,
    warnings,
    normalizedNodeCount: counter.count,
  };
}
