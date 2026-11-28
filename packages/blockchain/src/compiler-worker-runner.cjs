'use strict';

const fs = require('node:fs');
const path = require('node:path');
const solcWrapper = require('solc/wrapper');

function resolveSafeOpenZeppelinImport(importPath) {
  if (!importPath.startsWith('@openzeppelin/contracts/')) {
    return {
      error: `Import '${importPath}' is not allowed; only @openzeppelin/contracts/* or local additionalSources are permitted`,
    };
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

process.on('message', (msg) => {
  try {
    const {
      useBundledSolc,
      binaryPath,
      standardInputJson,
      additionalSources = {},
    } = msg || {};

    let activeCompiler;
    if (useBundledSolc) {
      activeCompiler = require('solc');
    } else {
      if (typeof binaryPath !== 'string' || !binaryPath || !fs.existsSync(binaryPath)) {
        throw new Error(`Compiler binary not found at '${binaryPath}'`);
      }
      const soljson = require(binaryPath);
      activeCompiler = solcWrapper(soljson);
    }

    const importCallback = (importPath) => {
      const cleanImport = importPath.replace(/^\.\//, '');
      if (Object.prototype.hasOwnProperty.call(additionalSources, cleanImport)) {
        return { contents: additionalSources[cleanImport] };
      }
      return resolveSafeOpenZeppelinImport(importPath);
    };

    const rawOutput = activeCompiler.compile(standardInputJson, {
      import: importCallback,
    });
    const versionString =
      typeof activeCompiler.version === 'function' ? activeCompiler.version() : '';

    if (typeof process.send === 'function') {
      process.send({ ok: true, rawOutput, versionString }, () => process.exit(0));
    } else {
      process.exit(0);
    }
  } catch (err) {
    if (typeof process.send === 'function') {
      process.send(
        {
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        },
        () => process.exit(1),
      );
    } else {
      process.exit(1);
    }
  }
});
