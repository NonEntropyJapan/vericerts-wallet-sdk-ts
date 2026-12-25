import { afterAll, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { checkBundleBoundary, heavyPackagesReachableFrom } from './bundle-boundary.mjs';

const root = mkdtempSync(join(tmpdir(), 'sdk-bundle-boundary-'));
afterAll(() => rmSync(root, { recursive: true, force: true }));

function write(name, source) {
  const file = join(root, name);
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, source);
}

const manifest = {
  exports: {
    '.': { import: './dist/index.js', require: './dist/index.cjs' },
    './aa': { import: './dist/exports/aa.js', require: './dist/exports/aa.cjs' },
    './bitstring-status-list': {
      import: './dist/exports/bitstring-status-list.js',
      require: './dist/exports/bitstring-status-list.cjs',
    },
    './status-list': {
      import: './dist/exports/status-list.js',
      require: './dist/exports/status-list.cjs',
    },
  },
};

function layout({ aa = 'export const aa = 1;', aaCjs = 'exports.aa = 1;' } = {}) {
  write('dist/exports/aa.js', aa);
  write('dist/exports/aa.cjs', aaCjs);
  write('dist/exports/bitstring-status-list.js', 'export const list = 1;');
  write('dist/exports/bitstring-status-list.cjs', 'exports.list = 1;');
  write('dist/exports/status-list.js', 'export const status = 1;');
  write('dist/exports/status-list.cjs', 'exports.status = 1;');
  // The main entry shows all three: ethers as an import, permissionless as a require, viem as bundled code.
  write('dist/chunk.js', '// node_modules/viem/_esm/index.js\nexport const v = 1;');
  write(
    'dist/index.cjs',
    'require("ethers");\nrequire("permissionless/accounts");\nrequire("./chunk.js");',
  );
  write('dist/index.js', 'import "ethers";\nimport "permissionless";\nimport "./chunk.js";');
}

test('light entries pass and the main entry reveals all three heavy packages', () => {
  layout();
  expect(checkBundleBoundary(root, manifest)).toEqual([
    'esm ./aa',
    'cjs ./aa',
    'esm ./bitstring-status-list',
    'cjs ./bitstring-status-list',
    'esm ./status-list',
    'cjs ./status-list',
  ]);
});

test('a heavy import fails the ./status-list entry in either format', () => {
  for (const [file, source] of [
    ['dist/exports/status-list.js', 'import { Interface } from "ethers";'],
    ['dist/exports/status-list.cjs', 'const v = require("viem");'],
  ]) {
    layout();
    write(file, source);
    expect(() => checkBundleBoundary(root, manifest)).toThrow('./status-list reaches');
  }
});

test('a bare import of ethers, a subpath import and a bundled viem input each fail the light entry', () => {
  for (const [source, heavy] of [
    ['import { Interface } from "ethers";', 'ethers'],
    ['export { x } from "viem/accounts";', 'viem'],
    ['const p = await import("permissionless");', 'permissionless'],
    ['const v = __require("viem");', 'viem'],
    ['// node_modules/viem/_esm/utils.js\nexport const u = 1;', 'viem'],
  ]) {
    layout({ aa: source });
    expect(() => checkBundleBoundary(root, manifest)).toThrow(heavy);
  }
});

test('a require of a heavy package or a bundled input fails the CJS ./aa entry', () => {
  for (const [source, heavy] of [
    ['const e = require("ethers");', 'ethers'],
    ['const v = __require("viem/accounts");', 'viem'],
    ['require("./shared.cjs");', 'permissionless'],
  ]) {
    layout({ aaCjs: source });
    write(
      'dist/exports/shared.cjs',
      '// node_modules/permissionless/_esm/index.js\nexports.x = 1;',
    );
    expect(() => checkBundleBoundary(root, manifest)).toThrow(heavy);
  }
});

test('a heavy import in a relative chunk is found by following the import graph', () => {
  layout({ aa: 'import "./deep.js";' });
  write('dist/exports/deep.js', 'import "./deeper.js";');
  write('dist/exports/deeper.js', 'import { getBytes } from "ethers";');
  expect(heavyPackagesReachableFrom(root, 'dist/exports/aa.js').heavy).toEqual(['ethers']);
});

test('fails closed on a missing entry, a missing chunk or a main entry without heavy packages', () => {
  layout({ aa: 'import "./gone.js";' });
  expect(() => checkBundleBoundary(root, manifest)).toThrow('missing');
  layout();
  expect(() =>
    checkBundleBoundary(root, {
      exports: { ...manifest.exports, './aa': { import: './dist/exports/absent.js' } },
    }),
  ).toThrow();
  layout();
  write('dist/index.js', 'export const main = 1;');
  expect(() => checkBundleBoundary(root, manifest)).toThrow('the check is not working');
});
