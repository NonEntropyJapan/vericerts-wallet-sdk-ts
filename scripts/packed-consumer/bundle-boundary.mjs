import assert from 'node:assert/strict';
import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { containedFile, inside } from './containment.mjs';

export const HEAVY_PACKAGES = ['ethers', 'permissionless', 'viem'];
const heavyName = HEAVY_PACKAGES.join('|');

// `import … from "x"`, `import "x"`, `import("x")`, `export … from "x"` and `require("x")`.
const SPECIFIER =
  /(?:\b(?:from|import)\s*\(?\s*|\b(?:__)?require\(\s*)(["'])((?:@[a-z0-9._-]+\/)?[^"'\s]+)\1/g;
// Bun keeps a `// node_modules/<package>/…` comment above every bundled input. The tarball has no
// metafile, so these comments are the only evidence of bundled third-party code.
const BUNDLED = new RegExp(`^// (?:\\.\\./)*node_modules/(${heavyName})/`, 'gm');

function packageName(specifier) {
  return specifier.startsWith('@')
    ? specifier.split('/').slice(0, 2).join('/')
    : specifier.split('/')[0];
}

/**
 * パッケージ内の入口から、import / require でたどれるファイルを集め、bundle 済み・import 済みの
 * ethers / viem / permissionless を返す。入口や到達先のファイルが無ければ失敗させる（fail-closed）。
 */
export function heavyPackagesReachableFrom(sdkRoot, entry) {
  const root = realpathSync(sdkRoot);
  const reachable = new Set();
  const heavy = new Set();
  const pending = [containedFile(root, join(root, entry))];
  while (pending.length > 0) {
    const file = pending.pop();
    if (reachable.has(file)) continue;
    reachable.add(file);
    const source = readFileSync(file, 'utf8');
    for (const match of source.matchAll(BUNDLED)) heavy.add(match[1]);
    for (const [, , specifier] of source.matchAll(SPECIFIER)) {
      if (/^\.\.?\//.test(specifier)) {
        const target = resolve(dirname(file), specifier);
        assert.ok(inside(root, target), `${entry}: ${specifier} leaves the SDK package`);
        assert.ok(existsSync(target), `${entry}: ${file} imports missing ${specifier}`);
        pending.push(containedFile(root, target));
      } else if (HEAVY_PACKAGES.includes(packageName(specifier))) {
        heavy.add(packageName(specifier));
      }
    }
  }
  assert.ok(reachable.size > 0, `${entry}: no reachable files`);
  return { reachable: reachable.size, heavy: [...heavy].sort() };
}

function exportTarget(pkg, subpath, condition) {
  const target = pkg.exports?.[subpath]?.[condition];
  assert.equal(typeof target, 'string', `exports["${subpath}"].${condition} is missing`);
  assert.ok(target.startsWith('./'), `exports["${subpath}"].${condition} is not package-relative`);
  return target;
}

/**
 * 実 tarball の配布物で、軽い入口（`./aa`・`./bitstring-status-list`・`./status-list`。いずれも ESM と CJS）から
 * ethers / viem / permissionless に到達しないこと、メインの入口（`.`）は 3 つとも検出されること（検査が機能している
 * ことの対照）を確かめる。CJS のこの 3 つは `_shared.cjs` を経由しない専用出力。
 */
export function checkBundleBoundary(sdkRoot, pkg) {
  const light = [
    ['esm', 'import', './aa'],
    ['cjs', 'require', './aa'],
    ['esm', 'import', './bitstring-status-list'],
    ['cjs', 'require', './bitstring-status-list'],
    ['esm', 'import', './status-list'],
    ['cjs', 'require', './status-list'],
  ];
  const checked = [];
  for (const [format, condition, subpath] of light) {
    const { reachable, heavy } = heavyPackagesReachableFrom(
      sdkRoot,
      exportTarget(pkg, subpath, condition),
    );
    assert.deepEqual(
      heavy,
      [],
      `packed ${format} ${subpath} reaches ${heavy.join(' / ')} (${reachable} files)`,
    );
    checked.push(`${format} ${subpath}`);
  }
  for (const [format, condition] of [
    ['esm', 'import'],
    ['cjs', 'require'],
  ]) {
    const { heavy } = heavyPackagesReachableFrom(sdkRoot, exportTarget(pkg, '.', condition));
    assert.deepEqual(
      heavy,
      HEAVY_PACKAGES,
      `packed ${format} main entry did not reveal ethers / permissionless / viem (the check is not working)`,
    );
  }
  return checked;
}
