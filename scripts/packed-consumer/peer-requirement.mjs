import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';

/**
 * 実 tarball の `package.json` が宣言する peer 依存を `name@range` で返す。optional peer は npm が自動で入れないので、
 * 利用側が必要とする entry（ESM の `.`・`./identity`・`./asset` が読む ethers など）を使う consumer が入れる。
 */
export function peerRequirement(tarball, name) {
  const result = spawnSync('tar', ['-xzOf', tarball, 'package/package.json'], {
    encoding: 'utf8',
    maxBuffer: 8 * 1024 * 1024,
  });
  assert.equal(result.status, 0, `Cannot read package.json from ${tarball}`);
  const range = JSON.parse(result.stdout).peerDependencies?.[name];
  assert.equal(typeof range, 'string', `${name} is not a peer dependency of ${tarball}`);
  return `${name}@${range}`;
}
