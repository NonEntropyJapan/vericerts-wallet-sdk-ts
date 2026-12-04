/**
 * 第三者ライブラリ（viem / permissionless）が内部で継承読みするキーの `Object.prototype` 汚染を検知する。
 *
 * それらのキーは SDK の外で読まれるため own 限定（第 1 の手法）にできない。プロセス共有の状態を
 * 書き換える一時退避（第 2 の手法）も採らず、汚染を検知したらライブラリを呼ばずに拒否する。
 */

import { ErrorCodes, VericertsError } from '../errors.js';

/**
 * `keys` のうち `Object.prototype` 自身が own に持っているキーを探す。
 *
 * データでもアクセサでも、値が undefined でも汚染とみなす。`Object.hasOwn` で判定し、汚染された
 * getter は起動しない。
 *
 * @param keys ライブラリが継承読みするキー。
 * @returns 検知したキー。なければ undefined。
 */
export function findPollutedObjectPrototypeKey(keys: readonly string[]): string | undefined {
  // for...of を途中で抜けると iterator の終了処理が汚染された `return` を呼ぶため、iterator を使わない find で探す。
  return keys.find((candidate) => Object.hasOwn(Object.prototype, candidate));
}

/**
 * 汚染を検知したときの拒否エラーを作る。
 *
 * @param key 汚染されたキー。
 * @returns VericertsError（code `1021`、context の phase は `object_prototype_polluted`、key は汚染されたキー）。
 */
export function objectPrototypePollutedError(key: string): VericertsError {
  return new VericertsError(ErrorCodes.CHAIN_SUBMIT_FAILED, {
    context: { phase: 'object_prototype_polluted', key },
  });
}

/**
 * `keys` のいずれかを `Object.prototype` 自身が own に持っていたら拒否する。
 *
 * @param keys ライブラリが継承読みするキー。
 * @throws 汚染を検知した場合（VericertsError、code `1021`、context の phase は `object_prototype_polluted`、
 *   key は汚染されたキー）。
 */
export function assertNoObjectPrototypePollution(keys: readonly string[]): void {
  const key = findPollutedObjectPrototypeKey(keys);
  if (key !== undefined) throw objectPrototypePollutedError(key);
}
