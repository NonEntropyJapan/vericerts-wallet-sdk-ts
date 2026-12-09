/**
 * EOA（legacy Tx）送金の `gasLimit` / `gasPrice` の上限検査。
 *
 * `EvmCallSource.fetchTxParams` の戻り値は信頼境界外の RPC 由来で、そのまま署名すると侵害 RPC が
 * `eth_gasPrice` に極端に高い値（例: 50,000 gwei）を返すだけで、トークン 1 unit の送金に最大手数料 5 ETH の
 * 有効な署名済み Tx を作らせ、残高をガス代名目で抜き取れる。UserOperation 経路の
 * （`aa/gas-limits.ts`）と同じ方針で、署名前に絶対上限と総手数料上限で fail-closed に拒否する。
 *
 * - `gasLimit` は {@link MAX_TX_GAS_LIMIT}（既定）。UserOperation の `callGasLimit` 上限（`aa/gas-limits.ts` の
 *   `MAX_CALL_GAS_LIMIT`）と同じ値を共有する（asset は Foundation のため、定義は asset 側に置き aa が参照する）。
 *   gas 単位が桁違いに大きいチェーン（Filecoin FEVM、chainId 314）だけ {@link MAX_TX_GAS_LIMIT_BY_CHAIN} で上限を上げる。
 *   この表は EOA 送金（本ファイル）だけが読む。UserOperation の上限は変えない。
 * - `gasPrice` は絶対上限 {@link MAX_GAS_PRICE_WEI}。
 * - `gasLimit × gasPrice` は {@link DEFAULT_MAX_TX_FEE_WEI}（呼び出し側の `maxTotalCostWei` で上書き）以内。
 *
 * 拒否は code `1021`（`CHAIN_SUBMIT_FAILED`）。値は例外に含めず、`context.phase` と対象フィールドのみ載せる。
 */

import { ErrorCodes, VericertsError } from '../errors.js';

/** 1 Tx の `gasLimit` の絶対上限（gas）。Bundler 実装の既定 callGas 上限（10M）に揃える。 */
export const MAX_TX_GAS_LIMIT = 10_000_000n;

/**
 * チェーン別の `gasLimit` 上限（gas）。表に無いチェーンは {@link MAX_TX_GAS_LIMIT}。
 *
 * - 314（Filecoin FEVM）: 100M。gas 単位が Ethereum より桁違いに大きく、ネイティブ送金 約 1.66M・ERC-20 `transfer` 約 4.5M
 *   （Calibration 実測）と 10M に近い。Calibration（314159）など 314 以外の Filecoin 系チェーンは含めない。
 *
 * `Map` で引くので `Object.prototype` の汚染で上限は変わらない。
 */
export const MAX_TX_GAS_LIMIT_BY_CHAIN: ReadonlyMap<number, bigint> = new Map([
  [314, 100_000_000n],
]);

/**
 * `chainId` の `gasLimit` 絶対上限を返す。
 *
 * `chainId` が数値でない・安全な整数でないときは {@link MAX_TX_GAS_LIMIT} に倒す（上限を広げる方向へ倒さない）。
 */
export function maxTxGasLimitFor(chainId: unknown): bigint {
  if (typeof chainId !== 'number' || !Number.isSafeInteger(chainId)) {
    return MAX_TX_GAS_LIMIT;
  }
  return MAX_TX_GAS_LIMIT_BY_CHAIN.get(chainId) ?? MAX_TX_GAS_LIMIT;
}

/** `gasPrice` の絶対上限（wei）= 2,000 gwei。過去の最大級の混雑時でも通常 Tx はこの内側に収まる。 */
export const MAX_GAS_PRICE_WEI = 2_000n * 1_000_000_000n;

/** 総手数料（`gasLimit × gasPrice`）の既定上限（wei）= 1 ネイティブトークン。 */
export const DEFAULT_MAX_TX_FEE_WEI = 1_000_000_000_000_000_000n;

function reject(phase: string, field?: string): VericertsError {
  return new VericertsError(ErrorCodes.CHAIN_SUBMIT_FAILED, {
    context: field === undefined ? { phase } : { phase, field },
  });
}

/**
 * 手数料予算（`maxTotalCostWei`）が「非負の bigint」であることを保証する。
 *
 * `NaN` / `Infinity` / 文字列 / オブジェクトは `gasLimit * gasPrice > maxTotalCostWei` を常に偽にして
 * 上限を黙って無効化する（`bigint` と非 `bigint` の比較は例外にならず偽になる）ため、型で拒否する。
 * 負値は全 Tx を拒否する設定として無意味（設定ミス）なので同様に拒否する。
 *
 * @throws bigint でない・負値の場合（VericertsError、code `1021`）。値は含めない。
 */
export function assertValidFeeBudget(maxTotalCostWei: unknown): asserts maxTotalCostWei is bigint {
  if (typeof maxTotalCostWei !== 'bigint' || maxTotalCostWei < 0n) {
    throw reject('gas_budget_invalid');
  }
}

/**
 * Tx の `gasLimit` / `gasPrice` と総手数料が上限以内であることを保証する。
 *
 * `tx` は RPC 由来（信頼境界外）なので `gasLimit` / `gasPrice` の型も検査する。`bigint` 以外
 * （`NaN` / 数値 / 文字列）は比較が常に偽になり絶対上限・総額上限をすり抜けるため拒否する。
 *
 * @param tx 検査対象（`gasLimit` / `gasPrice`）。
 * @param chainId Tx のチェーン ID。`gasLimit` の絶対上限をチェーン別に決める（{@link maxTxGasLimitFor}）。数値でない・
 *        安全な整数でない値は {@link MAX_TX_GAS_LIMIT} で検査する。呼び出し側は `tx.chainId` を own 限定で読むこと。
 * @param maxTotalCostWei 総手数料の上限（wei）。**`undefined`（省略）のときだけ**
 *        {@link DEFAULT_MAX_TX_FEE_WEI}。呼び出し側は `Object.prototype` を鎖読みせず own 限定で読むこと。
 * @throws 型不正・負値・絶対上限超過・総手数料超過の場合（VericertsError、code `1021`）。値は含めない。
 */
export function assertTxFeeWithinLimits(
  tx: { readonly gasLimit: bigint; readonly gasPrice: bigint },
  chainId: unknown,
  maxTotalCostWei: unknown = DEFAULT_MAX_TX_FEE_WEI,
): void {
  assertValidFeeBudget(maxTotalCostWei);
  if (
    typeof tx.gasLimit !== 'bigint' ||
    tx.gasLimit < 0n ||
    tx.gasLimit > maxTxGasLimitFor(chainId)
  ) {
    throw reject('gas_limit_exceeded', 'gasLimit');
  }
  if (typeof tx.gasPrice !== 'bigint' || tx.gasPrice < 0n || tx.gasPrice > MAX_GAS_PRICE_WEI) {
    throw reject('gas_limit_exceeded', 'gasPrice');
  }
  if (tx.gasLimit * tx.gasPrice > maxTotalCostWei) {
    throw reject('gas_cost_exceeded');
  }
}
