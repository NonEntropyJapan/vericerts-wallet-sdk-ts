/**
 * ERC-4337 Bundler との JSON-RPC 通信。
 *
 * `BundlerRpc` seam を介してのみネットワークに触れる（asset の EvmCallSource と同方針）。既定実装は
 * fetch-adapter.ts の `createFetchBundlerRpc` が fetch で提供し、テストは fake な `BundlerRpc` を注入して
 * 実 RPC 非依存で検証できる。UserOperation の hex シリアライズ（bigint → hex / factory・paymaster の
 * unpacked 送信）と結果の正規化を本モジュールが担う。
 *
 * セキュリティ上の注意:
 * - Bundler URL・UserOp フィールド・エラー本文を例外 message / context / cause に伝播させない。
 *   トランスポート / レスポンス形状失敗は VericertsError（code `1021`、retriable）、
 *   Bundler が返す JSON-RPC error（UserOp 拒否）は code `7002` BUNDLER_REJECTED に正規化する（fetch-adapter.ts）。
 */

import { deepHexlify } from 'permissionless/utils';
import { ErrorCodes, VericertsError } from '../errors.js';
import { MetricNames, type Metrics } from '../observability/metrics.js';
import { safeEmit } from '../observability/safe-emit.js';
import { ownProperty } from '../prototype-safety/own-property.js';
import { assertGasWithinLimits } from './gas-limits.js';
import { fromHex } from './hex.js';
import { assertNoObjectPrototypePollution } from './object-prototype-pollution.js';
import {
  ENTRY_POINT_V07_ADDRESS,
  type Hex,
  type UserOperationGasEstimate,
  type UserOperationReceipt,
  type UserOperationV07,
} from './types.js';

/** Bundler の標準メソッド名（ERC-4337）。 */
const METHOD_SEND = 'eth_sendUserOperation';
const METHOD_ESTIMATE = 'eth_estimateUserOperationGas';
const METHOD_RECEIPT = 'eth_getUserOperationReceipt';
const METHOD_SUPPORTED = 'eth_supportedEntryPoints';

/**
 * Bundler JSON-RPC アクセスの seam。bundler.ts はこのインターフェース経由でのみネットワークに触れる。
 * 既定実装は fetch-adapter.ts の `createFetchBundlerRpc`。
 */
export interface BundlerRpc {
  /**
   * JSON-RPC メソッドを呼び、`result` を返す。Bundler が JSON-RPC error を返した場合（UserOp 拒否）は
   * VericertsError（code `7002` BUNDLER_REJECTED）、トランスポート / レスポンス形状失敗は code `1021` に
   * 正規化して throw する。
   *
   * @param method メソッド名。
   * @param params 位置パラメータ配列。
   * @returns `result`（呼び出し側が型を解釈する）。応答の必須フィールドは自身のプロパティとして持つこと
   *   （プロトタイプ側・継承値は読まず、欠けていれば呼び出し側が 1021 で拒否する）。
   */
  request(method: string, params: readonly unknown[]): Promise<unknown>;
}

/**
 * permissionless の `deepHexlify` と、それが呼ぶ viem の `toHex` / `numberToHex` が継承読みするキー
 * （permissionless 0.2.x / viem 2.54.2 で計測）。
 *
 * - `_isBigNumber`: `deepHexlify` の `obj._isBigNumber != null`。汚染すると UserOperation 全体が `"0x"` になる。
 * - `size` / `signed`: `numberToHex(value, opts)`。`size` の汚染は全数値を 0 埋めするか例外にする。
 *
 * `signed` は計測した版では送信値を変えないが、版によって効きうるため含める。`size` が無ければ `pad` は
 * 呼ばれないため `dir` は含めない。permissionless / viem を上げたら継承読みされるキーを測り直すこと。
 */
const DEEP_HEXLIFY_OPTION_KEYS: readonly string[] = ['_isBigNumber', 'signed', 'size'];

/**
 * `Object.prototype` の `key` が、`{}` への `obj[key] = value` を own プロパティの作成にしないか
 * （setter / getter のみのアクセサ、または書き込み不可のデータ）を返す。`deepHexlify` は結果を
 * `set[key] = …` で組み立てるため、これらがあるとフィールドが黙って消えるか TypeError になる。
 * 書き込み可能なデータの汚染は代入で own に上書きされ、送信値を変えないので対象にしない。
 */
function blocksAssignment(key: string): boolean {
  const descriptor = Object.getOwnPropertyDescriptor(Object.prototype, key);
  if (descriptor === undefined) {
    return false;
  }
  // 記述子は通常のオブジェクトなので、アクセサ（own に `writable` が無い）では `writable` が
  // `Object.prototype` から継承される。own の `true` だけを「代入を妨げない」と見なす。
  return !(Object.hasOwn(descriptor, 'writable') && descriptor.writable === true);
}

/**
 * UserOperationV07 を Bundler JSON-RPC の unpacked v0.7 表現へ変換する。
 *
 * permissionless.js（v0.2.x）の `deepHexlify` で全 bigint フィールドを hex 化し、`undefined` の
 * factory / paymaster フィールドは自動的に省略される（permissionless.js が Bundler 送信で用いるのと
 * 同一の正規化。主要 Bundler の unpacked v0.7 スキーマに準拠）。paymaster を使う場合は付随 gas を
 * 0n 既定で補完してから hexlify する。
 *
 * `deepHexlify` が継承読みするキー（`DEEP_HEXLIFY_OPTION_KEYS`）の汚染と、結果オブジェクトへ代入する
 * フィールド名の代入を妨げる汚染（アクセサ・書き込み不可。`blocksAssignment`）を検知したら、
 * 壊れた送信値を作らずに拒否する。
 *
 * @throws それらのキーで `Object.prototype` が汚染されている場合（VericertsError、
 *   code `1021`、context の phase は `object_prototype_polluted`、key は汚染されたキー）。
 */
export function toRpcUserOperation(userOp: UserOperationV07): Record<string, string> {
  // 任意フィールドは own 限定で読む（`Object.prototype` 汚染値を送信表現へ載せない）。
  const normalized =
    ownProperty<Hex>(userOp, 'paymaster') !== undefined
      ? {
          ...userOp,
          paymasterVerificationGasLimit:
            ownProperty<bigint>(userOp, 'paymasterVerificationGasLimit') ?? 0n,
          paymasterPostOpGasLimit: ownProperty<bigint>(userOp, 'paymasterPostOpGasLimit') ?? 0n,
          paymasterData: ownProperty<Hex>(userOp, 'paymasterData') ?? '0x',
        }
      : { ...userOp };
  // 検知は写しの後、deepHexlify の直前に置く（写しが起動する userOp の getter が汚染を足しても捕まえる）。
  assertNoObjectPrototypePollution([
    ...DEEP_HEXLIFY_OPTION_KEYS,
    ...Object.keys(normalized).filter(blocksAssignment),
  ]);
  return deepHexlify(normalized) as Record<string, string>;
}

/**
 * UserOperation を Bundler に送信し、UserOpHash を返す（eth_sendUserOperation）。
 *
 * `metrics` は任意（`vericerts_bundler_userop_total`、labels: `result`）。
 * 本モジュールは Wallet ファサードへ配線されていない独立した seam のため、注入元を強制せず
 * 未指定時は記録しない（`did.resolve` 等の必須注入とは異なり、呼び出し側は本 SDK 外の可能性がある）。
 *
 * @param rpc Bundler RPC seam。
 * @param userOp 署名済み UserOperation。
 * @param metrics 注入する場合のメトリクス出力先（省略可）。
 * @returns UserOpHash（`0x` プレフィックス付き hex）。
 * @throws 送信前に `Object.prototype` の汚染を検知した場合（VericertsError、code `1021`、context
 *         `phase: 'object_prototype_polluted'`）、RPC / トランスポート失敗・戻り値不正の場合
 *         （VericertsError、code `1021`）。
 */
export async function sendUserOperation(
  rpc: BundlerRpc,
  userOp: UserOperationV07,
  metrics?: Metrics,
): Promise<Hex> {
  const countResult = (result: 'success' | 'failure'): void =>
    // 送信結果を優先する。メトリクス sink の失敗で成功を reject に変えず、失敗カウンタの二重計上もしない。
    safeEmit(() => metrics?.counter(MetricNames.BUNDLER_USEROP_TOTAL, { result }).inc());
  let result: unknown;
  try {
    result = await rpc.request(METHOD_SEND, [toRpcUserOperation(userOp), ENTRY_POINT_V07_ADDRESS]);
    if (typeof result !== 'string' || !result.startsWith('0x')) {
      throw new VericertsError(ErrorCodes.CHAIN_SUBMIT_FAILED);
    }
  } catch (error) {
    countResult('failure');
    throw error;
  }
  countResult('success');
  return result as Hex;
}

/**
 * UserOperation のガスを見積もる（eth_estimateUserOperationGas）。
 *
 * @param rpc Bundler RPC seam。
 * @param userOp 見積もり対象（署名は EMPTY_SIGNATURE でよい）。
 * @returns preVerificationGas / verificationGasLimit / callGasLimit（Paymaster 分は任意。応答が自身に持つときだけ載り、継承値は読まない）。
 * @throws 送信前に `Object.prototype` の汚染を検知した場合（VericertsError、code `1021`、context
 *         `phase: 'object_prototype_polluted'`）、RPC / トランスポート失敗・戻り値不正・必須フィールド
 *         （`preVerificationGas` / `verificationGasLimit` / `callGasLimit`）が自身のプロパティとして無い
 *         場合（VericertsError、code `1021`）。
 */
export async function estimateUserOperationGas(
  rpc: BundlerRpc,
  userOp: UserOperationV07,
): Promise<UserOperationGasEstimate> {
  const result = await rpc.request(METHOD_ESTIMATE, [
    toRpcUserOperation(userOp),
    ENTRY_POINT_V07_ADDRESS,
  ]);
  if (result === null || typeof result !== 'object') {
    throw new VericertsError(ErrorCodes.CHAIN_SUBMIT_FAILED);
  }
  const r = result as Record<string, unknown>;
  // 必須フィールドは own 限定で読む。欠落（`undefined`）は `fromHex` が 1021 で拒否する。
  // 任意のガス値も own だけを読む。継承読みすると、返さなかった応答にも汚染値が生える。
  const verificationGas = ownProperty<unknown>(r, 'paymasterVerificationGasLimit');
  const postOpGas = ownProperty<unknown>(r, 'paymasterPostOpGasLimit');
  const estimate: UserOperationGasEstimate = {
    preVerificationGas: fromHex(ownProperty(r, 'preVerificationGas')),
    verificationGasLimit: fromHex(ownProperty(r, 'verificationGasLimit')),
    callGasLimit: fromHex(ownProperty(r, 'callGasLimit')),
    ...(verificationGas !== undefined
      ? { paymasterVerificationGasLimit: fromHex(verificationGas) }
      : {}),
    ...(postOpGas !== undefined ? { paymasterPostOpGasLimit: fromHex(postOpGas) } : {}),
  };
  // Bundler 応答は信頼できない外部入力。巨大なガス値に署名するとアカウント資金をガス代名目で
  // 抜かれるため、呼び出し側へ返す前に絶対上限で弾く。
  assertGasWithinLimits(estimate);
  return estimate;
}

/**
 * UserOperation のレシートを取得する（eth_getUserOperationReceipt）。
 *
 * @param rpc Bundler RPC seam。
 * @param userOpHash 対象 UserOpHash。
 * @returns レシート。まだマイニングされていない場合は `null`。
 * @throws RPC / トランスポート失敗・戻り値不正・必須フィールド（`userOpHash` / `transactionHash` /
 *         `actualGasUsed` / `actualGasCost`）が自身のプロパティとして無い場合・レシートの `userOpHash` が
 *         要求と不一致の場合（VericertsError、code `1021`。不一致は context
 *         `phase: 'receipt_userop_hash_mismatch'`）。
 */
export async function getUserOperationReceipt(
  rpc: BundlerRpc,
  userOpHash: Hex,
): Promise<UserOperationReceipt | null> {
  const result = await rpc.request(METHOD_RECEIPT, [userOpHash]);
  if (result === null) {
    return null;
  }
  if (typeof result !== 'object') {
    throw new VericertsError(ErrorCodes.CHAIN_SUBMIT_FAILED);
  }
  // 応答のフィールドは own 限定で読む。独自の `BundlerRpc` が返す通常のオブジェクトでは、プロトタイプ鎖で
  // 読むと `Object.prototype` 汚染値が transactionHash / userOpHash / success として採用される。
  const receipt = ownProperty<unknown>(result, 'receipt');
  const txHash =
    (receipt !== null && typeof receipt === 'object'
      ? ownProperty<unknown>(receipt, 'transactionHash')
      : undefined) ?? ownProperty<unknown>(result, 'transactionHash');
  const returnedUserOpHash = ownProperty<unknown>(result, 'userOpHash');
  if (typeof returnedUserOpHash !== 'string' || typeof txHash !== 'string') {
    throw new VericertsError(ErrorCodes.CHAIN_SUBMIT_FAILED);
  }
  // 別の UserOperation のレシートを要求 hash のものとして受け入れない。Bundler（または中間者）が
  // 他 UserOp の成功レシートを返すだけで、緊急失効などが成立していないのに成功と誤認される。
  // hex の大文字小文字は同一値として扱う。context は公開情報（両 hash）のみ。
  if (returnedUserOpHash.toLowerCase() !== userOpHash.toLowerCase()) {
    throw new VericertsError(ErrorCodes.CHAIN_SUBMIT_FAILED, {
      context: {
        phase: 'receipt_userop_hash_mismatch',
        userOpHash,
        returnedUserOpHash,
      },
    });
  }
  return {
    userOpHash: returnedUserOpHash as Hex,
    success: ownProperty<unknown>(result, 'success') === true,
    actualGasUsed: fromHex(ownProperty(result, 'actualGasUsed')),
    actualGasCost: fromHex(ownProperty(result, 'actualGasCost')),
    transactionHash: txHash as Hex,
  };
}

/**
 * Bundler が対応する EntryPoint アドレス一覧を取得する（eth_supportedEntryPoints）。
 *
 * @param rpc Bundler RPC seam。
 * @returns EntryPoint アドレスの配列。
 * @throws RPC / トランスポート失敗・戻り値不正の場合（VericertsError、code `1021`）。
 */
export async function getSupportedEntryPoints(rpc: BundlerRpc): Promise<Hex[]> {
  const result = await rpc.request(METHOD_SUPPORTED, []);
  if (!Array.isArray(result) || !result.every((v) => typeof v === 'string')) {
    throw new VericertsError(ErrorCodes.CHAIN_SUBMIT_FAILED);
  }
  return result as Hex[];
}
