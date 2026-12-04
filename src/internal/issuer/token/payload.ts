/**
 * Status List Token のペイロード組み立て（`iat` / `exp` / `ttl` の決定を含む）。
 *
 * `status-list-token.ts` の `signStatusListToken`（同期）/ `signStatusListTokenAsync`（非同期）が共有する。
 * `issuer/` ディレクトリの行数上限（linterly）を守るため、署名・ヘッダ組み立てと分離した。公開面は
 * 変えない（`IssueTokenOptions` / `StatusListTokenInput` / `StatusListTokenPayload` は `status-list-token.ts`）。
 *
 * セキュリティ上の注意: 例外メッセージや `context` に URL・インデックス・ビット値を含めない。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { isEpochSeconds } from '../../primitives/option-guard.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import type {
  IssueTokenOptions,
  StatusListTokenInput,
  StatusListTokenPayload,
} from '../status-list-token.js';

/** Token の寿命に関わるクレーム（`exp` / `ttl`）。設定しないものは undefined。 */
interface TokenLifetime {
  readonly exp: number | undefined;
  readonly ttl: number | undefined;
}

/**
 * `iat` とオプションから `exp`（エポック秒）と `ttl`（秒）を決める。
 *
 * `ttlSeconds` 指定時は `exp` と `ttl` の両方を出す。`ttl` は検証側が年齢上限として読むため、
 * 出さないと 24 時間超の Token が `exp` 内でも拒否される。`expSeconds` 優先時は
 * 寿命の起点が `iat` とは限らないため `ttl` を出さない（既定の年齢上限に委ねる）。
 */
function resolveLifetime(iat: number, opts: IssueTokenOptions): TokenLifetime {
  // 任意プロパティは自身のプロパティに限って読む。ここで決めた `exp` は
  // **署名済み Status List Token** に載るため、継承値を拾うと、これらを省略した正当な発行でも
  // 攻撃者が選んだ有効期限（無期限に近い値も可）で失効リストが署名される。
  const expSeconds = ownProperty<number>(opts, 'expSeconds');
  if (expSeconds !== undefined) {
    return { exp: expSeconds, ttl: undefined };
  }
  const ttlSeconds = ownProperty<number>(opts, 'ttlSeconds');
  if (ttlSeconds === undefined) {
    return { exp: undefined, ttl: undefined };
  }
  if (!Number.isInteger(ttlSeconds) || ttlSeconds <= 0) {
    throw new VericertsError(ErrorCodes.VC_SCHEMA_INVALID);
  }
  return { exp: iat + ttlSeconds, ttl: ttlSeconds };
}

/**
 * Status List Token のペイロードを組み立てる（同期版 / 非同期版で共有）。
 *
 * @param input issuer / uri / bits / lst。
 * @param opts iat / exp / ttl。
 * @returns `StatusListTokenPayload`。
 * @throws `ttlSeconds` が正の整数でない場合（VericertsError、code `3002`）。
 */
export function buildStatusListTokenPayload(
  input: StatusListTokenInput,
  opts: IssueTokenOptions,
): StatusListTokenPayload {
  // `iatSeconds` も同様に own 限定で読む（署名済み Token の `iat` が攻撃者の時刻になる）。
  const iat = ownProperty<number>(opts, 'iatSeconds') ?? Math.floor(Date.now() / 1000);
  // 非有限・負値・文字列の `iat` は署名済み Token に `null` 等で載る。
  if (!isEpochSeconds(iat)) {
    throw new VericertsError(ErrorCodes.VC_SCHEMA_INVALID);
  }
  const { exp, ttl } = resolveLifetime(iat, opts);
  return {
    iss: input.issuer,
    sub: input.uri,
    iat,
    ...(exp !== undefined ? { exp } : {}),
    ...(ttl !== undefined ? { ttl } : {}),
    status_list: { bits: input.bits, lst: input.lst },
  };
}
