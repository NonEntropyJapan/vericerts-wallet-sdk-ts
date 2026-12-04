/**
 * Status List Token（JWT）のペイロード構造と署名（再署名）。
 *
 * IETF draft-ietf-oauth-status-list 準拠。
 *
 * 本モジュールは「ビット列の状態管理」（`token-status-list.ts` の `StatusListManager`）から
 * 「Token の直列化・署名」を分離したもの。Status List Token は**状態が変わるたびに再発行**される
 * （失効指示 → 再署名 → 配信）ため、署名処理を独立させて再署名を単独でテスト・再利用できるようにする。
 *
 * 署名は credential ドメインと同じく `CredentialSigner`（`signer.ts`）で DI する（生 privateKey を
 * 渡さない）。`jose` は使わずコンパクト JWS を `issue.ts` と同方針で組み立てる。
 *
 * セキュリティ上の注意:
 * - 例外メッセージや `context` に URL・インデックス・ビット値・JWT を含めない。
 */

import { signCompactJws, signCompactJwsAsync } from '../credential/vc/compact-jws.js';
import {
  type AnyCredentialSigner,
  buildJwsHeader,
  type CredentialSigner,
} from '../credential/vc/signer.js';
import { ownProperty } from '../prototype-safety/own-property.js';
import { prepareIssuanceX5c } from '../trust/x509/issuance-x5c.js';
import type { StatusBits } from './bitstring.js';
import { buildStatusListTokenPayload } from './token/payload.js';

/** Status List Token の JWS ヘッダ `typ`（draft §5.1）。 */
export const STATUS_LIST_TOKEN_TYP = 'statuslist+jwt' as const;

/** Status List Token のペイロード（StatusListTokenPayload）。 */
export interface StatusListTokenPayload {
  /** Issuer 識別子。 */
  readonly iss: string;
  /** Status List URI（VC の `status.status_list.uri` と一致する）。 */
  readonly sub: string;
  /** 発行日時（エポック秒）。 */
  readonly iat: number;
  /** 有効期限（エポック秒、任意）。 */
  readonly exp?: number;
  /**
   * 再取得までキャッシュしてよい秒数（任意。draft-ietf-oauth-status-list の `ttl`）。
   *
   * 検証側（`createStatusListFreshness`）は「取得した Token を何秒まで新鮮とみなすか」の上限として
   * これを読む。出力しないと検証側は既定の年齢上限（24 時間）へフォールバックし、`exp` が十分先でも
   * 24 時間を過ぎた Token が `3024` で拒否される。
   */
  readonly ttl?: number;
  /** ビット列本体。 */
  readonly status_list: {
    /** エントリあたりのビット数（1 / 2 / 4 / 8）。 */
    readonly bits: StatusBits;
    /** `base64url(zlib(bitstring))`。 */
    readonly lst: string;
  };
}

/** `issueToken` / `signStatusListToken` のオプション。 */
export interface IssueTokenOptions {
  /** 発行時刻（エポック秒）。既定は現在時刻。テストの決定性のため注入可能。 */
  readonly iatSeconds?: number;
  /** 有効期限（エポック秒、任意）。`ttlSeconds` より優先される。 */
  readonly expSeconds?: number;
  /**
   * 発行時刻からの有効期間（秒、任意）。`exp = iat + ttlSeconds` と `ttl = ttlSeconds` を設定する。
   *
   * 失効反映 SLA に合わせて Token の寿命を短く保つための指定（例: 60 秒 SLA なら `ttlSeconds: 60`）。
   * `expSeconds` が指定されている場合はそちらが優先され、本項目は無視される（`ttl` も出力しない）。
   *
   * `ttl` クレームも出すのは、検証側の年齢上限が既定 24 時間であり、これを出さないと 24 時間超の
   * `ttlSeconds` で発行した Token を SDK 自身の既定 resolver が `exp` 内でも拒否するため。
   */
  readonly ttlSeconds?: number;
  /**
   * Status List Token の署名証明書チェーン（JWS ヘッダ `x5c`。標準 base64 の DER、leaf → 中間の順。
   * HAIP 1.0 §6.1。検証は `createStatusListResolver` の `issuerTrustAnchors` 経路）。
   *
   * 指定時はヘッダにキー順 `alg` → `kid?` → `x5c` → `typ` で出力する。省略時は従来どおり出力しない
   * （`CredentialSigner` には持たせない）。検査と不合格の扱いは `CreateSdJwtOptions.x5c` と同じ
   * （署名前に `3002`。`context.reason`: `invalid_x5c` / `x5c_self_signed` / `x5c_key_mismatch`）。
   */
  readonly x5c?: readonly string[];
}

/** `signStatusListToken` の入力（ビット列の由来に依存しない Token 素材）。 */
export interface StatusListTokenInput {
  /** Issuer 識別子（`iss`）。 */
  readonly issuer: string;
  /** Status List URI（`sub`）。 */
  readonly uri: string;
  /** エントリあたりのビット数。 */
  readonly bits: StatusBits;
  /** `base64url(zlib(bitstring))`。 */
  readonly lst: string;
}

/** `opts.x5c`（own 限定）を検査し、ヘッダへ載せる値を返す（未指定なら `undefined`）。署名より前に呼ぶ。 */
function issuanceX5c(
  signer: AnyCredentialSigner,
  opts: IssueTokenOptions,
): readonly string[] | undefined {
  const x5c = ownProperty<unknown>(opts, 'x5c');
  return x5c === undefined ? undefined : prepareIssuanceX5c(x5c, signer.publicKeyJwk);
}

/**
 * Status List Token（コンパクト JWS / JWT）を組み立てて署名する。
 *
 * header は `buildJwsHeader(signer, 'statuslist+jwt', x5c?)`（draft §5.1。`signer.kid` 設定時は
 * `alg` と `typ` の間に `kid` を、`opts.x5c` 指定時は `kid` の次に `x5c` を挿入する）、
 * payload は `StatusListTokenPayload`。
 * **同じ入力でも呼ぶたびに新しい Token を生成する**ため、失効更新後の再署名にそのまま使える。
 *
 * KMS / HSM のような非同期署名が必要な場合は `signStatusListTokenAsync` を用いる。
 *
 * @param input issuer / uri / bits / lst。
 * @param signer Issuer の署名鍵（alg / publicKeyJwk / sign）。
 * @param opts iat / exp / ttl / x5c。
 * @returns コンパクト JWT 文字列（`header.payload.signature`）。
 * @throws `ttlSeconds` が正の整数でない場合・`x5c` が不合格の場合（VericertsError、code `3002`。
 *         署名前に拒否する）、signer による署名演算が失敗した場合（code `1020`）。
 */
export function signStatusListToken(
  input: StatusListTokenInput,
  signer: CredentialSigner,
  opts: IssueTokenOptions = {},
): string {
  const payload = buildStatusListTokenPayload(input, opts);
  const x5c = issuanceX5c(signer, opts);
  return signCompactJws(buildJwsHeader(signer, STATUS_LIST_TOKEN_TYP, x5c), payload, signer);
}

/**
 * Status List Token を署名する（非同期署名対応版）。
 *
 * header / payload の組み立ては `signStatusListToken` と完全に同一で、署名だけを `await` する。
 * 同期の local signer（`createPrivateKeySigner`）と非同期の Remote Signer（`createRemoteSigner`。
 * KMS / HSM）のどちらも受け付けるため `AnyCredentialSigner` を取る。同期 signer を渡した場合の
 * 出力は `signStatusListToken` とバイト単位で一致する（後方互換）。
 *
 * @param input issuer / uri / bits / lst。
 * @param signer Issuer の署名鍵（同期 `CredentialSigner` / 非同期 `AsyncCredentialSigner`）。
 * @param opts iat / exp / ttl / x5c。
 * @returns コンパクト JWT 文字列（`header.payload.signature`）の Promise。
 * @throws `ttlSeconds` が正の整数でない場合・`x5c` が不合格の場合（VericertsError、code `3002`。
 *         署名前に拒否する）、signer による署名演算・外部署名呼び出しが失敗した場合（code `1020`）。
 */
export function signStatusListTokenAsync(
  input: StatusListTokenInput,
  signer: AnyCredentialSigner,
  opts: IssueTokenOptions = {},
): Promise<string> {
  const payload = buildStatusListTokenPayload(input, opts);
  const x5c = issuanceX5c(signer, opts);
  return signCompactJwsAsync(buildJwsHeader(signer, STATUS_LIST_TOKEN_TYP, x5c), payload, signer);
}
