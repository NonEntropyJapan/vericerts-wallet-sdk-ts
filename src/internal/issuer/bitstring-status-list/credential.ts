/**
 * `BitstringStatusListCredential`（JWT-VC 形式）の発行と検証。
 *
 * W3C §2.2 BitstringStatusListCredential /
 * §3.2 Validate Algorithm。JSON-LD + Data Integrity Proof 形式のリスト VC は SDK に検証プリミティブが無く
 * （`verifyCredential` が扱うのは JWT-VC のみ）、署名を検証できないものは受理しないため扱わない。
 *
 * 発行は VCDM 2.0 の flat 形 `vc+jwt`（JWS ヘッダ `typ: vc+jwt`、`vc` claim なし、payload 自体が VC 本体で
 * 日付は `validFrom` / `validUntil`）だけを出す。検証は 2 つの形を両方受ける: flat 形と、これまで SDK が
 * 署名してきた既存のリスト（`vc` claim 形。日付は `issuanceDate` / `expirationDate`）。どちらも署名・時刻・
 * envelope（`iss` / `sub` / `jti` / `nbf` / `exp` の VC 本体との完全一致）は `verifyCredential` が検査する。
 *
 * 検証の順序（W3C §3.2）: 署名・時刻（`verifyCredential`。期限切れは 3024、署名不正は 3010）→
 * リスト URL の突合（VC 本体の `id` ≠ 参照 URL は 3010。署名が有効でも別 URL のリストへのすり替えを拒否）→
 * 種別（`BitstringStatusListCredential` / `BitstringStatusList` でなければ 3002）→ `encodedList` の復号と
 * 最小長検査（`BitstringStatusList.decode`）。
 *
 * セキュリティ上の注意:
 * - 例外メッセージや `context` に URL・JWT を含めない。
 */

import { issueCredentialV2Async } from '../../credential/vc/issue-v2.js';
import { jwtVcBodyOf } from '../../credential/vc/jwt-vc-body.js';
import type { AnyCredentialSigner } from '../../credential/vc/signer.js';
import type { VerifiableCredentialV2 } from '../../credential/vc/vc.js';
import { type VerifyCredentialOptions, verifyCredential } from '../../credential/vc/verify.js';
import { ErrorCodes, VericertsError } from '../../errors.js';
import { isEpochSeconds } from '../../primitives/option-guard.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import { BitstringStatusList } from './list.js';

/** リスト VC の `type`（W3C §2.2）。 */
export const BITSTRING_STATUS_LIST_CREDENTIAL_TYPE = 'BitstringStatusListCredential' as const;

/** リスト VC の `credentialSubject.type`（W3C §2.2）。 */
export const BITSTRING_STATUS_LIST_TYPE = 'BitstringStatusList' as const;

/** W3C VC Data Model v2.0 の base context。 */
const VC_V2_CONTEXT = 'https://www.w3.org/ns/credentials/v2';

/** `signBitstringStatusListCredential` のオプション。 */
export interface BitstringStatusListCredentialOptions {
  /** リスト VC を公開する URL（必須。エントリの `statusListCredential` と一致させる）。 */
  readonly id: string;
  /** 発行者識別子（必須。`iss` / `issuer`）。 */
  readonly issuer: string;
  /** 発行時刻（エポック秒）。既定は現在時刻。テストの決定性のため注入可能。 */
  readonly issuanceSeconds?: number;
  /**
   * 発行時刻からの有効期間（秒、任意）。指定すると `validUntil`（= JWT `exp`）を設定する。
   * リスト VC 自体の有効期間であり、キャッシュのヒント（`statusListTtlMs`）とは別物。
   */
  readonly ttlSeconds?: number;
  /**
   * リストのキャッシュのヒント（W3C Bitstring Status List の `credentialSubject.ttl`。ミリ秒、正の整数、任意）。
   * 指定したときだけ `credentialSubject.ttl` に載せる。**有効期間ではない**ため `validUntil` / `exp` には
   * 影響しない（有効期間は `ttlSeconds`）。
   */
  readonly statusListTtlMs?: number;
}

/** エポック秒を秒精度の ISO 8601（`...Z`）にする。 */
function toIsoSeconds(seconds: number): string {
  return new Date(seconds * 1000).toISOString().replace('.000Z', 'Z');
}

/**
 * リストを VCDM 2.0 の flat 形 `vc+jwt` の `BitstringStatusListCredential` として署名する（W3C §3.1）。
 *
 * 出力は JWS ヘッダ `typ: vc+jwt`、`vc` claim なし、payload 自体が VC 本体（`@context` / `id` / `type` /
 * `issuer` / `validFrom` / 任意の `validUntil` / `credentialSubject`）。JWT の登録クレームは VC 本体と
 * 完全にそろえる: `iss` = `issuer`、`sub` = `credentialSubject.id`（`<id>#list`）、`jti` = `id`、
 * `nbf` = floor(`validFrom`)、`exp` = floor(`validUntil`)（`ttlSeconds` を指定したときだけ）。`iat` は発行時刻。
 * `verifyBitstringStatusListCredential`（= `verifyCredential`）と `verifyCredential` がそのまま受理する。
 * 状態を更新したら再度呼んで再署名した最新のリスト VC を配信する。
 *
 * 発行は flat 形だけで、`vc` claim 形（`typ: JWT`、`issuanceDate` / `expirationDate`）は出さない。
 * 既存の `vc` claim 形のリストは `verifyBitstringStatusListCredential` が引き続き検証できる。
 *
 * @param list 公開するリスト。
 * @param signer JWT-VC 署名鍵（同期 / 非同期（KMS / HSM）のどちらも可）。
 * @param opts 公開 URL・発行者・発行時刻・有効期間（`ttlSeconds`）・キャッシュのヒント（`statusListTtlMs`）。
 * @returns コンパクト JWT-VC（`typ: vc+jwt`）。
 * @throws `id` / `issuer` が空 / `issuanceSeconds` が不正 / `ttlSeconds` / `statusListTtlMs` が正の整数でない
 *   場合（code `3002`）、署名演算が失敗した場合（code `1020`）。
 */
export async function signBitstringStatusListCredential(
  list: BitstringStatusList,
  signer: AnyCredentialSigner,
  opts: BitstringStatusListCredentialOptions,
): Promise<string> {
  const id = ownProperty<string>(opts, 'id');
  const issuer = ownProperty<string>(opts, 'issuer');
  const ttlSeconds = ownProperty<number>(opts, 'ttlSeconds');
  const statusListTtlMs = ownProperty<number>(opts, 'statusListTtlMs');
  const iat = ownProperty<number>(opts, 'issuanceSeconds') ?? Math.floor(Date.now() / 1000);
  if (
    typeof id !== 'string' ||
    id === '' ||
    typeof issuer !== 'string' ||
    issuer === '' ||
    !isEpochSeconds(iat) ||
    (ttlSeconds !== undefined && !(Number.isInteger(ttlSeconds) && ttlSeconds > 0)) ||
    (statusListTtlMs !== undefined &&
      !(Number.isSafeInteger(statusListTtlMs) && statusListTtlMs > 0))
  ) {
    throw new VericertsError(ErrorCodes.VC_SCHEMA_INVALID);
  }
  const vc: VerifiableCredentialV2 = {
    '@context': [VC_V2_CONTEXT],
    type: ['VerifiableCredential', BITSTRING_STATUS_LIST_CREDENTIAL_TYPE],
    id,
    issuer,
    validFrom: toIsoSeconds(iat),
    ...(ttlSeconds === undefined ? {} : { validUntil: toIsoSeconds(iat + ttlSeconds) }),
    credentialSubject: {
      id: `${id}#list`,
      type: BITSTRING_STATUS_LIST_TYPE,
      statusPurpose: list.purpose,
      encodedList: await list.encode(),
      ...(list.statusSize === 1 ? {} : { statusSize: list.statusSize }),
      ...(statusListTtlMs === undefined ? {} : { ttl: statusListTtlMs }),
    },
  };
  return issueCredentialV2Async(vc, signer, { nowSeconds: iat });
}

/**
 * JWT-VC 形式のリスト VC を検証し、リストを取り出す（W3C §3.2 Validate Algorithm）。
 *
 * VCDM 2.0 の flat 形 `vc+jwt`（payload 自体が VC 本体）と `vc` claim 形（既存のリスト）の両方を受ける。
 * VC 本体の所在は `jwtVcBodyOf` で決め、`id` の突合・種別検査・`encodedList` などの読み出しは 2 つの形で同じ。
 * `credentialSubject.ttl`（キャッシュのヒント）があっても拒否せず、有効期間の判定（`exp` / `validUntil`）
 * には使わない。
 *
 * @param jwt 取得したリスト VC（コンパクト JWT-VC）。
 * @param expectedUrl 参照元エントリの `statusListCredential`。リスト VC の `id` と一致しなければならない。
 * @param opts 署名検証鍵・現在時刻（`verifyCredential` のオプション）。
 * @returns 復号済みのリスト（最小長検査済み）。
 * @throws 署名不正 / VC 本体の `id` ≠ `expectedUrl`（code `3010`）、期限切れ（`3024`）、有効化前（`3025`）、
 *   envelope と VC 本体の不一致・種別違い・`statusPurpose` / `encodedList` / `statusSize` の型不正・
 *   `encodedList` 不正・最小長未満（`STATUS_LIST_LENGTH_ERROR`。code `3002`）。
 */
export async function verifyBitstringStatusListCredential(
  jwt: string,
  expectedUrl: string,
  opts: VerifyCredentialOptions,
): Promise<BitstringStatusList> {
  const { payload } = verifyCredential(jwt, opts);
  // `verifyCredential` が 2 つの形（`vc` claim / VC 2.0 の flat）の構造と envelope 突合を済ませている。
  // VC 本体の所在は own 限定の `jwtVcBodyOf` で決める。以降の読み取りも own 限定で行う。
  const vc = jwtVcBodyOf(payload).body;
  // `verifyCredential` が本体の構造を保証済みのため到達しない。`unknown` を絞り込むための検査（fail-closed）。
  if (typeof vc !== 'object' || vc === null) {
    throw new VericertsError(ErrorCodes.VC_SCHEMA_INVALID);
  }
  if (ownProperty<unknown>(vc, 'id') !== expectedUrl) {
    // 署名が有効でも、別 URL のリストを掴まされた（差し替え）ことを意味する。
    throw new VericertsError(ErrorCodes.SIG_INVALID);
  }
  const types = ownProperty<unknown>(vc, 'type');
  const subject = ownProperty<unknown>(vc, 'credentialSubject');
  if (
    !Array.isArray(types) ||
    !types.includes(BITSTRING_STATUS_LIST_CREDENTIAL_TYPE) ||
    typeof subject !== 'object' ||
    subject === null ||
    ownProperty<unknown>(subject, 'type') !== BITSTRING_STATUS_LIST_TYPE
  ) {
    throw new VericertsError(ErrorCodes.VC_SCHEMA_INVALID);
  }
  return BitstringStatusList.decode(
    ownProperty<unknown>(subject, 'encodedList'),
    ownProperty<unknown>(subject, 'statusPurpose'),
    ownProperty<unknown>(subject, 'statusSize') ?? 1,
  );
}
