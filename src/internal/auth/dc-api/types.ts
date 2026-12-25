/**
 * OpenID4VP 1.0 Appendix A（Digital Credentials API 連携）の型と失敗の正規化。
 *
 * DC API の要求は `client_id` / `response_uri` / `state` を持たず（unsigned）、応答は API の戻り値として
 * 返すため、redirect 系の `PresentationRequest` とは別の型にする。要求の受け渡し（ブラウザ / OS の API
 * 呼び出し）はプラットフォーム側の責務で、SDK は受け取った `protocol` / `data` / origin だけを扱う。
 */

import type { LoA } from '../../credential/evidence-tou/evidence.js';
import { ErrorCodes, VericertsError } from '../../errors.js';
import type { RpAuthorizedScope } from '../../trust/rp-access/index.js';
import type { DcqlQuery } from '../dcql/dcql.js';
import type { JarTrustOptions } from '../jar/jar-signature.js';
import type { PresentationErrorCode } from '../oid4vp/oid4vp-error-mapping.js';
import type { DcqlVpToken } from '../oid4vp/vp-token.js';
import type { VerifierIdentification } from '../request-common.js';
import type { EncodedTransactionData } from '../request-v2.js';

/** DC API の交換プロトコル識別子（Appendix A.1）。 */
export type DcApiProtocol =
  | 'openid4vp-v1-unsigned'
  | 'openid4vp-v1-signed'
  | 'openid4vp-v1-multisigned';

/** DC API の `response_mode`（Appendix A.2）。`dc_api.jwt` は応答を JWE で暗号化する。 */
export type DcApiResponseMode = 'dc_api' | 'dc_api.jwt';

/** `parseDcApiRequest` の入力。プラットフォームの API が渡す値をそのまま入れる。 */
export interface DcApiRequestInput {
  /** `DigitalCredentialGetRequest.protocol`。 */
  readonly protocol: string;
  /** `DigitalCredentialGetRequest.data`（JSON object）。 */
  readonly data: unknown;
  /**
   * ブラウザ / OS が認証した呼び出し元の Origin（例: `https://verifier.example.com`、
   * ネイティブアプリの `android:apk-key-hash:…`）。**要求の中身から取った値を渡してはならない。**
   * `http(s)` は origin の直列化そのもの（パス・末尾スラッシュなし）に限る。
   */
  readonly origin: string;
}

/**
 * 署名付き要求（signed / multisigned）の信頼の起点。unsigned 要求では使わない。
 *
 * `trustAnchors` / `arfTrustAnchor` のどちらも無ければ署名付き要求は拒否する（fail-closed）。
 */
export type DcApiRequestOptions = Partial<
  Pick<
    JarTrustOptions,
    | 'trustAnchors'
    | 'arfTrustAnchor'
    | 'requestObjectSigningAlgValuesSupported'
    | 'revokedSerials'
    | 'now'
    | 'rpCertJudgmentCache'
  >
>;

/**
 * 解析・検証済みの DC API 提示要求。
 *
 * 利用者の同意・`requiredLoA`・`purpose`・`rpAuthorizedScope`（要求属性の認可判定。`authorizeClaims`）の
 * 確認は呼び出し側の責務で、`buildDcApiVPToken` は強制しない。
 *
 * @experimental 挙動・シグネチャが変わり得る（v1.0 で `@stable` 昇格予定）。
 */
export interface DcApiPresentationRequest {
  readonly protocol: DcApiProtocol;
  /** 呼び出し元の Origin。応答（VP）の audience は `origin:<origin>`（Appendix A.4）。 */
  readonly origin: string;
  readonly responseType: 'vp_token';
  readonly responseMode: DcApiResponseMode;
  readonly nonce: string;
  readonly dcqlQuery: DcqlQuery;
  /** Verifier の `client_metadata`（生 JSON）。`dc_api.jwt` の応答暗号化に使う。 */
  readonly clientMetadata?: Readonly<Record<string, unknown>>;
  /** `transaction_data` の生 base64url 文字列配列。 */
  readonly transactionData?: readonly EncodedTransactionData[];
  /** Verifier が要求する最低 LoA（Vericerts 拡張 `required_loa`）。 */
  readonly requiredLoA?: LoA;
  /** Verifier が宣言する提示目的（Vericerts 拡張 `purpose`）。 */
  readonly purpose?: string;
  /** 署名付き要求の `client_id`（`x509_hash:<hash>`）。unsigned 要求には無い。 */
  readonly clientId?: string;
  /** 署名付き要求の署名検証済み Verifier 識別情報。unsigned 要求には無い。 */
  readonly verifier?: VerifierIdentification;
  /** 署名者を TSL 層で信頼できたときの RP Access Certificate の認可スコープ。 */
  readonly rpAuthorizedScope?: RpAuthorizedScope;
}

/** Digital Credentials API の応答の `data`（Appendix A.4）。 */
export type DcApiResponseData = { readonly vp_token: DcqlVpToken } | { readonly response: string };

/** プロトコルエラーの応答の `data`（Appendix A.4。`dc_api.jwt` でも平文）。 */
export interface DcApiErrorData {
  readonly error: PresentationErrorCode;
}

/** DC API の要求を拒否する（8030）。`reason` は固定識別子のみで、要求の値は載せない。 */
export function dcApiFailure(reason: string): VericertsError {
  return new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED, { context: { reason } });
}
