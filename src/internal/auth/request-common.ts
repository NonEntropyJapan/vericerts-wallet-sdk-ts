/**
 * OID4VP `PresentationRequest` の共通型と構築ロジック。
 *
 * クエリパラメータ形式（`request.ts` の `parseAuthorizationRequest`）と JAR 形式
 * （`jar/parse-jar.ts` の `parseJarRequest`）の両方から使う「入力形式に依らない」部分を集約する
 * （1 ファイル 300 行の Linterly 上限のため分離）。入力形式ごとのクレーム取り出しは
 * 各呼び出し元が own 限定で行い、本モジュールへは正規化済みの値だけを渡す。
 */

import { isLoA, type LoA } from '../credential/evidence-tou/evidence.js';
import { ErrorCodes, VericertsError } from '../errors.js';
import { isPublicHttpsUrl } from '../http/public-https-url.js';
import { comparableOrigin } from '../https-url.js';
import { ownProperty } from '../prototype-safety/own-property.js';
import type { RpAuthorizedScope, RpIdentity } from '../trust/rp-access/index.js';
import type { DcqlQuery } from './dcql/dcql.js';
import type { EncodedTransactionData } from './request-v2.js';

/** `x509_hash` Client Identifier Prefix（OID4VP 1.0 §5.9.3）。 */
export const X509_HASH_PREFIX = 'x509_hash:';

/** `response_uri` に要求するスキーム。 */
const HTTPS_PROTOCOL = 'https:';

/**
 * 署名検証済みの `x509_hash` Client Identifier Prefix の要求について、SDK が返す Verifier 識別情報
 * （OID4VP 1.0 §5.9.3）。
 *
 * `client_id` が `x509_hash:<hash>` のとき、`client_id` には origin も名前も無い。同意 UI が Verifier を
 * 示せるよう、署名者（x5c リーフ）の証明書から取れた識別情報と hash の**両方**を返す
 * （識別情報が取れなければ hash のみ）。どう表示するかは UI 側の判断で、SDK は情報を返すだけ。
 *
 * 値は署名検証（hash 一致・リーフ鍵署名・Trust Anchor チェーン）を通った要求からのみ作られる。
 * 署名を検証していない入口（`parseAuthorizationRequest` / `parseJarRequest`）はこれを作らず、
 * `x509_hash:` の `client_id` 自体を拒否する。
 *
 * @experimental 挙動・シグネチャが変わり得る（v1.0 で `@stable` 昇格予定）。
 */
export interface VerifierIdentification {
  /** Client Identifier Prefix（現状は `x509_hash` のみ）。 */
  readonly clientIdPrefix: 'x509_hash';
  /** `client_id` の `x509_hash:` 以降（リーフ証明書 DER の SHA-256 の base64url・パディングなし）。 */
  readonly x509Hash: string;
  /**
   * リーフ証明書の Subject / SubjectAltName から取れた識別情報。法人名（`legalName`）・法人識別子
   * （`legalId`）のどちらも取れない証明書では省略する（`x509Hash` のみで示す）。
   */
  readonly identity?: RpIdentity;
}

/**
 * パース済み OID4VP Authorization Request。
 *
 * `dcql_query`（DCQL）と `presentation_definition`（PEx v2）の両形式を扱う。
 * PEx v2 定義は候補の照合時に評価するため、ここでは生 JSON として保持する。
 */
export interface PresentationRequest {
  /** `vp_token`（OID4VP では固定）。 */
  readonly responseType: string;
  /** 検証者の識別子（URL）。 */
  readonly clientId: string;
  /** レスポンスモード（`direct_post` / `direct_post.jwt`）。 */
  readonly responseMode: string;
  /** VP Token の送信先 URL。 */
  readonly responseUri: string;
  /** リプレイ防止ナンス。 */
  readonly nonce: string;
  /** リクエスト識別子。 */
  readonly state: string;
  /** DCQL クエリ（`dcql_query` 指定時）。 */
  readonly dcqlQuery?: DcqlQuery;
  /** PEx v2 Presentation Definition の生 JSON（`presentation_definition` 指定時）。 */
  readonly presentationDefinition?: Readonly<Record<string, unknown>>;
  /**
   * Verifier の `client_metadata`（生 JSON）。`response_mode=direct_post.jwt` の応答暗号化で
   * `encrypted_response_enc_values_supported`、旧名 `authorization_encrypted_response_alg` / `_enc`、
   * `jwks` の `use:"enc"` 鍵を参照する。
   */
  readonly clientMetadata?: Readonly<Record<string, unknown>>;
  /**
   * OID4VP `transaction_data`（EUDI / HAIP）の生 base64url 文字列配列。`extractTransactionData`
   * への入力であり、ハッシュ整合のためデコードせず受領した文字列のまま保持する。
   */
  readonly transactionData?: readonly EncodedTransactionData[];
  /**
   * Verifier が要求する最低 LoA（Level of Assurance、`required_loa`）。OID4VP 標準にはない
   * Vericerts 拡張パラメータ（`transaction_data` 等と同様のカスタムクレーム／クエリパラメータ）。
   * `createPresentation` の LoA 判定フック（`opts.checkLoa`）が選択 VC の
   * `evidence`（`verifyEvidence`）と突き合わせる際の要求値として使う。
   *
   * パラメータ自体が未指定（`undefined`）なら LoA 判定は不要という意味であり許容するが、
   * 告知はされたのに `low` / `substantial` / `high` のいずれでもない値（大文字表記・前後空白等）は
   * `buildRequest` が `OID4VP_REQUEST_PARSE_FAILED`（8030）で拒否する。「未指定」へ丸めてしまうと
   * Verifier が LoA を要求しているのに判定自体が無言でスキップされる（実質 fail-open）ため。
   */
  readonly requiredLoA?: LoA;
  /**
   * `client_id` が `x509_hash:<hash>` の署名付き要求だけが持つ Verifier 識別情報（署名検証済み）。
   * `clientId` は prefix 付きのまま（VP / KB-JWT の `aud` に使う値。OID4VP Appendix B）。
   * URL 型 `client_id` の要求には付かない。
   */
  readonly verifier?: VerifierIdentification;
  /**
   * Verifier が宣言する提示目的（`purpose`）。OID4VP 標準にはない Vericerts 拡張の JAR クレーム
   * （`required_loa` と同様）。RP Access Certificate の認可スコープとの突き合わせ（purpose 整合）にだけ使う。
   * 未宣言なら省略する（突き合わせでは空文字として扱う）。JAR 形式の要求だけが持ち得る。
   */
  readonly purpose?: string;
  /**
   * JAR の署名者（x5c leaf）を TSL 層で信頼できた要求だけが持つ、RP Access Certificate の認可スコープ
   * （署名検証済み）。直接形式と、OIDF / ARF 層のみで信頼した JAR には付かない。
   * **付いた要求だけ**が提示前の認可判定（`authorizeRequestedClaims`）の対象になる。
   */
  readonly rpAuthorizedScope?: RpAuthorizedScope;
  /**
   * 署名検証を通した JAR 本体（コンパクト JWS）。`request_uri` 参照形式の要求だけが持つ
   * （直接形式と、署名を検証しない `parseJarRequest` の戻り値には付かない）。
   * `PresentationRequestV2.request` に載せる値で、検証前の Request Object を載せないための制約。
   */
  readonly requestObject?: string;
}

/**
 * `response_uri` が VP Token の送信先として安全であることを検証する。
 *
 * 1. `response_uri` が有効な絶対 URL であること
 * 2. スキームが `https` であること。`client_id` と `response_uri`
 *    が同一オリジンでも、両方 `http://` なら VP Token が平文で送られてしまうため、origin 一致検査
 *    だけでは不十分。開発向けの loopback 例外は設けない（`did:web` の `method-web.ts` や JSON
 *    Schema 取得の `json-schema/fetch-document.ts` と同じく、SDK は常に https を要求する）
 * 3. ホストが公開宛であること（`isPublicHttpsUrl`。ループバック / プライベート / リンクローカルを拒否）
 * 4. `client_id` が origin を取れる URL であること（`comparableOrigin`）。署名なしの直接形式
 *    （および署名未検証の `parseJarRequest`）では `client_id` を攻撃者が自由に決められ、スキームなし・
 *    `x509_san_dns:` 等の prefixed・DID・userinfo 付き URL は `response_uri` と突き合わせる origin を
 *    持たない。これらを受理すると同意 UI の表示 RP と VP Token の送信先が食い違うため
 *    `client_id_not_url` で拒否する（SIOPv2 の）
 * 5. `client_id` の origin が `response_uri` の origin と一致すること（フィッシング防止）
 *
 * 4. と 5. は署名検証済みの `x509_hash` 要求（`x509HashVerified`）には課さない。その `client_id` には
 * origin が無く、束縛は署名検証側（hash 一致 + リーフ鍵署名 + Trust Anchor チェーン）が担う
 * （OID4VP §5.9.3）。1.〜3.（公開 https の宛先）は残す。
 */
function assertResponseUriIsSafe(
  clientId: string,
  responseUri: string,
  x509HashVerified: boolean,
): void {
  let url: URL;
  try {
    url = new URL(responseUri);
  } catch {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
  }
  if (url.protocol !== HTTPS_PROTOCOL) {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED, {
      context: { reason: 'insecure_response_uri' },
    });
  }
  // 公開ホスト宛であること（ループバック / プライベート / リンクローカル宛への VP Token 送信は
  // SSRF の入口になる）。提出時（`oid4vp-submit.ts`）も同じ検査を重ねる。
  if (!isPublicHttpsUrl(responseUri)) {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED, {
      context: { reason: 'non_public_response_uri' },
    });
  }
  if (x509HashVerified) {
    return;
  }
  const clientOrigin = comparableOrigin(clientId);
  if (clientOrigin === undefined) {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED, {
      context: { reason: 'client_id_not_url' },
    });
  }
  if (clientOrigin !== url.origin) {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED, {
      context: { reason: 'response_uri_client_id_mismatch' },
    });
  }
}

/**
 * 128 ビットの値を base64url 表現した場合を基準とする `nonce` の最小文字数。
 *
 * エントロピーは文字列からは測れないため、128 bit（16 バイト）を base64url で表した最短の長さ
 * （22 文字）を下限にする。hex（32 文字）・UUID（36 文字）など他の一般的な表記はこれを満たす。
 */
export const MIN_NONCE_LENGTH = 22;

/** `nonce` が下限（`MIN_NONCE_LENGTH`）以上の長さかを検査する。短い nonce はリプレイ耐性の前提を欠く。 */
export function assertRequestNonceLength(nonce: string): void {
  if (nonce.length < MIN_NONCE_LENGTH) {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED, {
      context: { reason: 'nonce_too_short' },
    });
  }
}

/**
 * `required_loa` の生値を検証する。未指定は「LoA 判定不要」。告知された不正な値は「未指定」へ丸めず
 * 拒否する（丸めると `opts.checkLoa` の判定が無言で省かれる）。
 */
export function parseRequiredLoA(value: unknown): LoA | undefined {
  if (value !== undefined && !isLoA(value)) {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED, {
      context: { reason: 'invalid_required_loa' },
    });
  }
  return value;
}

/** `purpose` の生値を検証する。告知されたが文字列でない値は「未宣言」へ丸めない（purpose 判定が緩むのを避ける）。 */
export function parsePurpose(value: unknown): string | undefined {
  if (value !== undefined && typeof value !== 'string') {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED, {
      context: { reason: 'invalid_purpose' },
    });
  }
  return value;
}

/** 共通の必須クレーム検証と Request 構造組み立て。 */
export function buildRequest(params: {
  responseType: unknown;
  clientId: unknown;
  responseMode: unknown;
  responseUri: unknown;
  nonce: unknown;
  state: unknown;
  dcqlQuery?: DcqlQuery;
  presentationDefinition?: Record<string, unknown>;
  clientMetadata?: Record<string, unknown>;
  transactionData?: readonly EncodedTransactionData[];
  requiredLoA?: unknown;
  purpose?: unknown;
  /** 署名検証が返した認可スコープ（署名検証を通った経路 `parseVerifiedJarRequest` だけが渡す）。 */
  rpAuthorizedScope?: RpAuthorizedScope;
  /** 署名検証済みの JAR 本体（署名検証を通った経路 `parseVerifiedJarRequest` だけが渡す）。 */
  requestObject?: string;
  /**
   * 署名検証済みの `x509_hash` 要求の Verifier 識別情報。署名検証を通った経路
   * （`parseVerifiedJarRequest`）だけが渡す。渡されなければ `x509_hash:` の `client_id` は
   * origin を取れない識別子として拒否する（fail-closed）。
   */
  verifier?: VerifierIdentification;
}): PresentationRequest {
  const { responseType, clientId, responseMode, responseUri, nonce, state } = params;
  for (const value of [responseType, clientId, responseMode, responseUri, nonce, state]) {
    if (typeof value !== 'string' || value.length === 0) {
      throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
    }
  }
  if (responseType !== 'vp_token') {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED, {
      context: { reason: 'unsupported_response_type' },
    });
  }
  // 上の非空検査で string と確定している。
  assertRequestNonceLength(nonce as string);
  // 任意メンバと同じく own 限定で読む（汚染値が「署名検証済み」に化けると `x509_hash:` の fail-closed が破れる）。
  const verifier = ownProperty<VerifierIdentification>(params, 'verifier');
  if (verifier !== undefined && clientId !== `${X509_HASH_PREFIX}${verifier.x509Hash}`) {
    // 署名検証した hash と Request Object の `client_id` が別物なら、検証結果を流用させない。
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED, {
      context: { reason: 'verifier_client_id_mismatch' },
    });
  }
  assertResponseUriIsSafe(clientId as string, responseUri as string, verifier !== undefined);

  // 任意メンバは自身のプロパティに限って読む。**現行の呼び出し元（`parseRequestUri` / `parseJarRequest`）は 4 キーすべてを
  // 持つリテラルを渡すため本ヘルパーは到達しない**（直接読みに戻しても挙動は変わらない）。呼び出し側由来の `params` を
  // 組み立てる将来の呼び出し元で、継承値が自身のプロパティへ昇格し下流の `Object.hasOwn` 判定を無力化するのを防ぐ。
  const opt = <T>(key: string): T | undefined => ownProperty<T>(params, key);
  const dcqlQuery = opt<DcqlQuery>('dcqlQuery');
  const presentationDefinition = opt<Record<string, unknown>>('presentationDefinition');
  const clientMetadata = opt<Record<string, unknown>>('clientMetadata');
  const transactionData = opt<readonly EncodedTransactionData[]>('transactionData');
  const requiredLoA = parseRequiredLoA(opt<unknown>('requiredLoA'));
  const purpose = parsePurpose(opt<unknown>('purpose'));
  const rpAuthorizedScope = opt<RpAuthorizedScope>('rpAuthorizedScope');
  const requestObject = opt<string>('requestObject');
  const request: PresentationRequest = {
    responseType: responseType as string,
    clientId: clientId as string,
    responseMode: responseMode as string,
    responseUri: responseUri as string,
    nonce: nonce as string,
    state: state as string,
    ...(dcqlQuery !== undefined ? { dcqlQuery } : {}),
    ...(presentationDefinition !== undefined ? { presentationDefinition } : {}),
    ...(clientMetadata !== undefined ? { clientMetadata } : {}),
    ...(transactionData !== undefined ? { transactionData } : {}),
    ...(requiredLoA !== undefined ? { requiredLoA } : {}),
    ...(verifier !== undefined ? { verifier } : {}),
    ...(purpose !== undefined ? { purpose } : {}),
    ...(rpAuthorizedScope !== undefined ? { rpAuthorizedScope } : {}),
    ...(requestObject !== undefined ? { requestObject } : {}),
  };
  return request;
}
