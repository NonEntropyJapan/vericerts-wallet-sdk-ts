/**
 * OID4VP §8.5 のエラー応答（`access_denied` ほか）の種別と、要求の解析失敗（8030）からの写像。
 *
 * 送信プリミティブ（`oid4vp-submit-error.ts` の `submitPresentationError`）が使う型と、
 * 「どの失敗をどの `error` で Verifier へ返すか」の対応表を 1 か所に置く。
 *
 * **対応表の網羅性は型で担保する。** JAR 経路の失敗理由（`jarFailure` の `reason`）は
 * {@link JAR_FAILURE_ERRORS} のキーに限る。理由の綴りを変えると `jarFailure` の呼び出しが
 * コンパイルエラーになり、対応表から落ちて無言に「送らない」へ倒れることがない。
 * 直接形式側の失敗理由（`request-common.ts` / `dcql/` / `request-v2.ts` が付ける `reason`）は
 * {@link REQUEST_FAILURE_ERRORS} に置き、実際の解析経路を通すテストで固定する。
 *
 * 送らない失敗（`null`）は「送信先（`response_uri`）が取れない・送信先として安全でない」ものだけで、
 * 方針として拒否するのではない（`request_uri` 取得段階の失敗は `response_uri` をまだ知らない）。
 *
 * 送信先の取り出し（{@link errorTargetFromQuery} / {@link errorTargetFromJar}）は**未検証の入力**
 * から読む。`client_metadata` は読まない（攻撃者の JWKS を JWE の宛先鍵にしない）。
 *
 * セキュリティ上の注意: `state` 以外の入力値（`response_uri` を含む）を例外・ログに載せない。
 */

import { decodeCompactJws } from '../../credential/vc/jws.js';
import { ErrorCodes, VericertsError } from '../../errors.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import { RESPONSE_MODE_DIRECT_POST, RESPONSE_MODE_DIRECT_POST_JWT } from './oid4vp-submit.js';

/**
 * Verifier へ返す OID4VP §8.5 の `error` 種別（送る 5 種）。
 *
 * `invalid_scope`（SDK は `scope` による DCQL 参照を扱わない）・`invalid_request_uri_method`
 * （`request_uri` 取得段階の失敗で送信先が無い）・`wallet_unavailable`（Wallet 起動前の通知）は対象外。
 */
export type PresentationErrorCode =
  | 'access_denied'
  | 'invalid_client'
  | 'invalid_request'
  | 'vp_formats_not_supported'
  | 'invalid_transaction_data';

/**
 * エラー応答の送信先。検証済みの `PresentationRequest` はそのまま渡せる（構造的に部分型）。
 *
 * 要求の解析に失敗した場合は検証済みの `PresentationRequest` が無いため、未検証の入力から
 * {@link errorTargetFromQuery} / {@link errorTargetFromJar} で最小限の送信先を作る。
 */
export interface PresentationErrorTarget {
  /** 送信先 URL（`response_uri`）。送信時に https・公開ホストを検査する。 */
  readonly responseUri: string;
  /** 要求の `state`。要求に無ければ付けない（応答にも載せない）。 */
  readonly state?: string;
  /** `direct_post` / `direct_post.jwt`。それ以外は送信時に `8035` で拒否する。 */
  readonly responseMode: string;
  /**
   * Verifier の `client_metadata`。`direct_post.jwt` の応答暗号化に使う。**信頼確立後**
   * （検証済みの `PresentationRequest` 由来）のときだけ渡す。未検証の入力からは読まない。
   */
  readonly clientMetadata?: Readonly<Record<string, unknown>>;
  /**
   * 要求の `nonce`。`direct_post.jwt` の ECDH-ES `apv`（`SHA-256(nonce)`）の導出元で、成功応答と同じ。
   * `clientMetadata` と同じく信頼確立後のときだけ渡す。無ければ暗号化せず平文で送る。
   */
  readonly nonce?: string;
}

/** 解析失敗を呼び出し側へ知らせる通知の中身（`onRequestRejected`）。 */
export interface RequestRejection {
  /** Verifier へ返す `error` 種別。 */
  readonly error: PresentationErrorCode;
  /** 送信先。未検証の入力から作るため `clientMetadata` を持たない（応答は常に平文）。 */
  readonly target: PresentationErrorTarget;
}

/** 解析失敗の通知フック。例外・戻り値は無視される（失敗の通知が解析結果を変えない）。 */
export type OnRequestRejected = (rejection: RequestRejection) => void;

/**
 * JAR 経路（`jarFailure`）の失敗理由 → `error`。`null` は送らない。
 *
 * - 取得前・取得失敗（`request_uri` の GET が成立していない）: 送信先が無いので送らない。
 * - `x5c`・Trust Anchor・署名・`alg`・`typ` / `exp`・`x509_hash`・`iss` / SAN / deep link の
 *   `client_id` 束縛: 署名・証明書の失敗として `invalid_request`。
 * - `response_uri` と `client_id` の origin 不一致・`client_id` が URL でない: `invalid_client`。
 * - `x509_hash` の `response_uri` が公開 https でない: 送信先として安全でないので送らない
 *   （`submitPresentationError` も同じ検査で `8035` にする）。
 */
export const JAR_FAILURE_ERRORS = {
  // 取得前・取得失敗（送信先なし）
  jar_trust_anchors_unconfigured: null,
  missing_request_uri: null,
  non_https_request_uri: null,
  fetch_failed: null,
  insecure_redirect: null,
  http_error: null,
  oversized_body: null,
  empty_request_object: null,
  // 呼び出し側の誤用（送信先が信頼できる形で存在しない）
  invalid_now: null,
  // 署名・証明書
  missing_x5c: 'invalid_request',
  invalid_x5c: 'invalid_request',
  rp_cert_untrusted: 'invalid_request',
  jar_signature_invalid: 'invalid_request',
  unsupported_jar_alg: 'invalid_request',
  jar_alg_not_advertised: 'invalid_request',
  jar_typ_mismatch: 'invalid_request',
  jar_request_expired: 'invalid_request',
  // `client_id` 束縛（署名者の同一性）
  jar_iss_client_id_mismatch: 'invalid_request',
  jar_client_id_mismatch: 'invalid_request',
  jar_san_client_id_mismatch: 'invalid_request',
  // `response_uri` と `client_id` の origin
  jar_client_id_not_url: 'invalid_client',
  jar_response_uri_domain_mismatch: 'invalid_client',
  // `x509_hash`
  jar_x509_hash_malformed: 'invalid_request',
  jar_x509_hash_mismatch: 'invalid_request',
  jar_x509_hash_self_signed_leaf: 'invalid_request',
  jar_x509_hash_trust_anchor_in_x5c: 'invalid_request',
  jar_x509_hash_san_origin_missing: 'invalid_request',
  jar_x509_hash_response_uri_origin_mismatch: 'invalid_request',
  jar_response_uri_not_public: null,
} as const satisfies Readonly<Record<string, PresentationErrorCode | null>>;

/** `jarFailure` が受け付ける失敗理由。 */
export type JarFailureReason = keyof typeof JAR_FAILURE_ERRORS;

/**
 * 直接形式・共通パース（`request-common.ts` / `dcql/` / `request-v2.ts` / `transaction_data` 抽出）の
 * 失敗理由 → `error`。`null` は送らない。
 *
 * `reason` を持たない 8030（必須パラメータ欠落・JSON 不正など）は {@link presentationErrorForFailure}
 * が `invalid_request` に倒す。
 */
export const REQUEST_FAILURE_ERRORS = {
  // 同期 API の拒否（呼び出し側が `parsePresentationRequest` を使う誤用）
  request_uri_reference: null,
  // `response_uri` 自体が送信先として安全でない（`submitPresentationError` も `8035` で拒否する）
  insecure_response_uri: null,
  non_public_response_uri: null,
  // `client_id` と `response_uri` の origin
  client_id_not_url: 'invalid_client',
  response_uri_client_id_mismatch: 'invalid_client',
  // 要求の欠陥
  unsupported_response_type: 'invalid_request',
  nonce_too_short: 'invalid_request',
  invalid_required_loa: 'invalid_request',
  verifier_client_id_mismatch: 'invalid_request',
  // DCQL 構文
  unsupported_dcql_member: 'invalid_request',
  invalid_claim_id: 'invalid_request',
  invalid_claim_sets: 'invalid_request',
  invalid_claim_path: 'invalid_request',
  invalid_trusted_authorities: 'invalid_request',
  invalid_credential_sets: 'invalid_request',
  invalid_credential_query_id: 'invalid_request',
  dcql_too_large: 'invalid_request',
  // `transaction_data`（パース時・抽出時）
  transaction_data_not_array: 'invalid_transaction_data',
  transaction_data_empty: 'invalid_transaction_data',
  transaction_data_entry_invalid: 'invalid_transaction_data',
  transaction_data_decode_failed: 'invalid_transaction_data',
  transaction_data_shape_invalid: 'invalid_transaction_data',
  transaction_data_type_invalid: 'invalid_transaction_data',
  transaction_data_credential_ids_invalid: 'invalid_transaction_data',
  transaction_data_hashes_alg_invalid: 'invalid_transaction_data',
  transaction_data_hashes_alg_unsupported: 'invalid_transaction_data',
} as const satisfies Readonly<Record<string, PresentationErrorCode | null>>;

/** 全失敗理由の対応表（JAR 経路 + 共通パース）。 */
const FAILURE_ERRORS: Readonly<Record<string, PresentationErrorCode | null>> = {
  ...JAR_FAILURE_ERRORS,
  ...REQUEST_FAILURE_ERRORS,
};

/**
 * 提示の組み立て中（要求は検証済み）に `8035` で `transaction_data` を束縛できなかった理由。
 * 利用者の同意との不一致（`10402`）は含めない（改ざんの疑いなので送らない）。
 */
const TRANSACTION_DATA_BINDING_REASONS: Readonly<Record<string, true>> = {
  transaction_data_unsupported_format: true,
  transaction_data_credential_unresolved: true,
  transaction_data_credential_ids_unmatched: true,
};

/** `VericertsError` の `context.reason`（文字列のときだけ）。 */
function reasonOf(failure: VericertsError): string | undefined {
  const reason =
    failure.context === undefined ? undefined : ownProperty<unknown>(failure.context, 'reason');
  return typeof reason === 'string' ? reason : undefined;
}

/**
 * 要求の解析失敗（8030）に対応する `error` 種別を返す。送らない失敗・解析失敗でない例外は `undefined`。
 *
 * `reason` を持たない 8030 は要求の欠陥（必須パラメータ欠落・JSON 不正）として `invalid_request`。
 * 対応表に無い `reason` は送らない（fail-closed）。
 */
export function presentationErrorForFailure(failure: unknown): PresentationErrorCode | undefined {
  if (
    !(failure instanceof VericertsError) ||
    failure.code !== ErrorCodes.OID4VP_REQUEST_PARSE_FAILED
  ) {
    return undefined;
  }
  const reason = reasonOf(failure);
  if (reason === undefined) {
    return 'invalid_request';
  }
  if (!Object.hasOwn(FAILURE_ERRORS, reason)) {
    return undefined;
  }
  return FAILURE_ERRORS[reason] ?? undefined;
}

/**
 * 要求の検証後・送信前の失敗（RP 認可の判定・提示の組み立て中）に対応する `error` 種別を返す。
 *
 * - `8050 FORMAT_NEGOTIATION_FAILED` → `vp_formats_not_supported`
 * - 未対応・不正な `transaction_data`（抽出の `8030`、束縛の `8035`）→ `invalid_transaction_data`
 * - RP 認可の拒否（`10310 RP_ACCESS_SCOPE_VIOLATION` / `10311 RP_ACCESS_PURPOSE_VIOLATION`）→ `access_denied`。
 *   要求自体は正しく、RP Access Certificate の認可スコープに照らして Wallet が開示を拒む判断なので、
 *   「要求の欠陥」の `invalid_request` ではなく拒否の `access_denied` で返す。`access_denied` は利用者の拒否・
 *   保持なしと区別されないため、Wallet の判定内訳（属性か purpose か）は Verifier へ漏れない。
 *
 * それ以外（利用者の同意との不一致 `10402` を含む）は送らない（`undefined`）。
 */
export function presentationErrorForPresentFailure(
  failure: unknown,
): PresentationErrorCode | undefined {
  if (!(failure instanceof VericertsError)) {
    return undefined;
  }
  if (failure.code === ErrorCodes.FORMAT_NEGOTIATION_FAILED) {
    return 'vp_formats_not_supported';
  }
  if (
    failure.code === ErrorCodes.RP_ACCESS_SCOPE_VIOLATION ||
    failure.code === ErrorCodes.RP_ACCESS_PURPOSE_VIOLATION
  ) {
    return 'access_denied';
  }
  if (failure.code === ErrorCodes.PRESENTATION_SUBMIT_FAILED) {
    const reason = reasonOf(failure);
    return reason !== undefined && Object.hasOwn(TRANSACTION_DATA_BINDING_REASONS, reason)
      ? 'invalid_transaction_data'
      : undefined;
  }
  return presentationErrorForFailure(failure) === 'invalid_transaction_data'
    ? 'invalid_transaction_data'
    : undefined;
}

/** 絶対 URL として読めるか（読めなければ送信先として使えない）。 */
function isAbsoluteUrl(value: string): boolean {
  try {
    new URL(value);
    return true;
  } catch {
    return false;
  }
}

/** 未検証の `response_uri` / `state` / `response_mode` から送信先を作る。作れなければ `undefined`。 */
function buildTarget(
  responseUri: unknown,
  state: unknown,
  responseMode: unknown,
): PresentationErrorTarget | undefined {
  if (typeof responseUri !== 'string' || !isAbsoluteUrl(responseUri)) {
    return undefined;
  }
  if (
    responseMode !== RESPONSE_MODE_DIRECT_POST &&
    responseMode !== RESPONSE_MODE_DIRECT_POST_JWT
  ) {
    return undefined;
  }
  return {
    responseUri,
    responseMode,
    // `state` は要求に無ければ付けない（RFC 6749 §4.1.2.1）。値はそのまま返す。
    ...(typeof state === 'string' && state.length > 0 ? { state } : {}),
  };
}

/**
 * 直接形式のクエリから送信先を取り出す（未検証）。
 *
 * @returns `response_uri` が文字列でない・`response_mode` が `direct_post` / `direct_post.jwt` でない
 *          ときは `undefined`（送れない）。
 */
export function errorTargetFromQuery(query: URLSearchParams): PresentationErrorTarget | undefined {
  return buildTarget(query.get('response_uri'), query.get('state'), query.get('response_mode'));
}

/**
 * **取得済み**の Request Object（コンパクト JWS）のペイロードから、署名を検証せずに送信先を取り出す。
 *
 * 取得（`request_uri` の GET）を送信のためにやり直さない。デコードできない JWS は `undefined`。
 */
export function errorTargetFromJar(jarJwt: string): PresentationErrorTarget | undefined {
  let payload: Record<string, unknown>;
  try {
    ({ payload } = decodeCompactJws(jarJwt));
  } catch {
    return undefined;
  }
  return buildTarget(
    ownProperty<unknown>(payload, 'response_uri'),
    ownProperty<unknown>(payload, 'state'),
    ownProperty<unknown>(payload, 'response_mode'),
  );
}

/**
 * 解析失敗をフックへ通知する。通知できる（フックあり・送信先あり・送る種別に対応する失敗）ときだけ呼ぶ。
 *
 * フックの例外（非同期関数の reject を含む）は握りつぶす。呼び出し側は元の失敗をそのまま投げる。
 */
export function notifyRequestRejected(
  hook: OnRequestRejected | undefined,
  failure: unknown,
  target: PresentationErrorTarget | undefined,
): void {
  if (typeof hook !== 'function' || target === undefined) {
    return;
  }
  const error = presentationErrorForFailure(failure);
  if (error === undefined) {
    return;
  }
  try {
    const returned: unknown = hook({ error, target });
    if (returned instanceof Promise) {
      returned.catch(() => undefined);
    }
  } catch {
    // フックの不具合で元の 8030 を覆わない。
  }
}
