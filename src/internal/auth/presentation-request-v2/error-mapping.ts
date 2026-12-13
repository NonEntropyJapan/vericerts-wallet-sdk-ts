/**
 * `processPresentationRequestV2` の失敗コードの割り当て。
 *
 * `parsePresentationRequest` は取得・署名検証・構造検証のどの失敗も `OID4VP_REQUEST_PARSE_FAILED`（8030）で
 * 返す。V2 の呼び出し側は「Verifier の署名・信頼が成立しない」と「要求の構造が不正」を区別して扱うため、
 * `context.reason` に応じて割り当て直す。
 *
 * | 元の 8030 の `reason` | V2 のコード |
 * | --- | --- |
 * | JAR の署名・信頼検証（`JAR_VERIFICATION_REASONS`） | `4006` `JAR_SIGNATURE_INVALID` |
 * | 取得失敗・Trust Anchor 未設定・不正な呼び出し（`UNRESOLVED_REASONS`） | `8030`（そのまま） |
 * | 上記以外（`reason` 無しを含む。必須欠落・型不正・`transaction_data` / `dcql_query` の構造不正） | `4005` `PRES_REQ_V2_SCHEMA_INVALID` |
 *
 * 取得失敗と Trust Anchor 未設定は署名検証の失敗ではない（要求の中身を一度も検証していない）ので `8030` に残す。
 * 8030 以外のエラーと、`VericertsError` でない例外は割り当て直さず、そのまま返す。
 *
 * `context` には元の `reason`（固定の識別子）だけを引き継ぐ。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { ownProperty } from '../../prototype-safety/own-property.js';

/** JAR の署名・信頼検証（`jar/` の `verifyJarSignature` 以降）が付ける `reason`。`4006` にする。 */
const JAR_VERIFICATION_REASONS: ReadonlySet<string> = new Set([
  'missing_x5c',
  'invalid_x5c',
  'unsupported_jar_alg',
  'jar_alg_not_advertised',
  'jar_signature_invalid',
  'rp_cert_untrusted',
  'jar_iss_client_id_mismatch',
  'jar_client_id_mismatch',
  'jar_client_id_not_url',
  'jar_response_uri_domain_mismatch',
  'jar_san_client_id_mismatch',
  'jar_typ_mismatch',
  'jar_request_expired',
  'jar_x509_hash_malformed',
  'jar_x509_hash_mismatch',
  'jar_response_uri_not_public',
  'jar_x509_hash_san_origin_missing',
  'jar_x509_hash_response_uri_origin_mismatch',
  'jar_x509_hash_self_signed_leaf',
  'jar_x509_hash_trust_anchor_in_x5c',
]);

/** 要求の中身を検証する前の失敗（取得・設定・呼び出し側の入力）。`8030` のまま返す。 */
const UNRESOLVED_REASONS: ReadonlySet<string> = new Set([
  'missing_request_uri',
  'non_https_request_uri',
  'fetch_failed',
  'insecure_redirect',
  'http_error',
  'oversized_body',
  'empty_request_object',
  'jar_trust_anchors_unconfigured',
  'invalid_now',
  'request_uri_reference',
]);

/** `8030` の `context.reason`（固定識別子）。無ければ `undefined`。 */
function reasonOf(error: VericertsError): string | undefined {
  const reason =
    error.context === undefined ? undefined : ownProperty<unknown>(error.context, 'reason');
  return typeof reason === 'string' ? reason : undefined;
}

/** `reason` を引き継いだ新しい `VericertsError`。 */
function reassign(
  code: typeof ErrorCodes.JAR_SIGNATURE_INVALID | typeof ErrorCodes.PRES_REQ_V2_SCHEMA_INVALID,
  reason: string | undefined,
): VericertsError {
  return new VericertsError(code, reason === undefined ? undefined : { context: { reason } });
}

/**
 * `parsePresentationRequest` が投げたエラーを V2 のコードへ割り当て直す。
 *
 * @param error `parsePresentationRequest` が投げた値。
 * @returns 割り当て直した `VericertsError`。対象外のエラーは同じ値。
 */
export function assignV2ErrorCode(error: unknown): unknown {
  if (!(error instanceof VericertsError) || error.code !== ErrorCodes.OID4VP_REQUEST_PARSE_FAILED) {
    return error;
  }
  const reason = reasonOf(error);
  if (reason !== undefined && UNRESOLVED_REASONS.has(reason)) {
    return error;
  }
  return reassign(
    reason !== undefined && JAR_VERIFICATION_REASONS.has(reason)
      ? ErrorCodes.JAR_SIGNATURE_INVALID
      : ErrorCodes.PRES_REQ_V2_SCHEMA_INVALID,
    reason,
  );
}

/**
 * 要求の一部（`presentation_definition`）の構造検証が投げたエラーを `4005` にする。
 * `8030` 以外・`VericertsError` でない例外は同じ値を返す。
 */
export function rejectAsInvalidSchema(error: unknown): unknown {
  if (!(error instanceof VericertsError) || error.code !== ErrorCodes.OID4VP_REQUEST_PARSE_FAILED) {
    return error;
  }
  return reassign(ErrorCodes.PRES_REQ_V2_SCHEMA_INVALID, reasonOf(error));
}
