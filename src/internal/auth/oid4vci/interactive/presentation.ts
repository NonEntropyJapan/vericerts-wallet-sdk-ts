/**
 * `openid4vp_request`（§6.2.1.1）の検証と、SD-JWT VC の VP Token 構築。
 *
 * 要求は Digital Credentials API 形（OID4VP Appendix A）で `response_uri` を持たないため、
 * リダイレクト系の `parseAuthorizationRequest` は使わず、ここで必要なメンバだけを検査する。
 * 本 PoC は未署名の要求だけを扱う。未署名の要求は Appendix A.3.5 の `aud` 束縛により、
 * 別の AS へ転送された要求への提示を AS 側が拒否できる（§6.2.1.5）。
 *
 * @experimental
 */

import { isAcceptedSdJwtVcTyp } from '../../../credential/sdjwt/typ.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { ownProperty } from '../../../prototype-safety/own-property.js';
import { type DcqlQuery, parseDcqlQuery } from '../../dcql/dcql.js';
import { buildVPToken, type SdJwtPresentationInput } from '../../oid4vp/oid4vp.js';
import type { VpToken } from '../../oid4vp/vp-token.js';
import { MIN_NONCE_LENGTH } from '../../request-common.js';
import { IA_AUDIENCE_PREFIX, IA_RESPONSE_MODE_POST } from './constants.js';

/** 検証済みの提示要求。 */
export interface InteractivePresentationQuery {
  readonly dcqlQuery: DcqlQuery;
  readonly nonce: string;
  readonly audience: string;
}

function requestFailure(reason: string): VericertsError {
  return new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED, { context: { reason } });
}

/**
 * `openid4vp_request` を検証し、提示に必要な値を取り出す。
 *
 * @param value AS 応答の `openid4vp_request`（未検証）。
 * @param challengeEndpoint 提示の送信先。derived origin（RFC 6454）を `aud` と `expected_origins` に使う。
 * @throws 署名付き要求・`ia_post` 以外・SD-JWT VC 以外の要求などを含む不正（`8030`）。
 */
export function parseInteractivePresentationRequest(
  value: unknown,
  challengeEndpoint: string,
): InteractivePresentationQuery {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw requestFailure('invalid_openid4vp_request');
  }
  const member = (key: string): unknown => ownProperty<unknown>(value, key);
  if (member('request') !== undefined) {
    // 署名を検証せずに中身を使わない。
    throw requestFailure('signed_request_unsupported');
  }
  if (member('response_type') !== 'vp_token') {
    throw requestFailure('unsupported_response_type');
  }
  if (member('response_mode') !== IA_RESPONSE_MODE_POST) {
    throw requestFailure('unsupported_response_mode');
  }
  const nonce = member('nonce');
  if (typeof nonce !== 'string' || nonce.length < MIN_NONCE_LENGTH) {
    throw requestFailure('nonce_too_short');
  }
  const origin = new URL(challengeEndpoint).origin;
  const expectedOrigins = member('expected_origins');
  if (
    expectedOrigins !== undefined &&
    !(
      Array.isArray(expectedOrigins) &&
      expectedOrigins.length === 1 &&
      expectedOrigins[0] === origin
    )
  ) {
    throw requestFailure('expected_origins_mismatch');
  }
  // 束縛できないまま無視すると、取引内容と結び付かない提示を送ってしまう。
  if (member('transaction_data') !== undefined) {
    throw requestFailure('transaction_data_unsupported');
  }
  const rawQuery = member('dcql_query');
  if (typeof rawQuery !== 'object' || rawQuery === null || Array.isArray(rawQuery)) {
    throw requestFailure('missing_dcql_query');
  }
  const dcqlQuery = parseDcqlQuery(rawQuery as Record<string, unknown>);
  if (!dcqlQuery.credentials.every((query) => isAcceptedSdJwtVcTyp(query.format))) {
    throw requestFailure('non_sd_jwt_query');
  }
  return { dcqlQuery, nonce, audience: `${IA_AUDIENCE_PREFIX}${origin}` };
}

/**
 * 呼び出し側が選んだ SD-JWT VC から、要求の `nonce` と IA の `aud` を束縛した DCQL 形の VP Token を作る。
 *
 * @throws SD-JWT VC 以外の入力（`8050`）、VP Token の構築失敗（`buildVPToken` と同じ）。
 */
export function buildInteractiveVpToken(
  query: InteractivePresentationQuery,
  challengeEndpoint: string,
  inputs: readonly SdJwtPresentationInput[],
): VpToken {
  if (
    !Array.isArray(inputs) ||
    !inputs.every(
      (input) =>
        typeof input === 'object' &&
        input !== null &&
        isAcceptedSdJwtVcTyp(ownProperty<string>(input, 'format')),
    )
  ) {
    throw new VericertsError(ErrorCodes.FORMAT_NEGOTIATION_FAILED, {
      context: { reason: 'non_sd_jwt_presentation' },
    });
  }
  return buildVPToken(
    {
      responseType: 'vp_token',
      clientId: query.audience,
      responseMode: IA_RESPONSE_MODE_POST,
      responseUri: challengeEndpoint,
      nonce: query.nonce,
      state: '',
      dcqlQuery: query.dcqlQuery,
    },
    inputs,
  );
}
