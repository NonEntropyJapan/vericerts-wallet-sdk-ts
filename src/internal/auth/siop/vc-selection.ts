/**
 * SIOPv2 ログインが `dcql_query` で求めた VC を、呼び出し側が渡した VC（JWT-VC）で満たせるか確かめる。
 *
 * 要求に `dcql_query` が無ければ何もしない（VC は載せない）。あるのに VC が渡されない・合致しない場合は
 * `3080`（`VC_REQUIREMENT_MISMATCH`）で失敗させ、VC なしの VP に縮退させない（RP に黙って別物を渡さない）。
 *
 * セキュリティ上の注意: 例外メッセージ・`context` に VC 本文・クレーム値を含めない。
 */

import { decodeCompactJws } from '../../credential/vc/jws.js';
import { jwtVcBodyOf } from '../../credential/vc/jwt-vc-body.js';
import type { VerifiableCredential } from '../../credential/vc/vc.js';
import { ErrorCodes, VericertsError } from '../../errors.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import { type DcqlQuery, evaluateDcql, type QueryableCredential } from '../dcql/dcql.js';
import { toQueryableFromVc } from '../matcher.js';
import type { SIOPv2Request } from './types.js';

function mismatch(reason: string): VericertsError {
  return new VericertsError(ErrorCodes.VC_REQUIREMENT_MISMATCH, { context: { reason } });
}

/**
 * JWT-VC（コンパクト JWS）を DCQL 評価用（`jwt_vc_json`）へ正規化する。署名は検証しない（保持 VC は受領時に検証済み）。
 * 原本を `raw` として渡し、JWS ヘッダ `x5c` から DCQL `trusted_authorities`（`aki`）の照合に使う AKI を載せる。
 */
function toQueryable(credential: string): QueryableCredential {
  let payload: Record<string, unknown>;
  try {
    payload = decodeCompactJws(credential).payload;
  } catch {
    throw mismatch('credential_malformed');
  }
  const { body } = jwtVcBodyOf(payload);
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    throw mismatch('credential_malformed');
  }
  return toQueryableFromVc(body as VerifiableCredential, undefined, credential);
}

/**
 * 要求の `dcql_query` を満たす VC を返す。要求に `dcql_query` が無ければ `undefined`（VC は載せない）。
 *
 * 渡された VC は、`dcql_query` の**すべての**要件（`credentials[i]`）に合致しなければならない（1 件でも満たさない
 * 要件があれば、その要件に対して提示できる VC が無いので失敗させる）。
 *
 * @param request パース済みの `SIOPv2Request`。
 * @param credential 呼び出し側が提示する VC（JWT-VC の compact 文字列）。
 * @throws `dcql_query` があるのに VC が無い・JWT-VC として読めない・要件に合致しない場合（VericertsError、code `3080`）。
 *   要求 format が SDK 未対応なら `8050`（`evaluateDcql`）。
 */
export function selectCredentialForRequest(
  request: SIOPv2Request,
  credential: unknown,
): string | undefined {
  const query = ownProperty<DcqlQuery>(request, 'dcqlQuery');
  if (query === undefined) return undefined;
  if (credential === undefined) throw mismatch('credential_missing');
  if (typeof credential !== 'string') throw mismatch('credential_malformed');
  const matched = new Set(
    evaluateDcql(query, [toQueryable(credential)]).map((match) => match.queryId),
  );
  if (!query.credentials.every((requirement) => matched.has(requirement.id))) {
    throw mismatch('credential_not_matching');
  }
  return credential;
}
