/**
 * SIOPv2 Authorization Request の `dcql_query` パラメータの解析。
 *
 * `vp_token` を要求するログインが運営 VC などを求めるときの問い合わせ本文を、既存の DCQL パーサー
 * （`dcql/dcql-parse.ts`）で `DcqlQuery` へ展開する。評価（保持 VC との突き合わせ）は `vc-selection.ts`。
 *
 * セキュリティ上の注意: 例外メッセージ・`context` に問い合わせの内容を含めない。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { isNonBlankString } from '../../prototype-safety/non-empty-string.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import { parseJsonWithoutPrototype } from '../../prototype-safety/parse-json.js';
import type { DcqlQuery } from '../dcql/dcql.js';
import { parseDcqlQuery } from '../dcql/dcql-parse.js';

function malformed(reason: string): VericertsError {
  return new VericertsError(ErrorCodes.SIOPV2_REQUEST_PARSE_FAILED, { context: { reason } });
}

/**
 * `dcql_query` の値（URI 形式は JSON 文字列、JSON オブジェクト形式はオブジェクトまたは JSON 文字列）を展開する。
 * 省略・`null`・空白のみの文字列は「載っていない」として `undefined`。
 *
 * @throws JSON 構文不正・JSON オブジェクトでない場合（VericertsError、code `4001`）。
 *   DCQL として不正・SIOP 経路で評価できない条件（`credential_sets`・`multiple: true`・`trusted_authorities`。
 *   `reason: 'unsupported_dcql_member'`）を含む場合は `parseDcqlQuery` の
 *   `8030`（`OID4VP_REQUEST_PARSE_FAILED`）をそのまま返す。
 */
export function parseDcqlQueryParam(raw: unknown): DcqlQuery | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw === 'string' && !isNonBlankString(raw)) return undefined;
  let value: unknown = raw;
  if (typeof raw === 'string') {
    try {
      value = parseJsonWithoutPrototype(raw);
    } catch {
      throw malformed('dcql_query_json');
    }
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw malformed('dcql_query_shape');
  }
  const query = parseDcqlQuery(value as Record<string, unknown>);
  // SIOP ログイン経路の評価（`vc-selection.ts`）は全 Credential Query の AND で、`credential_sets` の選択肢・
  // `required: false` も `multiple: true` も扱わない（#31 の D1 で「今のまま」）。黙って AND に倒すと要求を取り違えるので、
  // 従来どおり `unsupported_dcql_member` で拒否する。DCQL 形の応答・選択を持つのは OID4VP / EUDI の提示だけである。
  // `trusted_authorities`（aki）も同じ扱い: 評価には保持 VC の `x5c`（raw）が要るが、SIOP 経路は raw を渡さないので、
  // 通すと必ず合致なし（3080）になり要求を取り違える。
  if (
    ownProperty<unknown>(query, 'credential_sets') !== undefined ||
    query.credentials.some(
      (credential) =>
        ownProperty<unknown>(credential, 'multiple') === true ||
        ownProperty<unknown>(credential, 'trusted_authorities') !== undefined,
    )
  ) {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED, {
      context: { reason: 'unsupported_dcql_member' },
    });
  }
  return query;
}
