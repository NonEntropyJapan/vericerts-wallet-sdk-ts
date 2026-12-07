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
 *   DCQL として不正・評価できない条件（`credential_sets` 等）を含む場合は `parseDcqlQuery` の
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
  return parseDcqlQuery(value as Record<string, unknown>);
}
