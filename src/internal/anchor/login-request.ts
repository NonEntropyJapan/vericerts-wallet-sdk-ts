/**
 * Anchor ログイン要求が、設定したアンカー宛てかの確認。
 *
 * `parseSIOPv2Request` は `client_id` と `redirect_uri` が同一 origin であることまでしか見ない（要求は署名なしで、
 * QR / Deep Link から来る）。ここで、その origin が接続先のアンカーであることを確かめ、別の RP に ID Token / VP Token を
 * 返してしまうのを防ぐ。
 */

import { parseSIOPv2Request } from '../auth/siop/parse.js';
import { ErrorCodes, VericertsError } from '../errors.js';
import { comparableOrigin } from '../https-url.js';
import { isNonBlankString } from '../prototype-safety/non-empty-string.js';
import { ownProperty } from '../prototype-safety/own-property.js';

/**
 * 要求（URI / JSON オブジェクト）から `response_uri` を読む。載っていなければ `undefined`。
 * 載っているのに文字列でない・空白のみのものは、検査を素通りさせないよう `null`（= 不正）で返す。
 */
function responseUriOf(
  request: string | Readonly<Record<string, unknown>>,
): string | null | undefined {
  const value =
    typeof request === 'string'
      ? (new URLSearchParams(request.slice(request.indexOf('?') + 1)).get('response_uri') ??
        undefined)
      : ownProperty<unknown>(request, 'response_uri');
  if (value === undefined || value === null) return undefined;
  return isNonBlankString(value) ? value : null;
}

function mismatch(reason: string): VericertsError {
  return new VericertsError(ErrorCodes.SIOPV2_REQUEST_PARSE_FAILED, { context: { reason } });
}

/**
 * 要求の応答先（`redirect_uri`、あれば `response_uri`）と `client_id` の origin が `anchorOrigin` と一致することを確かめる。
 *
 * 検査と実際の処理（`processSIOPv2Request`）は要求を別々に読む。呼び出し側は、同じ（読むたびに値が変わらない）要求を
 * 両方へ渡すこと。
 *
 * @param anchorOrigin 検査済みのアンカー origin（`createAnchorConnection` が正規化済みであることを確かめている）。
 * @throws 要求の解析失敗・origin 不一致（VericertsError、code `4001`。`context.reason` に不一致の項目名だけを載せる）。
 */
export function assertAnchorLoginRequest(
  anchorOrigin: string,
  request: string | Readonly<Record<string, unknown>>,
): void {
  const parsed = parseSIOPv2Request(request);
  if (comparableOrigin(parsed.redirectUri) !== anchorOrigin) {
    throw mismatch('anchor_redirect_uri_origin_mismatch');
  }
  if (comparableOrigin(parsed.clientId) !== anchorOrigin) {
    throw mismatch('anchor_client_id_origin_mismatch');
  }
  const responseUri = responseUriOf(request);
  if (responseUri === null) throw mismatch('anchor_response_uri_invalid');
  if (responseUri !== undefined && comparableOrigin(responseUri) !== anchorOrigin) {
    throw mismatch('anchor_response_uri_origin_mismatch');
  }
}
