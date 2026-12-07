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

/** 要求（URI / JSON オブジェクト）から `response_uri` を読む。無い・空白のみは `undefined`。 */
function responseUriOf(request: string | Readonly<Record<string, unknown>>): string | undefined {
  if (typeof request === 'string') {
    const query = request.slice(request.indexOf('?') + 1);
    const value = new URLSearchParams(query).get('response_uri');
    return isNonBlankString(value) ? value : undefined;
  }
  const value = ownProperty<unknown>(request, 'response_uri');
  return isNonBlankString(value) ? value : undefined;
}

function mismatch(reason: string): VericertsError {
  return new VericertsError(ErrorCodes.SIOPV2_REQUEST_PARSE_FAILED, { context: { reason } });
}

/**
 * 要求の応答先（`redirect_uri`、あれば `response_uri`）と `client_id` の origin が `anchorOrigin` と一致することを確かめる。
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
  if (responseUri !== undefined && comparableOrigin(responseUri) !== anchorOrigin) {
    throw mismatch('anchor_response_uri_origin_mismatch');
  }
}
