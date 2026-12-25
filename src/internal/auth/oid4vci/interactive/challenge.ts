/**
 * Authorization Challenge Endpoint への POST（OAuth 2.0 for First-Party Applications §5）。
 *
 * 例外の `context` は固定識別子のみ。要求・応答の本文（`auth_session`・認可コード・VP Token）と
 * URL を載せない。
 *
 * @experimental
 */

import { ErrorCodes, VericertsError } from '../../../errors.js';
import { resolveInjectedFetch } from '../../../fetch-di.js';
import { discardBody, readBodyWithinLimit } from '../../../http/body-limit.js';
import { isRedirectedResponse } from '../../../http/public-https-url.js';
import { parseJsonWithoutPrototype } from '../../../prototype-safety/parse-json.js';

/** Challenge Request のタイムアウト（ミリ秒）。Token Request と同じ 30 秒。 */
const CHALLENGE_TIMEOUT_MS = 30_000;

/** IA フローの失敗（`TOKEN_REQUEST_FAILED`）。`reason` は固定識別子。 */
export function interactiveFailure(reason: string): VericertsError {
  return new VericertsError(ErrorCodes.TOKEN_REQUEST_FAILED, { context: { reason } });
}

/** ステータスと、プロトタイプを持たない JSON object の本文。 */
export interface ChallengeResponse {
  readonly status: number;
  readonly body: object;
}

/**
 * `params` を `application/x-www-form-urlencoded` で POST する。
 *
 * @param endpoint 検証済み（公開 HTTPS）の Authorization Challenge Endpoint。
 * @param fetchSource `fetchImpl` を読み取る DI 元。
 * @throws 通信失敗・タイムアウト（`3004`）、リダイレクトと JSON object でない本文（`8010`）。
 */
export async function postAuthorizationChallenge(
  endpoint: string,
  params: URLSearchParams,
  fetchSource: object,
): Promise<ChallengeResponse> {
  const { doFetch, receiver } = resolveInjectedFetch(fetchSource);
  const controller = new AbortController();
  // 本文の読了までを 1 つのタイムアウトで覆う。
  const timer = setTimeout(() => controller.abort(), CHALLENGE_TIMEOUT_MS);
  let response: Response | undefined;
  try {
    try {
      response = await doFetch.call(receiver, endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
        },
        body: params.toString(),
        redirect: 'manual', // 3xx に追従して auth_session や VP Token を別ホストへ送らない
        signal: controller.signal,
      });
    } catch {
      throw new VericertsError(ErrorCodes.ISSUER_COMMUNICATION_FAILED);
    }
    if (isRedirectedResponse(response)) {
      throw interactiveFailure('redirected_response');
    }
    let body: unknown;
    try {
      const text = await readBodyWithinLimit(response);
      body = text === undefined ? undefined : parseJsonWithoutPrototype(text);
    } catch {
      body = undefined;
    }
    if (typeof body !== 'object' || body === null || Array.isArray(body)) {
      throw interactiveFailure('invalid_challenge_response');
    }
    return { status: response.status, body };
  } finally {
    clearTimeout(timer);
    discardBody(response);
  }
}
