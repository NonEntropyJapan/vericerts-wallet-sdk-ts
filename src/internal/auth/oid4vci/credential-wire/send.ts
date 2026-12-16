/**
 * Credential Endpoint への POST の共通送信層。
 *
 * 単一受領（`requestCredential`）と Batch 受領（`requestBatchCredentials`）が同じ送信規則を使う
 * （経路ごとに書き写すと、片方だけ HTTPS 検査・DPoP の fail-closed・リダイレクト拒否・タイムアウトが
 * 抜ける）。本文の組み立てと応答の読み取りだけを呼び出し側が与え、送信そのものは本関数が担う。
 *
 * 手順は `requestCredential` の JSDoc（`oid4vci.ts`）のとおり。本文の組み立て（`buildBody`）は
 * HTTPS 検査の**後**に呼ぶ（検査前に本文の不備で落ちても、エンドポイントの検査結果は変わらない）。
 *
 * セキュリティ上の注意:
 * - `options` のメンバは**分割代入で読まない**（`fetchImpl` は鎖読みだと汚染値へ委譲され、access_token ごと渡る）。
 *   純データは own 限定、`fetchImpl` は `resolveInjectedFetch` で読む。
 * - 例外メッセージや `context` に access_token・VC 本文・proof JWT を含めない。
 */

import { ErrorCodes, VericertsError } from '../../../errors.js';
import { resolveInjectedFetch } from '../../../fetch-di.js';
import { discardBody } from '../../../http/body-limit.js';
import { isPublicHttpsUrl, isRedirectedResponse } from '../../../http/public-https-url.js';
import { correlationHeaders, readCorrelationContext } from '../../../observability/correlation.js';
import { ownProperty } from '../../../prototype-safety/own-property.js';
import { readDpopRebuilder, sendWithDpopNonceRetry } from '../dpop-nonce/index.js';
import type { RequestCredentialOptions } from '../oid4vci.js';
import { resolveCredentialAuthHeaders } from '../oid4vci-credential-auth.js';

/** VC 受信のための HTTP タイムアウト（ミリ秒）。発行者通信は他メソッドと揃えて 10 秒。 */
const CREDENTIAL_REQUEST_TIMEOUT_MS = 10_000;

/** 送信層が読む `RequestCredentialOptions` のメンバ（本文に関わるもの以外）。 */
export type CredentialTransportOptions = Pick<
  RequestCredentialOptions,
  | 'credentialEndpoint'
  | 'accessToken'
  | 'dpop'
  | 'rebuildDpop'
  | 'tokenType'
  | 'correlationContext'
  | 'fetchImpl'
>;

/**
 * Credential Endpoint へ本文を POST し、応答を `readBody` で読み取って返す。
 *
 * @param options エンドポイント・access_token・DPoP・相関 ID・`fetch` 差し替え。
 * @param buildBody 本文（JSON 文字列）の組み立て。HTTPS 検査の後に 1 回だけ呼ぶ。
 * @param readBody 2xx を確認済みの応答の読み取り（本文の読み出しはタイムアウトの内側で行う）。
 * @returns `readBody` の結果。
 * @throws 通信失敗・タイムアウト（code `3004`）、非 HTTPS・HTTP エラー・リダイレクト・DPoP proof 欠落・
 *         応答不正（code `8020`）の場合（VericertsError）。
 */
export async function sendCredentialRequest<T>(
  options: CredentialTransportOptions,
  buildBody: () => string,
  readBody: (response: Response) => Promise<T>,
): Promise<T> {
  const { credentialEndpoint, accessToken } = options;
  // `fetchImpl` は分割代入（＝鎖読み）で取り出さない。読み分けとレシーバ束ね直しの根拠は `internal/fetch-di.ts`。
  const { doFetch, receiver } = resolveInjectedFetch(options);

  // `Authorization` / `DPoP` ヘッダの決定（own 限定読み・空 proof の拒否・DPoP 束縛トークンの
  // fail-closed）は `oid4vci-credential-auth.ts` に集約する。
  const authHeaders = resolveCredentialAuthHeaders(options, accessToken);
  // 相関 ID も純データなので own 限定で 1 回だけ読む。形が壊れていれば未指定として扱う。
  const correlationContext = readCorrelationContext(options);

  // access_token（Bearer）を平文で送らないため、HTTPS 以外のエンドポイントは拒否する
  // （did:web 解決と同じく cleartext での秘匿情報漏えいを防ぐ）。URL として不正な場合も拒否。
  if (!isPublicHttpsUrl(credentialEndpoint)) {
    throw new VericertsError(ErrorCodes.CREDENTIAL_REQUEST_FAILED);
  }

  const body = buildBody();

  const controller = new AbortController();
  // 本文の読み出しまでを 1 つのタイムアウトで覆う（`clearTimeout` は本文読了後）。ヘッダだけ先に
  // 返して本文を引き延ばす Issuer に無限に待たないため（`internal/http/fetch-json.ts` の不変条件）。
  const timer = setTimeout(() => controller.abort(), CREDENTIAL_REQUEST_TIMEOUT_MS);
  // 読まずに失敗へ倒す経路でも本文を解放できるよう、`finally` から見える位置で宣言する。
  let response: Response | undefined;
  try {
    try {
      // `use_dpop_nonce`（RFC 9449 §9）なら nonce 付き proof で 1 回だけ再送。fetch は取り出し元をレシーバに束ねて呼ぶ。
      response = await sendWithDpopNonceRetry(
        (dpopProof) =>
          doFetch.call(receiver, credentialEndpoint, {
            method: 'POST',
            headers: {
              ...authHeaders,
              ...(dpopProof === undefined ? {} : { DPoP: dpopProof }),
              'Content-Type': 'application/json',
              Accept: 'application/json',
              // 相関 ID を指定したときだけヘッダを送る。
              ...correlationHeaders(correlationContext),
            },
            body,
            redirect: 'manual', // 3xx に追従して access_token / DPoP を別ホストへ再送しない
            signal: controller.signal,
          }),
        ownProperty<string>(authHeaders, 'DPoP'),
        readDpopRebuilder(options),
      );
    } catch {
      // ネットワークエラー / タイムアウト（abort）。詳細は秘密を含み得るため正規化する。
      throw new VericertsError(ErrorCodes.ISSUER_COMMUNICATION_FAILED);
    }
    if (!response.ok || isRedirectedResponse(response)) {
      // HTTP エラー（invalid_proof / invalid_grant / authorization_pending 等）・リダイレクト。
      throw new VericertsError(ErrorCodes.CREDENTIAL_REQUEST_FAILED);
    }
    return await readBody(response);
  } finally {
    clearTimeout(timer);
    // 本文を読まずに throw した経路が接続を掴んだまま残らないようにする（読了後は no-op）。
    discardBody(response);
  }
}
