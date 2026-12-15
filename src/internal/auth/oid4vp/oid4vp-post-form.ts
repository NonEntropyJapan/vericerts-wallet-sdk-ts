/**
 * OID4VP の `direct_post` / `direct_post.jwt` 向けフォーム POST の共有部。
 *
 * 成功応答（`oid4vp-submit.ts` の `submitPresentation`）とエラー応答（`oid4vp-submit-error.ts` の
 * `submitPresentationError`）が同じ送信先の安全規則を使うよう、`response_uri` の検査・
 * リダイレクト不追従・失敗の正規化・タイムアウトをここへ集約する。本文の組み立てと 2xx 応答の
 * 扱いは呼び出し側が決める。
 *
 * セキュリティ上の注意:
 * - `response_uri` は `https` のみ許可する。平文 HTTP に VP Token を載せると TLS 保護なしで漏洩する。
 *   `did:web`（`method-web.ts`）や JSON Schema 取得（`json-schema/fetch-document.ts`）と同じく、
 *   loopback などの開発向け例外は設けない。
 * - **リダイレクトに追従しない**。送信先は `request.ts` が `client_id` と origin 一致を
 *   検証した `response_uri` に固定されるべきで、Verifier が返す 307/308 に追従すると同じ本文
 *   （VP Token）が任意のオリジンへ再送され、パース時のオリジン検査が完全に無効化される。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { resolveInjectedFetch } from '../../fetch-di.js';
import { discardBody } from '../../http/body-limit.js';
import { isPublicHttpsUrl } from '../../http/public-https-url.js';
import { correlationHeaders, readCorrelationContext } from '../../observability/correlation.js';

/** `response_uri` に要求するスキーム。 */
const HTTPS_PROTOCOL = 'https:';

/**
 * VP Token 送信の `fetch` 差し替えシーム。
 *
 * OID4VCI 側の `FetchLike`（`oid4vci/oid4vci.ts`）と別型なのは、本経路がリダイレクト
 * 不追従を成立させるために `redirect` を必ず渡すためである。注入側にも「3xx に追従してはならない」
 * ことを型で伝える意図があり、揺れではない。指定を無視した実装に備えて `assertNotRedirected` が
 * 最終 URL の origin を再検査する多層防御は従来どおり効く。
 */
export type SubmitFetchLike = (
  input: string,
  init: {
    method: string;
    headers: Record<string, string>;
    body: string;
    redirect: RequestRedirect;
    signal: AbortSignal;
  },
) => Promise<Response>;

/** 送信失敗（8035）を組み立てる。`reason` は秘密を含まない固定識別子のみ。 */
function submitFailed(reason?: string): VericertsError {
  return new VericertsError(
    ErrorCodes.PRESENTATION_SUBMIT_FAILED,
    reason !== undefined ? { context: { reason } } : undefined,
  );
}

/**
 * `response_uri` が公開ホスト宛の https 絶対 URL であることを検証し、その origin を返す。
 *
 * `request.ts` のパース時検査を通っていない `PresentationRequest`（呼び出し側が手組みした場合や、
 * パース後に差し替えられた場合）でも平文 HTTP へ VP Token を送らないための多層防御。
 *
 * @throws 絶対 URL でない / スキームが `https` でない / 非公開ホスト宛の場合（VericertsError、code `8035`）。
 */
function assertSecureResponseUri(responseUri: string): string {
  let url: URL;
  try {
    url = new URL(responseUri);
  } catch {
    throw submitFailed('invalid_response_uri');
  }
  if (url.protocol !== HTTPS_PROTOCOL) {
    throw submitFailed('insecure_response_uri');
  }
  // Verifier（相手）が選ぶ URL へ VP Token を POST するため、ループバック / プライベート /
  // リンクローカル宛（SSRF）も拒否する。
  if (!isPublicHttpsUrl(responseUri)) {
    throw submitFailed('non_public_response_uri');
  }
  return url.origin;
}

/**
 * レスポンスがリダイレクトでないこと・最終 URL が `response_uri` の origin から動いていないことを
 * 検証する。
 *
 * `redirect: 'manual'` の返り方は実装差がある（ブラウザは `type='opaqueredirect'` / `status=0`、
 * Node・Bun は 3xx をそのまま返す）。いずれも「追従しなかった」ものとして失敗させ、VP Token を
 * 再送しない。加えて、注入された fetch 実装が `redirect` 指定を無視した場合に備え、最終 URL の
 * origin も再検査する（`json-schema/fetch-document.ts` と同じ多層防御）。
 *
 * @throws 3xx 応答 / 最終 URL の origin 不一致の場合（VericertsError、code `8035`）。
 */
function assertNotRedirected(response: Response, expectedOrigin: string): void {
  if (response.type === 'opaqueredirect' || (response.status >= 300 && response.status < 400)) {
    throw submitFailed('redirect_not_followed');
  }
  // 構築済み `Response`（テスト等）では `url` が空文字列になる。その場合は追加検査を行わない。
  if (response.url.length > 0 && finalOrigin(response.url) !== expectedOrigin) {
    throw submitFailed('response_uri_origin_changed');
  }
}

/** 最終 URL の origin を取り出す。パース不能なら `undefined`（＝不一致扱い）。 */
function finalOrigin(url: string): string | undefined {
  try {
    return new URL(url).origin;
  } catch {
    return undefined;
  }
}

/** {@link postFormTo} の送信方針。 */
export interface PostFormSettings<T> {
  /** 本文の読み出し完了までを覆うタイムアウト（ミリ秒）。 */
  readonly timeoutMs: number;
  /**
   * 呼び出し側の `correlationContext` を `traceparent` / `X-Request-Id` ヘッダで伝播するか。
   * 信頼を確立していない送信先へは `false`（相関 ID を渡さない）。
   */
  readonly correlation: boolean;
  /** 2xx 応答の扱い。呼び出し後に本文は解放される。 */
  readonly onOk: (response: Response) => Promise<T>;
}

/**
 * 組み立て済みフォーム本文を `response_uri` へ POST する。
 *
 * 非 https・非公開ホストの `response_uri`・リダイレクト応答・非 2xx・ネットワーク失敗・
 * タイムアウトは `PRESENTATION_SUBMIT_FAILED`（8035）へ正規化する。2xx 応答は `settings.onOk` が扱う。
 *
 * @param options `fetchImpl` / `correlationContext` を own プロパティとして持つ呼び出し側のオプション
 *                （DI の解決元とレシーバに使うため、中間リテラルへ詰め替えずそのまま渡す）。
 */
export async function postFormTo<T>(
  responseUri: string,
  params: URLSearchParams,
  options: object,
  settings: PostFormSettings<T>,
): Promise<T> {
  const expectedOrigin = assertSecureResponseUri(responseUri);
  // 解決規則（`Object.prototype` 由来と非関数を未注入に倒し、取り出し元をレシーバとして呼ぶ）は
  // OID4VCI 経路と共有する。戻り値の `FetchLike` は `redirect` を持たないため、本経路の
  // `SubmitFetchLike` へ読み替える（実体は同じ関数で、渡す init が 1 フィールド広いだけ）。
  const { doFetch, receiver } = resolveInjectedFetch(options);
  const submitFetch = doFetch as unknown as SubmitFetchLike;
  // 相関 ID も純データなので own 限定で 1 回だけ読む。形が壊れていれば未指定として扱い、
  // 送信自体は止めない（観測用の補助情報の不備で VP 提示を失敗させない）。
  const correlationContext = settings.correlation ? readCorrelationContext(options) : undefined;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), settings.timeoutMs);
  // 読まずに失敗へ倒す経路でも本文を解放できるよう、`finally` から見える位置で宣言する。
  let response: Response | undefined;
  try {
    try {
      response = await submitFetch.call(receiver, responseUri, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          // 相関 ID を指定したときだけヘッダを送る。
          ...correlationHeaders(correlationContext),
        },
        body: params.toString(),
        // 3xx に追従して同じ本文（VP Token）を別オリジンへ再送しない。
        redirect: 'manual',
        signal: controller.signal,
      });
    } catch {
      // ネットワークエラー / タイムアウト（abort）。詳細は秘密を含み得るため正規化する。
      throw submitFailed();
    }
    assertNotRedirected(response, expectedOrigin);
    // 非 2xx はすべて送信失敗扱い。レスポンス本文（VP 検証エラー詳細等）は読み取らず正規化する。
    if (!response.ok) {
      throw submitFailed();
    }
    // タイマーは本文の読み出しが終わるまで残し、応答ヘッダだけ返して本文を止める Verifier に
    // 待たされ続けないようにする。
    return await settings.onOk(response);
  } finally {
    clearTimeout(timer);
    // 読まなかった本文（失敗経路・JSON でない応答）を明示的に解放する。読了済み・読み出し中（`locked`）の
    // ストリームには作用しない。
    discardBody(response);
  }
}
