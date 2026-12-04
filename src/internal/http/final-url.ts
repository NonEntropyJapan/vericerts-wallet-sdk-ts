/**
 * 取得した応答の最終 URL の検査（HTTPS 維持 + 任意の origin 束縛）— `fetch-json.ts` の共有部品。
 *
 * JSON 文書の取得（`fetch-json.ts`）と、JSON または JWT の取得（同 `fetchJsonOrJwtWithinLimits`）は
 * 取得本体を共有する。リダイレクト後の最終 URL を縛る規則を 2 か所に書き写さないよう、判定だけを
 * 分けた（`fetch-json.ts` の 300 行上限のための分割でもある）。
 */

import { isPublicHttpsUrl } from './public-https-url.js';

/** URL の origin が束縛と一致するか（一致しない / 解釈できないなら拒否理由を返す）。 */
function originRejection(url: string, expectedOrigin: string): 'cross_origin_redirect' | undefined {
  try {
    return new URL(url).origin === expectedOrigin ? undefined : 'cross_origin_redirect';
  } catch {
    return 'cross_origin_redirect';
  }
}

/**
 * 最終 URL が期待どおりか検査する（HTTPS 維持 + 任意の origin 束縛）。
 *
 * **`response.url` が空文字でも `expectedOrigin` の束縛は外さない。** `response.url` は fetch の
 * モックだけでなく、公開 DI（`createWallet({ eudiFetchImpl })`）の実装が
 * `new Response(await r.text(), …)` で応答を組み直した場合にも空になる。そこで束縛ごと
 * 無効化すると、`jwt-vc-issuer.ts` が**セキュリティ制御として**渡している origin 束縛が、
 * 正当な DI を挟むだけで消える。そのため `response.url` が空のときは、
 * `fetchFollowingPublicRedirectsWithFinalUrl` が実際に辿った最終ホップの URLで
 * 束縛を課す（各ホップの公開 HTTPS 検査は追従側で済んでいるので重ねない）。
 *
 * 束縛から外れたときの理由は、リダイレクトの有無にかかわらず `cross_origin_redirect` を使う。
 * 同じ「束縛した origin から出た」失敗に経路ごとの別名を与えない（{@link JsonFetchReason}）。
 *
 * @param requestUrl 実際に辿った最終ホップの URL（`response.url` が空のときの代替）。
 * @returns 拒否理由。問題なければ `undefined`。
 */
export function finalUrlRejection(
  requestUrl: string,
  response: Response,
  expectedOrigin: string | undefined,
): 'insecure_redirect' | 'cross_origin_redirect' | undefined {
  if (expectedOrigin !== undefined && response.url.length === 0) {
    return originRejection(requestUrl, expectedOrigin);
  }
  if (response.url.length === 0) {
    return undefined;
  }
  // HTTPS 判定は共有ヘルパーに寄せる。同じファイル内に述語を 2 つ置くと（ここが
  // `startsWith('https://')`、`fetchJsonWithinLimits` の取得前検査が `isHttpsUrl`）、片方だけ
  // 条件がずれて一方の経路だけ非 HTTPS を通す（`https-url.ts` の docblock）。実際に
  // `https://`（ホスト無し）は `startsWith` を通り `isHttpsUrl` では落ちる。
  // 参照は行番号ではなく関数名で書く（行番号はハンクが動くたび黙って陳腐化する）。
  if (!isPublicHttpsUrl(response.url)) {
    return 'insecure_redirect';
  }
  return expectedOrigin === undefined ? undefined : originRejection(response.url, expectedOrigin);
}
