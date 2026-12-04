/**
 * 外部由来 URL から JSON 文書を取得する共有トランスポート — 横断プリミティブ。
 *
 * 「攻撃者が影響し得る URL から JSON を取る」経路は SDK に複数ある（well-known Metadata /
 * JWT VC Issuer Metadata とその `jwks_uri` / VC JSON Schema / SD-JWT VC Type Metadata）。
 * 本文のサイズと種別は `body-limit.ts` で検査する。ここではタイムアウト、最終 URL の検査、
 * パースと object 判定を共有し、各経路が固有のエラーへ変換する。
 *
 * **HTTPS 検査は呼び出し側に残す。** 「何を HTTPS でなければならない値とみなすか」（発行者識別子か、
 * 組み立て済み URL か）と、その失敗に付ける理由は経路ごとに違うためである。ただしここでも自衛で
 * 再検査し、忘れた呼び出し側が SSRF / 平文降格の入口にならないようにする。
 *
 * **リダイレクトはホップごとに公開 HTTPS 宛へ縛って追従する（`public-redirect-fetch.ts`）。**
 * well-known エンドポイントは実運用で 30x を返すことがあるため追従自体は許すが、`redirect: 'follow'`
 * だと「公開ホスト → 302 → `https://10.0.0.5/`」で内部ホストへ GET が飛ぶ（最終 URL の事後検査では
 * 遅い）。`redirect: 'manual'` で 1 ホップずつ受け取り、`Location` を検査してから次を取りに行く。
 * ブラウザの `opaqueredirect`（`Location` 不可視）はホップを検査できないため取り直さず失敗させる
 * 最終 URL の再検査（`final-url.ts` の `finalUrlRejection`）は多層防御として残す。
 *
 * セキュリティ上の注意:
 * - 例外の `context` には固定の識別子（{@link JsonFetchReason}）だけを載せ、URL・レスポンス本文・
 *   `cause` を一切含めない。失敗コードの選択は呼び出し側が渡す `failure` に委ねる。
 * - タイムアウトは**本文読了まで**を 1 つの `AbortController` で覆う（`clearTimeout` は本文を
 *   読み終えてから）。ヘッダだけ先に返して本文を引き延ばす攻撃で無限に待たないため。
 * - パースは `parseJsonWithoutPrototype` を通し、返す文書のプロトタイプを外す。呼び出し側の
 *   `ownProperty` 読みと重ねる多層防御である（`own-property.ts`）。
 */

import { VericertsError } from '../errors.js';
import { type FetchLike, resolveInjectedFetch } from '../fetch-di.js';
import { parseJsonWithoutPrototype } from '../prototype-safety/parse-json.js';
import {
  type BodyLimitOptions,
  declaresOversizedBody,
  discardBody,
  isAllowedContentType,
  isJsonContentType,
  readBodyWithinLimit,
} from './body-limit.js';
import { finalUrlRejection } from './final-url.js';
import { isPublicHttpsUrl } from './public-https-url.js';
import {
  bindForPublicRedirects,
  fetchFollowingPublicRedirectsWithFinalUrl,
  PublicRedirectRejection,
} from './public-redirect-fetch.js';

/** `Accept` の既定。署名付き文書（JWT）を扱わない取得は JSON だけを求める。 */
const ACCEPT_JSON = 'application/json';
/** `application/jwt`（署名付き Metadata。OID4VCI 1.0 §12.2.2）を優先し、署名なしの JSON も受ける。 */
const ACCEPT_JSON_OR_JWT = 'application/jwt, application/json;q=0.5';
const JWT_MEDIA_TYPE = 'application/jwt';

/** 取得のタイムアウト（ミリ秒）。発行者通信と揃えて 10 秒。 */
export const JSON_FETCH_TIMEOUT_MS = 10_000;

/**
 * 取得が失敗した理由（固定識別子）。
 *
 * **本プリミティブを通る経路では、経路ごとに別の文字列を使わない。** 同じ共有検査の失敗が経路に
 * よって `oversized_body` だったり `document_too_large` だったりすると、ログ・テスト・仕様の
 * どれもが「同じ失敗」を突き合わせられない。
 *
 * リポジトリ全体ではまだこの規則が行き渡っていない — `eudi/wua/obtain-http.ts` は独自の POST 取得を
 * 持ち、「JSON だが object でない」失敗に旧来の `not_a_json_object` を使い続けている（本プリミティブ
 * では `invalid_metadata`）。同経路を本プリミティブへ寄せるまで、識別子の一意性は**ここを通る
 * 呼び出し側の範囲**での主張である。
 */
export type JsonFetchReason =
  /** 取得先が HTTPS ではない（fetch は 1 度も発生しない）。 */
  | 'non_https_url'
  /** ネットワークエラー / タイムアウト（abort）。リダイレクト検査による拒否は含まない。 */
  | 'fetch_failed'
  /**
   * リダイレクトの検査による拒否（中間ホップが非公開 / 非 HTTPS・ホップ数超過・`Location` 不正・
   * `opaqueredirect`）。ネットワーク不達ではないので `fetch_failed` と区別する（
   * 到達不能時だけ許すフォールバックが検査起因の拒否を迂回しないため）。
   */
  | 'redirect_rejected'
  /** リダイレクト後の最終 URL が HTTPS を外れた。 */
  | 'insecure_redirect'
  /** リダイレクト後の最終 URL が束縛した origin から出た。 */
  | 'cross_origin_redirect'
  /** 非 2xx 応答。 */
  | 'http_error'
  /** Content-Type が JSON 系（`application/json` / `*+json`）でない。 */
  | 'invalid_content_type'
  /** 本文が上限（{@link import('./body-limit.js').MAX_DOCUMENT_BYTES}）を超えた。 */
  | 'oversized_body'
  /** 本文が JSON として読めない。 */
  | 'invalid_json'
  /** JSON ではあるが object ではない（`null` / 配列 / プリミティブ）。 */
  | 'invalid_metadata';

/** 失敗を呼び出し側のエラーコードへ正規化するファクトリ。 */
export type JsonFetchFailure = (reason: JsonFetchReason) => Error;

/**
 * HTTPS URL から JSON object を取得する。
 *
 * 手順:
 * 1. `url` が HTTPS でなければ**取得せずに**拒否する（`non_https_url`）。
 * 2. `GET {url}` を {@link JSON_FETCH_TIMEOUT_MS} のタイムアウト付きで行う（`fetch_failed`。リダイレクトの
 *    検査拒否は `redirect_rejected`）。
 * 3. リダイレクト後の最終 URL が HTTPS を外れていれば拒否する（`insecure_redirect`）。
 *    `expectedOrigin` を渡した場合は origin がそこから出ていないことも確かめる
 *    （`cross_origin_redirect`）。取得前の URL だけを縛っても、同一 origin の URL が別 origin へ
 *    302 すれば追随してしまい、origin 束縛が実効を持たない。`response.url` を持たない応答
 *    （応答を組み直す DI 実装・モック）では、**追従ヘルパーが返す最終ホップの URL で
 *    origin 束縛を課す**（`final-url.ts` の `finalUrlRejection`）。
 * 4. 非 2xx を拒否する（`http_error`）。
 * 5. JSON でない Content-Type を拒否する（`invalid_content_type`）。
 * 6. 本文を 1 MiB 上限で読み（`fetch_failed` / `oversized_body`）、JSON としてパースする
 *    （`invalid_json`）。
 * 7. object でない / `null` / 配列を拒否する（`invalid_metadata`）。
 *
 * `fetchImpl` は必ず**引数**で受け取り、`doFetch.call(receiver, ...)` の形で呼ぶ
 * （横断 `fetch-di.ts`）。ただし**ここで束ね直せるレシーバは合成した `{ fetchImpl }` であって、
 * 呼び出し側の DI オブジェクトそのものではない** — 関数値しか渡らないので元のオブジェクトは
 * 失われている。したがって `class Deps { fetchImpl() { return this.agent.fetch(…) } }` 形の
 * DI を使う呼び出し側は、**渡す前に自分で束ねること**（`resolveInjectedFetch(deps)` の
 * `receiver` へ `bind` する。`credential/json-schema/fetch-document.ts` が例）。合成した
 * リテラルを使うのは、`Object.prototype` 汚染を避けつつ「注入された値がグローバル `fetch`
 * そのものか」の判定を 1 か所（`resolveInjectedFetch`）に閉じるためである。init に `body` は
 * **載せない** — GET に body を付けると Node/undici とブラウザは `Request` 構築の時点で
 * `TypeError: Request with GET/HEAD method cannot have body.` を投げ、空文字でも例外になる
 * （`http/get-fetch.ts`）。
 *
 * **`fetchImpl` は呼び出し側が `nonObjectPrototypeProperty` で解決した値を渡すこと。**
 * ここは値しか受け取らないので、呼び出し側が `deps.fetchImpl` と素の鎖読みで取り出していると、
 * `Object.prototype.fetchImpl` の汚染値がそのまま「注入された fetch」として通る。
 *
 * @param url 取得先の HTTPS URL。
 * @param fetchImpl HTTP 呼び出しの差し替えシーム（テスト注入用）。省略時はグローバル `fetch`。
 * @param failure 失敗を呼び出し側のエラーコードへ正規化するファクトリ。
 * @param expectedOrigin 束縛する origin（`scheme://host[:port]`）。省略時は origin を縛らない。
 * @param bodyLimit 本文上限の切り詰めと実バイト数の計上（総量予算で縛る呼び出し側用。省略時は 1 MiB のみ）。
 * @returns プロトタイプを外した JSON 文書（object であることまで検証済み）。
 * @throws `failure(reason)` が返すエラー。
 */
export async function fetchJsonWithinLimits(
  url: string,
  fetchImpl: FetchLike | undefined,
  failure: JsonFetchFailure,
  expectedOrigin?: string,
  bodyLimit?: BodyLimitOptions,
): Promise<object> {
  const { text } = await fetchBodyWithinLimits(
    url,
    fetchImpl,
    failure,
    { accept: ACCEPT_JSON, acceptJwt: false },
    expectedOrigin,
    bodyLimit,
  );
  return parseJsonObject(text, failure);
}

/** {@link fetchJsonOrJwtWithinLimits} の結果。JWT は検証前の文字列のまま返す（署名の検証は呼び出し側）。 */
export type FetchedJsonOrJwt =
  | { readonly kind: 'json'; readonly document: object }
  | { readonly kind: 'jwt'; readonly jwt: string };

/**
 * {@link fetchJsonWithinLimits} と同じ取得を、`application/jwt` の応答も受ける形で行う。
 *
 * 署名付き Credential Issuer Metadata（OID4VCI 1.0 §12.2.2）用。`Content-Type` が `application/jwt` なら
 * JWT 文字列、JSON 系なら JSON object を返し、どちらでもなければ `invalid_content_type`。**JWT の中身は
 * 検証しない**（検証前の値を信頼してはならない。検証は呼び出し側）。入口検査は {@link fetchJsonWithinLimits} と共通。
 *
 * @param fetchImpl {@link fetchJsonWithinLimits} と同じ規則で渡す。
 * @returns JSON object（プロトタイプ除去済み）または JWT 文字列（前後の空白除去済み）。
 * @throws `failure(reason)` が返すエラー。
 */
export async function fetchJsonOrJwtWithinLimits(
  url: string,
  fetchImpl: FetchLike | undefined,
  failure: JsonFetchFailure,
  expectedOrigin?: string,
): Promise<FetchedJsonOrJwt> {
  const { text, jwt } = await fetchBodyWithinLimits(
    url,
    fetchImpl,
    failure,
    { accept: ACCEPT_JSON_OR_JWT, acceptJwt: true },
    expectedOrigin,
  );
  return jwt
    ? { kind: 'jwt', jwt: text.trim() }
    : { kind: 'json', document: parseJsonObject(text, failure) };
}

/** 本文をパースし、object であることを確かめる（`invalid_json` / `invalid_metadata`）。 */
function parseJsonObject(text: string, failure: JsonFetchFailure): object {
  let parsed: unknown;
  try {
    parsed = parseJsonWithoutPrototype(text);
  } catch {
    // 応答本文は message にも context にも載せない。
    throw failure('invalid_json');
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw failure('invalid_metadata');
  }
  return parsed;
}

/** 取得の媒体の指定。 */
interface MediaPolicy {
  readonly accept: string;
  readonly acceptJwt: boolean;
}

/**
 * 取得の本体（手順 1〜6 の本文読み出しまで）。JSON object への変換は呼び出し側が行う。
 *
 * @returns 本文と、`Content-Type` が `application/jwt` だったか（`acceptJwt` でなければ常に `false`）。
 */
async function fetchBodyWithinLimits(
  url: string,
  fetchImpl: FetchLike | undefined,
  failure: JsonFetchFailure,
  media: MediaPolicy,
  expectedOrigin: string | undefined,
  bodyLimit?: BodyLimitOptions,
): Promise<{ text: string; jwt: boolean }> {
  // 呼び出し側の HTTPS 検査を前提にしつつ、忘れた新規呼び出し側が SSRF / 平文降格の入口に
  // ならないよう自衛でも確かめる。
  if (!isPublicHttpsUrl(url)) {
    throw failure('non_https_url');
  }
  // `fetchImpl` は常に own プロパティとして載せる（省略時も）。空リテラルを渡すと
  // `Object.prototype.fetchImpl` の汚染値を掴み、取得ごと攻撃者へ委譲される。
  const { doFetch, receiver } = resolveInjectedFetch({ fetchImpl });
  const controller = new AbortController();
  // 本文の読み出しまでを 1 つのタイムアウトで覆う（`clearTimeout` は本文読了後）。
  const timer = setTimeout(() => controller.abort(), JSON_FETCH_TIMEOUT_MS);
  // 読まずに失敗へ倒す経路でも本文を解放できるよう、`finally` から見える位置で宣言する。
  let response: Response | undefined;
  // 実際に辿った最終ホップの URL（`response.url` が空の DI 実装でも origin 束縛を最終 URL に課すため）。
  let finalUrl = url;
  try {
    try {
      // init に `body` を載せない。GET + body は Node/undici とブラウザで `Request` 構築の
      // 時点で TypeError になり（空文字でも例外）、実 fetch を使う本番経路が 1 度もネットワークへ
      // 到達しなくなる。Bun だけが許容するのでスタブ注入のテストでは表面化しない。
      // リダイレクトはホップごとに公開 HTTPS 宛へ縛って追従する（中間ホップへの GET も出さない）。
      ({ response, finalUrl } = await fetchFollowingPublicRedirectsWithFinalUrl(
        bindForPublicRedirects(doFetch, receiver),
        url,
        { method: 'GET', headers: { Accept: media.accept }, signal: controller.signal },
      ));
    } catch (error) {
      // 検査による拒否はネットワーク不達と区別する。URL を漏らさないため cause は握りつぶす。
      throw failure(
        error instanceof PublicRedirectRejection ? 'redirect_rejected' : 'fetch_failed',
      );
    }
    const rejection = finalUrlRejection(finalUrl, response, expectedOrigin);
    if (rejection !== undefined) {
      throw failure(rejection);
    }
    if (!response.ok) {
      throw failure('http_error');
    }
    // 「JSON に見える別物」を掴まないため Content-Type を必須にする。
    const contentType = response.headers.get('content-type');
    const jwt = media.acceptJwt && isAllowedContentType(contentType, [JWT_MEDIA_TYPE]);
    if (!jwt && !isJsonContentType(contentType)) {
      throw failure('invalid_content_type');
    }
    // 自己申告の `content-length` で早期に落とし、実バイト数でも打ち切る。
    if (declaresOversizedBody(response, bodyLimit)) {
      throw failure('oversized_body');
    }
    let text: string | undefined;
    try {
      text = await readBodyWithinLimit(response, bodyLimit);
    } catch (error) {
      // 呼び出し側の `onBytes` が投げた `VericertsError` はそのまま通す。読み取ったバイト数を
      // 予算から引く用途で渡されるコールバックで、超過時は 3061 を投げる。これを握り潰して
      // `fetch_failed`（= 取得失敗）へ正規化すると、**予算超過が「取得に失敗した」に化ける**。
      // 取得失敗は `failSafePolicy` の同意コールバックと監査記録があれば FO-3 で通過できるため、
      // 予算の上限を超えた処理がそのまま続行してしまう。
      if (error instanceof VericertsError) throw error;
      // それ以外は本文読み出し中のネットワークエラー / abort。本文・URL は載せない。
      throw failure('fetch_failed');
    }
    if (text === undefined) {
      throw failure('oversized_body');
    }
    return { text, jwt };
  } finally {
    clearTimeout(timer);
    // 本文を読まずに throw した経路が接続を掴んだまま残らないようにする（読了後は no-op）。
    discardBody(response);
  }
}
