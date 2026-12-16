/**
 * OID4VP Authorization Response の送信（`direct_post` / `direct_post.jwt`）。
 *
 * VP Token の構成は `buildVPToken` が担う。
 *
 * 対応 response_mode:
 *
 * | `response_mode`    | POST 本文                                        | 秘匿性                          |
 * | ------------------ | ------------------------------------------------ | ------------------------------- |
 * | `direct_post`      | `vp_token` + `state`（+ `presentation_submission`、`wallet_attestation`）| 平文（TLS のみ）                |
 * | `direct_post.jwt`  | `response`（JWE Compact 1 個）                    | Verifier 公開鍵で end-to-end 暗号化 |
 *
 * `presentation_submission` の既定構築は `presentation-submission.ts`。
 *
 * `wallet_attestation`: Wallet Unit Attestation と WUA-PoP を `<WUA>~<WUA-PoP>` の 1 文字列
 * （受領側の `client_assertion` と同じ `buildClientAttestation` の値。新しい直列化は作らない）で運ぶ
 * 応答パラメータ（{@link WALLET_ATTESTATION_PARAM}）。`options.walletAttestation` を渡したときだけ載せる。
 *
 * `direct_post.jwt` では `vp_token` / `presentation_submission` / `wallet_attestation` / `state` を JWE
 * ペイロードに収めて暗号化するため、フォーム本文には `response` のみを載せる。中間 CORS プロキシ・
 * アクセスログ・TLS 終端に平文 VP・WUA が残らないことが目的。
 *
 * セキュリティ上の注意:
 * - HTTP レスポンス本文は、2xx かつ `Content-Type: application/json` のときだけ、小さな上限
 *   （{@link MAX_RESPONSE_BYTES}）つきで読み、own の `redirect_uri` だけを取り出す（HAIP §5.1 same-device
 *   フロー）。それ以外の本文（VP 検証エラー詳細など秘密を含み得る）は読まない。失敗は
 *   `PRESENTATION_SUBMIT_FAILED`（8035）に正規化し `cause` も渡さない。
 * - `redirect_uri` は公開ホストの https で userinfo を持たない絶対 URL に限る。満たさない値は呼び出し側へ
 *   返さず、8035（`reason: 'redirect_uri_unsafe'`）で拒否する。この拒否が起きた時点で VP Token は**送信済み**
 *   であり、`context.presentation: 'submitted'` で示す（送信自体は取り消せず、再送は不要）。
 * - 暗号化を要求されたのに暗号化できない場合、平文 `direct_post` にフォールバックしない
 *   （8036 で失敗させる方が安全側）。
 * - `response_uri` は `https` のみ許可する。平文 HTTP に
 *   VP Token を載せると TLS 保護なしで漏洩する。`did:web`（`method-web.ts`）や JSON Schema 取得
 *   （`json-schema/fetch-document.ts`）と同じく、loopback などの開発向け例外は設けない。
 * - **リダイレクトに追従しない**。送信先は `request.ts` が `client_id` と origin 一致を
 *   検証した `response_uri` に固定されるべきで、Verifier が返す 307/308 に追従すると同じ本文
 *   （VP Token）が任意のオリジンへ再送され、パース時のオリジン検査が完全に無効化される。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import type { ClientAttestation } from '../../eudi/wua/index.js';
import {
  declaresOversizedBody,
  isAllowedContentType,
  readBodyWithinLimit,
} from '../../http/body-limit.js';
import { isSafeNavigationUrl } from '../../http/public-https-url.js';
import type { CorrelationContext } from '../../observability/correlation.js';
import { isNonBlankString } from '../../prototype-safety/non-empty-string.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import { parseJsonWithoutPrototype } from '../../prototype-safety/parse-json.js';
import { buildEncryptedResponse, resolveResponseEncryption } from '../jwe/index.js';
import type { PresentationRequest } from '../request.js';
import { postFormTo, type SubmitFetchLike } from './oid4vp-post-form.js';
import { resolvePresentationSubmission } from './presentation-submission.js';
import type { VpToken } from './vp-token.js';

/** 平文の `direct_post` レスポンスモード。 */
export const RESPONSE_MODE_DIRECT_POST = 'direct_post' as const;
/** JWE 暗号化応答の `direct_post.jwt` レスポンスモード。 */
export const RESPONSE_MODE_DIRECT_POST_JWT = 'direct_post.jwt' as const;

/**
 * WUA と WUA-PoP（`<WUA>~<WUA-PoP>`）を運ぶ応答パラメータ名。
 *
 * 受領側の `client_assertion` / `client_assertion_type` は OAuth の Token Request 向けに対で定義されており、
 * Authorization Response に `client_assertion` だけを置くと、型指定を欠いた client 認証の断片に見える。
 * 値の形式は同じ（新しい直列化を作らない）まま、Wallet の証明であることが名前で分かる固有名にする。
 */
export const WALLET_ATTESTATION_PARAM = 'wallet_attestation' as const;

/** 送信のタイムアウト（ミリ秒）。OID4VCI Token Request と同じ既定 30 秒。 */
const SUBMIT_TIMEOUT_MS = 30_000;

/**
 * 応答本文として読む最大バイト数（8 KiB）。`{ "redirect_uri": "..." }` 程度の本文しか使わないため、
 * 既定の文書上限（1 MiB）より小さく絞る。超過した本文は読まずに捨てる（`redirect_uri` なしとして扱う）。
 */
export const MAX_RESPONSE_BYTES = 8 * 1024;

/** `redirect_uri` を読む応答本文の media type。 */
const JSON_MEDIA_TYPES: readonly string[] = ['application/json'];

/** `submitPresentation` の任意パラメータ。 */
export interface SubmitPresentationOptions {
  /**
   * HTTP 呼び出しの差し替えシーム。省略時はグローバル `fetch` を使う。
   * 解決規則は OID4VCI 経路と共有する（`resolveInjectedFetch`）。
   */
  readonly fetchImpl?: SubmitFetchLike;
  /**
   * PEx v2 Presentation Submission（`presentation_definition` 経路で提示する場合）。
   * DCQL 提示では省略する。
   */
  readonly presentationSubmission?: Readonly<Record<string, unknown>>;
  /**
   * 応答へ添付する WUA と WUA-PoP（`buildClientAttestation` の戻り値）。`clientAssertion`
   * （`<WUA>~<WUA-PoP>`）だけを `wallet_attestation` パラメータで送り、`clientAssertionType` は送らない。
   * `direct_post.jwt` では JWE ペイロード内にのみ載せる。省略時は添付しない。
   */
  readonly walletAttestation?: ClientAttestation;
  /**
   * Wallet が生成した `wallet_nonce`。`direct_post.jwt` で ECDH-ES の `apu`（PartyUInfo）を
   * `SHA-256(wallet_nonce)` として導出するために使う。未指定なら `apu` を省略する。
   */
  readonly walletNonce?: string;
  /**
   * 1 回のユーザー操作に紐づく相関 ID。指定すると `traceparent` /
   * `X-Request-Id` ヘッダで Verifier へ伝播する（`direct_post` / `direct_post.jwt` 共通）。
   * 同じ操作の OID4VCI 経路（`PARRequest` / `*TokenRequest` の `correlationContext`）と
   * **同じ値**を渡すこと。未指定ならヘッダ自体を出さない。
   *
   * 相関 ID はヘッダにのみ載せる。フォーム本文は VP Token（`direct_post`）ないし JWE
   * （`direct_post.jwt`）であり、観測用の値は含まない。
   */
  readonly correlationContext?: CorrelationContext;
}

/** `submitPresentation` の戻り値。 */
export interface SubmitPresentationResult {
  /**
   * Verifier が応答で返した `redirect_uri`（OID4VP §8.2。HAIP §5.1 same-device フローでは Wallet が
   * 従うことが MUST）。公開ホストの https で userinfo を持たない絶対 URL として検証済みの値だけを載せる。
   * 本文なし・JSON でない・`redirect_uri` なしの応答では省略する。
   */
  readonly redirectUri?: string;
}

/**
 * `vp_token` パラメータの本文。DCQL 形（オブジェクト）と複数クレデンシャルの配列は JSON 文字列として送り、
 * 単一クレデンシャルの文字列はそのまま送る。
 */
function encodeVpTokenParam(vpToken: VpToken): string {
  return typeof vpToken === 'string' ? vpToken : JSON.stringify(vpToken);
}

/**
 * `options.walletAttestation` から送る `<WUA>~<WUA-PoP>` 文字列を取り出す（未指定なら `undefined`）。
 * 自身のプロパティに限って読む（継承値を拾うと汚染値が WUA として Verifier へ送られる）。
 *
 * @throws 指定があるが `clientAssertion` が空でない文字列でない場合（VericertsError、code `8035`、
 *         `context.reason: 'invalid_wallet_attestation'`）。送信前に倒す。
 */
function readWalletAttestation(options: SubmitPresentationOptions): string | undefined {
  const attestation = ownProperty<ClientAttestation>(options, 'walletAttestation');
  if (attestation === undefined) {
    return undefined;
  }
  const value = ownProperty<unknown>(attestation, 'clientAssertion');
  if (!isNonBlankString(value)) {
    throw new VericertsError(ErrorCodes.PRESENTATION_SUBMIT_FAILED, {
      context: { reason: 'invalid_wallet_attestation' },
    });
  }
  return value;
}

/** 平文 `direct_post` のフォーム本文を組み立てる。 */
function buildDirectPostBody(
  request: PresentationRequest,
  vpToken: VpToken,
  options: SubmitPresentationOptions,
): URLSearchParams {
  const params = new URLSearchParams();
  params.set('vp_token', encodeVpTokenParam(vpToken));
  params.set('state', request.state);
  const presentationSubmission = resolvePresentationSubmission(request, vpToken, options);
  if (presentationSubmission !== undefined) {
    params.set('presentation_submission', JSON.stringify(presentationSubmission));
  }
  const walletAttestation = readWalletAttestation(options);
  if (walletAttestation !== undefined) {
    params.set(WALLET_ATTESTATION_PARAM, walletAttestation);
  }
  return params;
}

/**
 * `direct_post.jwt` のフォーム本文（`response=<JWE compact>`）を組み立てる。
 *
 * @throws 暗号化パラメータを解決できない場合（VericertsError、code `8036`）、
 *         JWE 構築に失敗した場合（VericertsError、code `8037`）。
 */
async function buildDirectPostJwtBody(
  request: PresentationRequest,
  vpToken: VpToken,
  options: SubmitPresentationOptions,
): Promise<URLSearchParams> {
  // `clientMetadata` は任意プロパティ。`request.clientMetadata` はプロトタイプ鎖を辿るため、
  // `Object.prototype.clientMetadata` が汚染された環境では **Verifier が `client_metadata` を
  // 告知していない要求でも汚染値が暗号化パラメータとして解決され、vp_token が攻撃者の鍵で
  // 暗号化されて送出される**。自身のプロパティに限って読み、未告知なら 8036 で失敗させる。
  const clientMetadata = Object.hasOwn(request, 'clientMetadata')
    ? request.clientMetadata
    : undefined;
  const encryption = resolveResponseEncryption(clientMetadata);
  const presentationSubmission = resolvePresentationSubmission(request, vpToken, options);
  const walletAttestation = readWalletAttestation(options);
  const walletNonce = Object.hasOwn(options, 'walletNonce') ? options.walletNonce : undefined;
  const response = await buildEncryptedResponse(
    encryption,
    {
      vpToken,
      state: request.state,
      ...(presentationSubmission !== undefined ? { presentationSubmission } : {}),
      ...(walletAttestation !== undefined ? { walletAttestation } : {}),
    },
    request.nonce,
    walletNonce,
  );
  const params = new URLSearchParams();
  // `state` は JWE ペイロード内に含まれるため、フォーム本文には載せない。
  params.set('response', response);
  return params;
}

/**
 * 2xx 応答の本文から、検証済みの `redirect_uri` を取り出す。
 *
 * `Content-Type` が `application/json` のときだけ、上限（{@link MAX_RESPONSE_BYTES}）つきで読む。本文なし・
 * JSON でない・オブジェクトでない・上限超過・`redirect_uri` を持たない応答は `{}`（従来どおり成功）。
 * `redirect_uri` は own 限定で読む（`parseJsonWithoutPrototype` の結果にも `Object.prototype` 汚染を拾わせない）。
 *
 * @throws `redirect_uri` が文字列でない・公開ホストの https で userinfo を持たない絶対 URL でない場合
 *   （VericertsError、code `8035`、`context.reason: 'redirect_uri_unsafe'`）。
 */
async function readRedirectUri(response: Response): Promise<SubmitPresentationResult> {
  if (!isAllowedContentType(response.headers.get('content-type'), JSON_MEDIA_TYPES)) {
    return {};
  }
  const limit = { maxBytes: MAX_RESPONSE_BYTES };
  if (declaresOversizedBody(response, limit)) {
    return {};
  }
  let parsed: unknown;
  try {
    const text = await readBodyWithinLimit(response, limit);
    if (text === undefined) {
      return {};
    }
    parsed = parseJsonWithoutPrototype(text);
  } catch {
    // 読み出し失敗・JSON でない本文。提示は送信済みで成功しているので、`redirect_uri` なしとして扱う。
    return {};
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return {};
  }
  const redirectUri = ownProperty<unknown>(parsed, 'redirect_uri');
  if (redirectUri === undefined) {
    return {};
  }
  if (typeof redirectUri !== 'string' || !isSafeNavigationUrl(redirectUri)) {
    // 送信は済んでいる。値は呼び出し側へ返さず、`context` にも載せない。
    throw redirectUriUnsafe();
  }
  // WHATWG URL と他のパーサ（RFC 3986 / ネイティブ）で解釈が割れる文字（バックスラッシュ・空白・制御文字）を
  // 含む値は拒否し、返すのは正規化後の href とする（userinfo / ホスト検査の迂回を防ぐ）。
  if (AMBIGUOUS_URL_CHARS.test(redirectUri)) {
    throw redirectUriUnsafe();
  }
  return { redirectUri: new URL(redirectUri).href };
}

/** `redirect_uri` に含まれていたらパーサ間で解釈が割れる文字（バックスラッシュ・空白・制御文字）。 */
const AMBIGUOUS_URL_CHARS = /[\\\s]|\p{Cc}/u;

/**
 * 送信済みの提示に対する `redirect_uri_unsafe`（8035）を作る。VP は送信済み（nonce 消費済み）なので再送してはならない。
 */
function redirectUriUnsafe(): VericertsError {
  return new VericertsError(ErrorCodes.PRESENTATION_SUBMIT_FAILED, {
    context: { reason: 'redirect_uri_unsafe', presentation: 'submitted' },
    retriable: false,
  });
}

/**
 * 組み立て済みフォーム本文を `response_uri` へ POST し、2xx 応答は {@link readRedirectUri} で
 * `redirect_uri` を取り出して返す。
 *
 * 非 https の `response_uri`・リダイレクト応答・非 2xx・ネットワーク失敗・タイムアウトは
 * `PRESENTATION_SUBMIT_FAILED`（8035）へ正規化する（再試行可能。VP Token は再構築不要）。
 * 2xx 応答に安全でない `redirect_uri` が含まれる場合は、送信済みのため 8035 `redirect_uri_unsafe`
 * （`retriable: false`。再送しない）にする。
 */
function postForm(
  responseUri: string,
  params: URLSearchParams,
  options: SubmitPresentationOptions,
): Promise<SubmitPresentationResult> {
  return postFormTo(responseUri, params, options, {
    timeoutMs: SUBMIT_TIMEOUT_MS,
    correlation: true,
    // 本文は 2xx の `application/json` だけを上限つきで読む。
    onOk: readRedirectUri,
  });
}

/**
 * VP Token を Verifier へ送信する。
 *
 * 送信形式は Authorization Request の `response_mode` から決定する。呼び出し側が平文 / 暗号化を
 * 選ぶ余地は無く、Verifier が `direct_post.jwt` を要求していれば必ず JWE 暗号化して送る。
 *
 * - `direct_post`: `vp_token` + `state`（+ 任意の `presentation_submission` / `wallet_attestation`）を
 *   `application/x-www-form-urlencoded` で POST する。
 * - `direct_post.jwt`: `{ vp_token, presentation_submission?, wallet_attestation?, state }` を Verifier の
 *   `client_metadata` が示す公開鍵で JWE 暗号化し、`response` パラメータ 1 個で POST する。
 *
 * 検証者が応答に含めた `redirect_uri`（OID4VP §8.2）は検証して戻り値で返す（HAIP §5.1 same-device フロー。
 * 遷移そのものは SDK が持たず、呼び出し側が行う）。HTTP リダイレクトには追従せず、3xx 応答は送信失敗として
 * 扱う。
 *
 * @param request パース済み OID4VP Authorization Request（`response_uri` / `state` / `response_mode` /
 *                `client_metadata` を含む）。
 * @param vpToken `buildVPToken` が構成した VP Token（文字列 / 文字列配列。`dcql_query` を持つ要求では
 *                Credential Query の `id` をキーとする `DcqlVpToken`）。
 * @param options `presentation_submission` / `walletAttestation` / `wallet_nonce` / `correlationContext`（いずれも任意）。
 * @returns Verifier が返した `redirect_uri`（検証済み。無ければ `{}`）。
 * @throws 未対応 response_mode / 非 https の `response_uri` / リダイレクト応答 / HTTP エラー /
 *         ネットワーク失敗時（VericertsError、code `8035`、再試行可能）、
 *         `redirect_uri` が安全でない場合（code `8035`、`context.reason: 'redirect_uri_unsafe'`、
 *         `retriable: false`。VP は送信済みのため再送しない）、
 *         応答暗号化パラメータを解決できない場合（`8036`）、JWE 構築に失敗した場合（`8037`）、
 *         `options.walletAttestation` の `clientAssertion` が空の場合（`8035`、`reason: 'invalid_wallet_attestation'`。送信前）。
 */
export async function submitPresentation(
  request: PresentationRequest,
  vpToken: VpToken,
  options: SubmitPresentationOptions = {},
): Promise<SubmitPresentationResult> {
  if (request.responseMode === RESPONSE_MODE_DIRECT_POST) {
    return postForm(request.responseUri, buildDirectPostBody(request, vpToken, options), options);
  }
  if (request.responseMode === RESPONSE_MODE_DIRECT_POST_JWT) {
    return postForm(
      request.responseUri,
      await buildDirectPostJwtBody(request, vpToken, options),
      options,
    );
  }
  throw new VericertsError(ErrorCodes.PRESENTATION_SUBMIT_FAILED, {
    context: { reason: 'unsupported_response_mode' },
  });
}
