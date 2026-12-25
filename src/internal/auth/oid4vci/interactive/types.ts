/**
 * OpenID4VCI 1.1 Interactive Authorization（IA）PoC の公開型。
 *
 * 型は `./experimental` / `./experimental/oid4vci` サブパスからだけ公開する。
 * 根拠の仕様は Implementers Draft 未到達で、互換性を保証せず変更する。
 *
 * @experimental
 */

import type { FetchLike } from '../../../fetch-di.js';
import type { DcqlQuery } from '../../dcql/dcql.js';
import type { SdJwtPresentationInput } from '../../oid4vp/oid4vp.js';
import type { OAuth2AuthzDetails } from '../par/index.js';

/** `requestTokenViaInteractiveAuthorization` の要求内容。 */
export interface InteractiveAuthorizationOptions {
  /** Authorization Server の識別子（HTTPS）。AS Metadata からエンドポイントを解決する。 */
  readonly authorizationServer: string;
  /** Wallet の `client_id`。 */
  readonly clientId: string;
  /** 指定した場合は Initial Request と Token Request の両方に同じ値を送る。 */
  readonly redirectUri?: string;
  /** OAuth `scope`（空白区切り）。 */
  readonly scope?: string;
  /** OID4VCI `authorization_details`。 */
  readonly authorizationDetails?: readonly OAuth2AuthzDetails[];
}

/** AS が求めた提示。`present` に渡す（同意の取得と VC の選択は呼び出し側の責務）。 */
export interface InteractiveAuthorizationPresentationRequest {
  /** 提示を求めている AS の識別子（AS Metadata の `issuer`）。 */
  readonly authorizationServer: string;
  /** 提示の送信先（Authorization Challenge Endpoint）。 */
  readonly authorizationChallengeEndpoint: string;
  /** 要求内容。全ての Credential Query が SD-JWT VC（`dc+sd-jwt` / `vc+sd-jwt`）。 */
  readonly dcqlQuery: DcqlQuery;
  /** AS の `nonce`。KB-JWT に束縛される。 */
  readonly nonce: string;
  /** KB-JWT の `aud`（`ia:` + Challenge Endpoint の derived origin、Appendix A.3.5）。 */
  readonly audience: string;
}

/**
 * ユーザーの同意を得て、提示する SD-JWT VC を返す。`nonce` / `aud` は SDK が束縛する。
 * ユーザーが拒否した場合は throw する（何も送らずにフローを中止する）。
 */
export type InteractiveAuthorizationPresenter = (
  request: InteractiveAuthorizationPresentationRequest,
) => readonly SdJwtPresentationInput[] | Promise<readonly SdJwtPresentationInput[]>;

/** `iss` 検証に渡す材料。 */
export interface InteractiveAuthorizationIssuerCheck {
  /** 応答の `iss`（AS 由来の未検証値。無ければ `undefined`）。 */
  readonly iss: unknown;
  /** AS Metadata の `issuer`。 */
  readonly expectedIssuer: string;
  /** AS Metadata の `authorization_response_iss_parameter_supported`（RFC 9207）が `true` か。 */
  readonly issParameterSupported: boolean;
  /** 検査対象の応答。 */
  readonly response: 'interaction_required' | 'authorization_code';
}

/**
 * 差し替え可能な `iss` 検証。`true` だけが受理で、それ以外と throw はフローを中止する。
 *
 * 既定は「`iss` があれば `issuer` と完全一致、無ければ受理」。ドラフト -01 は IA の応答に `iss` を
 * 定義していない（AS mix-up 対策として常に定義する変更が上流で未反映）ため。欠落を拒否したい場合は
 * `({ iss, expectedIssuer }) => iss === expectedIssuer` を渡す。
 */
export type InteractiveAuthorizationIssuerVerifier = (
  check: InteractiveAuthorizationIssuerCheck,
) => boolean | Promise<boolean>;

/** `requestTokenViaInteractiveAuthorization` の依存。 */
export interface InteractiveAuthorizationDeps {
  /** 提示の同意と VC 選択。 */
  readonly present: InteractiveAuthorizationPresenter;
  /** 省略時は {@link InteractiveAuthorizationIssuerVerifier} に記した既定の検証。 */
  readonly verifyIssuer?: InteractiveAuthorizationIssuerVerifier;
  /** HTTP 呼び出しの差し替え。省略時はグローバル `fetch`。 */
  readonly fetchImpl?: FetchLike;
}

/*
 * ここから下は `urn:openid:dcp:ia:auth_via_web`（§6.2.1.2）の型の境界だけである。実装は無く、SDK は
 * この種別を告知しないため、AS が要求した場合はフローを中止する。
 *
 * 実装する場合の条件: Initial Request に PKCE を付ける / `request_uri` は 1 回だけ使う / redirect URI は
 * https / 埋め込み user-agent を使わない / `auth_session` が返ったら `code_verifier` を付けて
 * Intermediate Request を送る / `state` と `iss` を検証する。
 */

/** AS の 403 応答が指示するブラウザ継続と、認可 URL（RFC 9126 §4）の組み立てに要る値。 */
export interface InteractiveAuthorizationWebRequest {
  /** AS Metadata の `authorization_endpoint`。 */
  readonly authorizationEndpoint: string;
  /** Wallet の `client_id`。 */
  readonly clientId: string;
  /** 戻りのセッションを識別する値。認可要求に付け、戻りで一致を確かめる。 */
  readonly state: string;
  /** RFC 9126 の `request_uri`。 */
  readonly requestUri: string;
  /** `request_uri` の有効期間（秒）。 */
  readonly expiresIn?: number;
}

/** ブラウザからの戻り。認可が完了すれば `code`、続きがあれば `authSession` を持つ。 */
export type InteractiveAuthorizationWebResult = {
  readonly state: string;
  readonly iss?: string;
} & ({ readonly code: string } | { readonly authSession: string });

/** ブラウザ継続を担うプラットフォーム層の境界（未実装）。 */
export type InteractiveAuthorizationWebHandler = (
  request: InteractiveAuthorizationWebRequest,
) => Promise<InteractiveAuthorizationWebResult>;
