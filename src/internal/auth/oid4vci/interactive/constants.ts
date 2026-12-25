/**
 * OpenID4VCI 1.1 Interactive Authorization（IA）の URN・エラーコード・応答モード・パラメータ名。
 *
 * 根拠は OpenID4VCI 1.1 Working Group Draft -01（2026-12-10、Implementers Draft 未到達）§6 と
 * Appendix A.3.5。名称の変更や別仕様への切り出しが議論中のため、IA 固有の文字列はここだけに置き、
 * `interactive/` の外へ持ち出さない（公開サブパスからも再エクスポートしない）。
 *
 * @experimental
 */

/** `interaction_types_supported` / `interaction_type_required` の値（§6.1.1）。 */
export const IA_INTERACTION_OPENID4VP_PRESENTATION = 'urn:openid:dcp:ia:openid4vp_presentation';
/** ブラウザ継続（§6.2.1.2）。本 PoC は未実装で、型の境界（`types.ts`）だけを持つ。 */
export const IA_INTERACTION_AUTH_VIA_WEB = 'urn:openid:dcp:ia:auth_via_web';

/** 追加のインタラクションを求めるエラー（§6.2.1。HTTP 403）。 */
export const IA_ERROR_INSUFFICIENT_AUTHORIZATION = 'insufficient_authorization';
/** Wallet の告知した種別では認可を完了できないエラー（§6.2.2）。 */
export const IA_ERROR_MISSING_INTERACTION_TYPE = 'missing_interaction_type';

/** 非暗号化の応答モード（§6.2.1.1）。 */
export const IA_RESPONSE_MODE_POST = 'ia_post';
/** 暗号化の応答モード（§6.2.1.1）。本 PoC は未対応で拒否する。 */
export const IA_RESPONSE_MODE_POST_JWT = 'ia_post.jwt';

/** AS Metadata のエンドポイント名（§13.3 / OAuth 2.0 for First-Party Applications §8）。 */
export const IA_METADATA_CHALLENGE_ENDPOINT = 'authorization_challenge_endpoint';

/** Authorization Challenge の要求・応答で使う IA 固有のパラメータ名（§6.1 / §6.2）。 */
export const IA_PARAM = {
  interactionTypesSupported: 'interaction_types_supported',
  interactionTypeRequired: 'interaction_type_required',
  authSession: 'auth_session',
  openid4vpRequest: 'openid4vp_request',
  openid4vpResponse: 'openid4vp_response',
  authorizationCode: 'authorization_code',
} as const;

/** KB-JWT の `aud` に付ける接頭辞（Appendix A.3.5）。後ろは Challenge Endpoint の derived origin。 */
export const IA_AUDIENCE_PREFIX = 'ia:';
