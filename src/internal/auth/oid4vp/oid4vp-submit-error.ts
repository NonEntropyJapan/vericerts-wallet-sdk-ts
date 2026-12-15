/**
 * OID4VP §8.5 のエラー応答の送信（`direct_post` / `direct_post.jwt`）。
 *
 * ユーザー拒否・合致する保持 Credential なし・要求の解析失敗のとき、Verifier へ `error`
 * （`access_denied` ほか。{@link PresentationErrorCode}）を返す。成功応答は `oid4vp-submit.ts`。
 *
 * | `response_mode`   | POST 本文                                                     |
 * | ----------------- | ------------------------------------------------------------- |
 * | `direct_post`     | `error` + `state`（あれば）                                   |
 * | `direct_post.jwt` | `response`（`{ error, state? }` の JWE）。暗号化できなければ平文の `error` + `state` |
 *
 * 送信先の安全性（https・公開ホスト・リダイレクト非追従）は成功応答と同じ規則を
 * `oid4vp-post-form.ts` から共有する。タイムアウトは 10 秒。
 *
 * セキュリティ上の注意:
 * - 本文は `error` + `state` だけ。`error_description`・失敗理由・内部例外・保持 Credential の有無・
 *   成功データ（`vp_token` など）は載せない。`access_denied` は「保持なし」と「拒否」を区別させない。
 * - **信頼未確立の送信先**（要求の解析に失敗して未検証の入力から作った送信先。`clientMetadata` を持たない）
 *   へは、`direct_post.jwt` でも常に平文（OID4VP §8.3.1 の MAY）で送り、未検証の `client_metadata` を
 *   暗号処理へ渡さない。相関 ID ヘッダも付けない（呼び出し側の `correlationContext` を渡さない）。
 * - 信頼確立後（`clientMetadata` あり）の `direct_post.jwt` は暗号化を試み、`8036`（暗号化パラメータを
 *   解決できない）/ `8037`（JWE 構築失敗）のときに限り平文の `error` + `state` へフォールバックする。
 *   それ以外の例外ではフォールバックしない。
 * - 応答本文は読まない。リダイレクトは追従せず（`8035`）、ログに URL・`state` を残さない。
 *
 * RFC 6749 §4.1.2.1 との関係: 同節は無効なクライアント・リダイレクト URI へ自動で送ってはならないと
 * 定める。本関数は OID4VP §8.5（`direct_post` は Wallet から Verifier への直接 POST でリダイレクトでは
 * ない）に従い、信頼未確立の `response_uri` にも送る。緩和策は上記の安全規則（https・公開ホスト・
 * リダイレクト非追従・本文は `error` + `state` のみ・相関 ID なし・平文のみ）。**残存リスク**として、
 * 送信先へ利用者の IP アドレスと「要求を開いた」事実・`state` が渡る（直接形式は取得が無く新規の漏洩）。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import { buildEncryptedResponse, resolveResponseEncryption } from '../jwe/index.js';
import type { PresentationErrorCode, PresentationErrorTarget } from './oid4vp-error-mapping.js';
import { postFormTo } from './oid4vp-post-form.js';
import {
  RESPONSE_MODE_DIRECT_POST,
  RESPONSE_MODE_DIRECT_POST_JWT,
  type SubmitPresentationOptions,
} from './oid4vp-submit.js';

/** エラー応答の送信のタイムアウト（ミリ秒）。応答本文は使わないため成功応答（30 秒）より短い。 */
const ERROR_SUBMIT_TIMEOUT_MS = 10_000;

/** `submitPresentationError` の任意パラメータ。 */
export type SubmitPresentationErrorOptions = Pick<
  SubmitPresentationOptions,
  'fetchImpl' | 'walletNonce' | 'correlationContext'
>;

/** 平文のエラー応答本文（`error` + `state`）。 */
function buildPlainErrorBody(
  error: PresentationErrorCode,
  state: string | undefined,
): URLSearchParams {
  const params = new URLSearchParams();
  params.set('error', error);
  if (state !== undefined) {
    params.set('state', state);
  }
  return params;
}

/** 暗号化できないとき（`8036` / `8037`）だけ §8.3.1 の MAY に従って平文へ落とす対象か。 */
function isEncryptionFailure(failure: unknown): boolean {
  return (
    failure instanceof VericertsError &&
    (failure.code === ErrorCodes.VP_RESPONSE_ENCRYPTION_UNSUPPORTED ||
      failure.code === ErrorCodes.VP_RESPONSE_ENCRYPTION_FAILED)
  );
}

/**
 * `direct_post.jwt` のエラー応答本文（`response=<JWE>`）を組み立てる。暗号化できなければ平文の本文。
 *
 * 暗号化には**信頼確立後の** `clientMetadata`（own 限定）だけを使う。`apv` は要求の `nonce`、
 * `apu` は `walletNonce` から導出する（成功応答と同じ）。`nonce` を持たない送信先は暗号化しない。
 */
async function buildJwtErrorBody(
  target: PresentationErrorTarget,
  error: PresentationErrorCode,
  state: string | undefined,
  options: SubmitPresentationErrorOptions,
): Promise<URLSearchParams> {
  const clientMetadata = ownProperty<Readonly<Record<string, unknown>>>(target, 'clientMetadata');
  const nonce = ownProperty<unknown>(target, 'nonce');
  // 信頼未確立（`clientMetadata` なし）の送信先は暗号化しない。未検証の `client_metadata` を暗号処理へ渡さない。
  if (clientMetadata === undefined || typeof nonce !== 'string') {
    return buildPlainErrorBody(error, state);
  }
  try {
    const encryption = resolveResponseEncryption(clientMetadata);
    const walletNonce = ownProperty<string>(options, 'walletNonce');
    const response = await buildEncryptedResponse(
      encryption,
      { error, ...(state !== undefined ? { state } : {}) },
      nonce,
      walletNonce,
    );
    const params = new URLSearchParams();
    // `state` は JWE ペイロード内に含まれるため、フォーム本文には載せない（成功応答と同じ）。
    params.set('response', response);
    return params;
  } catch (failure) {
    if (isEncryptionFailure(failure)) {
      // 暗号化できない理由の詳細は載せない。
      return buildPlainErrorBody(error, state);
    }
    throw failure;
  }
}

/**
 * Verifier へ OID4VP §8.5 のエラー応答を送る。
 *
 * 送信形式は `target.responseMode` で決まる。検証済みの `PresentationRequest` はそのまま `target` として
 * 渡せる（`clientMetadata` と `nonce` を持つので、`direct_post.jwt` は暗号化して送る）。要求の解析に失敗した場合は
 * `onRequestRejected` が渡す未検証の `target`（`clientMetadata` なし）を使い、常に平文で送る。
 *
 * 呼び出し側は結果を握ってよい（エラー応答の送信失敗が dApp への応答を変えない）。1 要求につき 1 回だけ呼ぶこと。
 *
 * @param target 送信先（`responseUri` / `state?` / `responseMode` / 信頼確立後のみ `clientMetadata`）。
 * @param error 送る `error` 種別。
 * @param options `fetchImpl` / `walletNonce` / `correlationContext`。`correlationContext` は
 *                `clientMetadata` を持つ（信頼確立後の）送信先にだけ使う。
 * @throws 未対応 response_mode / 非 https・非公開ホストの `response_uri` / リダイレクト応答 /
 *         非 2xx / ネットワーク失敗・タイムアウト（VericertsError、code `8035`）。
 */
export async function submitPresentationError(
  target: PresentationErrorTarget,
  error: PresentationErrorCode,
  options: SubmitPresentationErrorOptions = {},
): Promise<void> {
  const responseMode = ownProperty<unknown>(target, 'responseMode');
  const responseUri = ownProperty<unknown>(target, 'responseUri');
  const stateValue = ownProperty<unknown>(target, 'state');
  const state = typeof stateValue === 'string' && stateValue.length > 0 ? stateValue : undefined;
  if (
    (responseMode !== RESPONSE_MODE_DIRECT_POST &&
      responseMode !== RESPONSE_MODE_DIRECT_POST_JWT) ||
    typeof responseUri !== 'string'
  ) {
    throw new VericertsError(ErrorCodes.PRESENTATION_SUBMIT_FAILED, {
      context: { reason: 'unsupported_response_mode' },
    });
  }
  const params =
    responseMode === RESPONSE_MODE_DIRECT_POST_JWT
      ? await buildJwtErrorBody(target, error, state, options)
      : buildPlainErrorBody(error, state);
  // 相関 ID ヘッダは信頼確立後の送信先（`clientMetadata` あり）にだけ付ける。
  const trusted = ownProperty<unknown>(target, 'clientMetadata') !== undefined;
  await postFormTo(responseUri, params, options, {
    timeoutMs: ERROR_SUBMIT_TIMEOUT_MS,
    correlation: trusted,
    // 応答本文は読まない（`postFormTo` が解放する）。
    onOk: async () => undefined,
  });
}
