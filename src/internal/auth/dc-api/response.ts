/**
 * DC API の応答生成（OpenID4VP 1.0 Appendix A.4）。
 *
 * 応答は HTTP で送らず、呼び出し側がプラットフォームの API へ `data` として返す。
 *
 * - audience は署名付き要求でも `client_id` ではなく `origin:<Origin>`。`createDcApiResponse` は、
 *   すべての提示の holder binding がこの audience と要求の `nonce` に一致することを確かめ、違う提示
 *   （`client_id` 宛に作ったもの等）を返さない。
 * - `dc_api` は `{ vp_token }`、`dc_api.jwt` は `{ response }`（JWE）。`state` は定義されない。
 */

import { decodeCompactJws } from '../../credential/vc/jws.js';
import { ErrorCodes, VericertsError } from '../../errors.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import { buildEncryptedResponse, resolveResponseEncryption } from '../jwe/response-encryption.js';
import { buildVPToken, type PresentationInput } from '../oid4vp/oid4vp.js';
import type { PresentationErrorCode } from '../oid4vp/oid4vp-error-mapping.js';
import { type DcqlVpToken, vpTokenPresentations } from '../oid4vp/vp-token.js';
import { authorizeRequestedClaims } from '../rp-authorization/authorize-requested-claims.js';
import type { DcApiErrorData, DcApiPresentationRequest, DcApiResponseData } from './types.js';

/** 応答の audience（`origin:<Origin>`）。 */
function audienceOf(request: DcApiPresentationRequest): string {
  return `origin:${ownProperty<string>(request, 'origin')}`;
}

/**
 * DC API の要求に答える VP Token を構成する。KB-JWT / JWT-VP の `aud` は `origin:<Origin>`。
 * 提示入力と失敗の扱いは `buildVPToken` と同じ。
 *
 * `rpAuthorizedScope` を持つ要求は、要求属性が認可スコープ外（`10310`）・`purpose` が不整合（`10311`）なら
 * 1 件も署名せず拒否する。
 *
 * @experimental 挙動・シグネチャが変わり得る（v1.0 で `@stable` 昇格予定）。
 */
export function buildDcApiVPToken(
  request: DcApiPresentationRequest,
  inputs: readonly PresentationInput[],
): DcqlVpToken {
  authorizeRequestedClaims(request);
  // `dcqlQuery` を持つ要求への `buildVPToken` は常に DCQL 形を返す。
  return buildVPToken(
    {
      nonce: ownProperty<string>(request, 'nonce') as string,
      clientId: audienceOf(request),
      dcqlQuery: ownProperty<DcApiPresentationRequest['dcqlQuery']>(request, 'dcqlQuery'),
      transactionData: ownProperty<DcApiPresentationRequest['transactionData']>(
        request,
        'transactionData',
      ),
    },
    inputs,
  ) as DcqlVpToken;
}

/** 提示の holder binding（SD-JWT の KB-JWT / JWT-VP）の payload。読めなければ `undefined`。 */
function holderBindingClaims(presentation: unknown): Record<string, unknown> | undefined {
  if (typeof presentation !== 'string') {
    return undefined;
  }
  // SD-JWT は末尾の `~` 以降が KB-JWT（無ければ空文字列）。`~` の無い JWT-VP は全体を読む。
  try {
    return decodeCompactJws(presentation.slice(presentation.lastIndexOf('~') + 1)).payload;
  } catch {
    return undefined;
  }
}

/**
 * すべての提示が `audience` と `nonce` に束縛されていることを確かめる（署名の検証は Verifier の責務）。
 *
 * @throws DCQL 形でない・空の `vp_token`（`8035`）、束縛の無い / 違う提示（`3012`）。
 */
function assertVpTokenBound(vpToken: DcqlVpToken, audience: string, nonce: string): void {
  const presentations =
    typeof vpToken === 'object' && vpToken !== null && !Array.isArray(vpToken)
      ? vpTokenPresentations(vpToken)
      : [];
  if (presentations.length === 0) {
    throw new VericertsError(ErrorCodes.PRESENTATION_SUBMIT_FAILED, {
      context: { reason: 'vp_token_not_dcql' },
      retriable: false,
    });
  }
  for (const presentation of presentations) {
    const claims = holderBindingClaims(presentation);
    if (
      claims === undefined ||
      ownProperty<unknown>(claims, 'aud') !== audience ||
      ownProperty<unknown>(claims, 'nonce') !== nonce
    ) {
      throw new VericertsError(ErrorCodes.HOLDER_BIND_MISMATCH, {
        context: { reason: 'dc_api_presentation_binding_mismatch' },
      });
    }
  }
}

/**
 * DC API の成功応答の `data` を作る。
 *
 * @param request `parseDcApiRequest` の戻り値。
 * @param vpToken `buildDcApiVPToken` が構成した VP Token。
 * @returns `dc_api` は `{ vp_token }`、`dc_api.jwt` は `{ response }`。
 * @throws DCQL 形でない `vp_token` / 未対応の `response_mode`（`8035`）、audience・`nonce` の違う提示
 *         （`3012`）、暗号化パラメータを解決できない（`8036`）、JWE 構築の失敗（`8037`）。
 *         暗号化できなくても平文にはフォールバックしない。
 *
 * @experimental 挙動・シグネチャが変わり得る（v1.0 で `@stable` 昇格予定）。
 */
export async function createDcApiResponse(
  request: DcApiPresentationRequest,
  vpToken: DcqlVpToken,
): Promise<DcApiResponseData> {
  const nonce = ownProperty<string>(request, 'nonce') as string;
  assertVpTokenBound(vpToken, audienceOf(request), nonce);
  const responseMode = ownProperty<string>(request, 'responseMode');
  if (responseMode === 'dc_api') {
    return { vp_token: vpToken };
  }
  if (responseMode !== 'dc_api.jwt') {
    throw new VericertsError(ErrorCodes.PRESENTATION_SUBMIT_FAILED, {
      context: { reason: 'unsupported_response_mode' },
      retriable: false,
    });
  }
  const encryption = resolveResponseEncryption(
    ownProperty<DcApiPresentationRequest['clientMetadata']>(request, 'clientMetadata'),
  );
  return { response: await buildEncryptedResponse(encryption, { vpToken }, nonce) };
}

/**
 * DC API のプロトコルエラー応答の `data`（`{ error }`。`dc_api.jwt` でも暗号化しない）を作る。
 *
 * @experimental 挙動・シグネチャが変わり得る（v1.0 で `@stable` 昇格予定）。
 */
export function createDcApiErrorResponse(error: PresentationErrorCode): DcApiErrorData {
  return { error };
}
