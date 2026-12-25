/**
 * OpenID4VCI 1.1 Interactive Authorization（IA）の PoC（SD-JWT VC の提示だけ）。
 *
 * OpenID4VCI 1.1 Working Group Draft -01（Implementers Draft 未到達）に基づく。通常の OID4VCI
 * フローはこのディレクトリを参照せず、呼び出し側が本関数を明示的に呼んだときだけ動く。
 *
 * 流れ: AS Metadata の取得 → Initial Request（`interaction_types_supported` + PKCE）→
 * 403 `insufficient_authorization` → 提示 → `auth_session` + `openid4vp_response` の再要求 →
 * `authorization_code` → Token Request。Credential Request は呼び出し側が `requestCredential` で行う。
 *
 * 未対応: 署名付き提示要求、`ia_post.jwt`、`auth_via_web`（型の境界は `types.ts`）、
 * Challenge Endpoint のクライアント認証（`client_assertion` / Wallet Attestation）、DPoP。
 *
 * OpenID4VCI 1.1 の IA 以外の変更点と、対応するときの考慮点（いずれも未実装）:
 * - Credential Offer の `issuer_redirect_uri` / Issuer Metadata の `expected_redirect_uris`:
 *   完全一致で照合してから呼び出し側へ渡す。SDK は遷移しない。
 * - `credential_dataset_id` / `credential_dataset_tag`: Credential / Deferred Response の任意メンバ。
 *   不透明な文字列として単純比較し、置き換えの判定は保存層に置く。
 * - Credential Response の `credential_metadata`: Issuer Metadata より新しい表示情報として扱う。
 * - `invalid_tx_code`: Token Endpoint の失敗は現在本文を読まずに `8010` へ丸める。区別するには
 *   エラーコードだけを許可リストで読む。
 * - proof の `nonce` 条件（`nonce_endpoint` の有無が基準）: `resolveProofNonce` の解決順を見直す。
 * - Credential Issuer Identifier の末尾 `/` 除去: Metadata URL の組み立ては既に除去している。
 *
 * @experimental
 */

import { ErrorCodes, VericertsError } from '../../../errors.js';
import type { FetchLike } from '../../../fetch-di.js';
import { resolveInjectedFetch } from '../../../fetch-di.js';
import { isNonBlankString } from '../../../prototype-safety/non-empty-string.js';
import { nonObjectPrototypeProperty, ownProperty } from '../../../prototype-safety/own-property.js';
import type { SdJwtPresentationInput } from '../../oid4vp/oid4vp.js';
import {
  fetchVerifiedAuthorizationServerDocument,
  requireHttpsEndpoint,
} from '../oid4vci-as-metadata.js';
import { generatePkcePair } from '../oid4vci-pkce.js';
import { CODE_CHALLENGE_METHOD_S256, RESPONSE_TYPE_CODE } from '../par/params.js';
import { requestTokenAuthorizationCode } from '../token/oid4vci-token.js';
import type { TokenResponse } from '../token/oid4vci-token-http.js';
import {
  type ChallengeResponse,
  interactiveFailure,
  postAuthorizationChallenge,
} from './challenge.js';
import {
  IA_ERROR_INSUFFICIENT_AUTHORIZATION,
  IA_ERROR_MISSING_INTERACTION_TYPE,
  IA_INTERACTION_OPENID4VP_PRESENTATION,
  IA_METADATA_CHALLENGE_ENDPOINT,
  IA_PARAM,
} from './constants.js';
import { buildInteractiveVpToken, parseInteractivePresentationRequest } from './presentation.js';
import type {
  InteractiveAuthorizationDeps,
  InteractiveAuthorizationIssuerCheck,
  InteractiveAuthorizationIssuerVerifier,
  InteractiveAuthorizationOptions,
  InteractiveAuthorizationPresenter,
} from './types.js';

/** 1 回のフローで応じる提示の上限。同じ要求を返し続ける AS に提示を繰り返さない。 */
const MAX_INTERACTIONS = 5;

/** 既定の `iss` 検証（`InteractiveAuthorizationIssuerVerifier` の説明を参照）。 */
const defaultVerifyIssuer: InteractiveAuthorizationIssuerVerifier = ({ iss, expectedIssuer }) =>
  iss === undefined || iss === expectedIssuer;

/** AS Metadata から解決した値。 */
interface InteractiveServer {
  readonly issuer: string;
  readonly challengeEndpoint: string;
  readonly tokenEndpoint: string;
  readonly issParameterSupported: boolean;
}

async function discover(
  authorizationServer: string,
  fetchImpl: FetchLike,
): Promise<InteractiveServer> {
  const metadata = await fetchVerifiedAuthorizationServerDocument(authorizationServer, fetchImpl);
  if (ownProperty<unknown>(metadata, IA_METADATA_CHALLENGE_ENDPOINT) === undefined) {
    throw interactiveFailure('interactive_authorization_unsupported');
  }
  return {
    issuer: ownProperty<string>(metadata, 'issuer') as string,
    challengeEndpoint: requireHttpsEndpoint(metadata, IA_METADATA_CHALLENGE_ENDPOINT),
    tokenEndpoint: requireHttpsEndpoint(metadata, 'token_endpoint'),
    issParameterSupported:
      ownProperty<unknown>(metadata, 'authorization_response_iss_parameter_supported') === true,
  };
}

/** Initial Request（§6.1.1）の form。 */
function initialParams(
  options: InteractiveAuthorizationOptions,
  clientId: string,
  redirectUri: string | undefined,
  codeChallenge: string,
): URLSearchParams {
  const params = new URLSearchParams({
    response_type: RESPONSE_TYPE_CODE,
    client_id: clientId,
    code_challenge: codeChallenge,
    code_challenge_method: CODE_CHALLENGE_METHOD_S256,
    // カンマ区切り（§6.1.1）。告知するのは実装済みの種別だけ。
    [IA_PARAM.interactionTypesSupported]: IA_INTERACTION_OPENID4VP_PRESENTATION,
  });
  if (redirectUri !== undefined) {
    params.set('redirect_uri', redirectUri);
  }
  const scope = ownProperty<string>(options, 'scope');
  if (scope !== undefined) {
    params.set('scope', scope);
  }
  const details = ownProperty<unknown>(options, 'authorizationDetails');
  if (details !== undefined) {
    params.set('authorization_details', JSON.stringify(details));
  }
  return params;
}

/**
 * Interactive Authorization で AS の求める SD-JWT VC を提示し、Access Token を取得する。
 *
 * OpenID4VCI 1.1 Working Group Draft -01（Implementers Draft 未到達）の PoC で、仕様の確定に合わせて
 * 互換性なく変更する。提示の同意と VC の選択は `deps.present` が担う。戻り値の Access Token で
 * `requestCredential` を呼んで Credential を受領する。
 *
 * @throws `VericertsError`。AS Metadata の取得失敗と通信失敗は `3004`、不正な入力・AS の拒否・
 *         `iss` 不一致・未対応のインタラクション・Token Request 失敗は `8010`、不正な提示要求は
 *         `8030`、提示の拒否（`present` の throw）と要求に合わない提示入力は `8035`、
 *         SD-JWT VC 以外の提示は `8050`。提示要求の `dcql_query` が SDK 非対応の format
 *         （例: `mso_mdoc`）を含む場合も `parseDcqlQuery` が `8050` を投げる。提示の構築
 *         （`buildVPToken`）では、各プリミティブのエラー（`HOLDER_BIND_MISMATCH`（`3012`）・
 *         `SIG_INVALID`（`3010`）など）がそのまま伝わる。
 *
 * @experimental
 */
export async function requestTokenViaInteractiveAuthorization(
  options: InteractiveAuthorizationOptions,
  deps: InteractiveAuthorizationDeps,
): Promise<TokenResponse> {
  const authorizationServer = ownProperty<unknown>(options, 'authorizationServer');
  const clientId = ownProperty<unknown>(options, 'clientId');
  const redirectUri = ownProperty<string>(options, 'redirectUri');
  if (!isNonBlankString(authorizationServer) || !isNonBlankString(clientId)) {
    throw interactiveFailure('invalid_options');
  }
  const present = nonObjectPrototypeProperty<InteractiveAuthorizationPresenter>(deps, 'present');
  const verifierDep = nonObjectPrototypeProperty<InteractiveAuthorizationIssuerVerifier>(
    deps,
    'verifyIssuer',
  );
  if (
    typeof present !== 'function' ||
    (verifierDep !== undefined && typeof verifierDep !== 'function')
  ) {
    throw interactiveFailure('invalid_flow_deps');
  }
  const verifyIssuer = verifierDep ?? defaultVerifyIssuer;
  // Metadata 取得・Challenge・Token Request の 3 経路で、取り出し元をレシーバにした同じ関数を使う。
  const { doFetch, receiver } = resolveInjectedFetch(deps);
  const fetchImpl: FetchLike = receiver === undefined ? doFetch : doFetch.bind(receiver);

  const server = await discover(authorizationServer, fetchImpl);

  const assertIssuer = async (
    body: object,
    response: InteractiveAuthorizationIssuerCheck['response'],
  ): Promise<void> => {
    let accepted: unknown;
    try {
      accepted = await verifyIssuer.call(deps, {
        iss: ownProperty<unknown>(body, 'iss'),
        expectedIssuer: server.issuer,
        issParameterSupported: server.issParameterSupported,
        response,
      });
    } catch {
      accepted = false;
    }
    if (accepted !== true) {
      throw interactiveFailure('iss_rejected');
    }
  };

  const pkce = generatePkcePair();
  let response: ChallengeResponse = await postAuthorizationChallenge(
    server.challengeEndpoint,
    initialParams(options, clientId, redirectUri, pkce.codeChallenge),
    { fetchImpl },
  );

  for (let interactions = 0; response.status !== 200; interactions += 1) {
    const { status, body } = response;
    const error = ownProperty<unknown>(body, 'error');
    if (status !== 403 || error !== IA_ERROR_INSUFFICIENT_AUTHORIZATION) {
      throw interactiveFailure(
        error === IA_ERROR_MISSING_INTERACTION_TYPE
          ? IA_ERROR_MISSING_INTERACTION_TYPE
          : 'authorization_challenge_rejected',
      );
    }
    await assertIssuer(body, 'interaction_required');
    if (
      ownProperty<unknown>(body, IA_PARAM.interactionTypeRequired) !==
      IA_INTERACTION_OPENID4VP_PRESENTATION
    ) {
      throw interactiveFailure('unsupported_interaction_type');
    }
    const authSession = ownProperty<unknown>(body, IA_PARAM.authSession);
    if (!isNonBlankString(authSession)) {
      throw interactiveFailure('missing_auth_session');
    }
    if (interactions >= MAX_INTERACTIONS) {
      throw interactiveFailure('too_many_interactions');
    }
    const query = parseInteractivePresentationRequest(
      ownProperty<unknown>(body, IA_PARAM.openid4vpRequest),
      server.challengeEndpoint,
    );
    let inputs: readonly SdJwtPresentationInput[];
    try {
      inputs = await present.call(deps, {
        authorizationServer: server.issuer,
        authorizationChallengeEndpoint: server.challengeEndpoint,
        ...query,
      });
    } catch {
      // ユーザーの拒否を含む。例外の詳細は載せず、何も送らない。
      throw new VericertsError(ErrorCodes.PRESENTATION_SUBMIT_FAILED, {
        context: { reason: 'presentation_not_provided' },
        retriable: false,
      });
    }
    const vpToken = buildInteractiveVpToken(query, server.challengeEndpoint, inputs);
    response = await postAuthorizationChallenge(
      server.challengeEndpoint,
      new URLSearchParams({
        [IA_PARAM.authSession]: authSession,
        [IA_PARAM.openid4vpResponse]: JSON.stringify({ vp_token: vpToken }),
      }),
      { fetchImpl },
    );
  }

  await assertIssuer(response.body, 'authorization_code');
  const code = ownProperty<unknown>(response.body, IA_PARAM.authorizationCode);
  if (!isNonBlankString(code)) {
    throw interactiveFailure('missing_authorization_code');
  }
  return requestTokenAuthorizationCode(server.tokenEndpoint, {
    code,
    codeVerifier: pkce.codeVerifier,
    redirectUri,
    clientId,
    fetchImpl,
  });
}
