/**
 * ファサード `receiveCredential` の grant 別の受領フロー（`receive.ts` から分離。300 行上限のため）。
 *
 * `authorization_code`（PAR + PKCE）と `pre-authorized_code` の 2 経路。Metadata 取得と grant の選択は
 * `receive.ts` が持ち、ここは解決済みのエンドポイント（`IssuerEndpoints`）から VC の生文字列を受領するまでを担う。
 * セキュリティ上の注意は `receive.ts` の冒頭を参照（Offer は攻撃者が影響し得る入力 / 例外の `context` は固定識別子のみ）。
 */

import { ErrorCodes, VericertsError } from '../../../errors.js';
import { ownProperty } from '../../../prototype-safety/own-property.js';
import type { IssuerEndpoints } from '../../eudi/issuance/metadata.js';
import { receiveCredentialViaAuthorizationCode } from '../authz-flow/receive.js';
import { buildCredentialProof, planCredentialProof, proofTypesOf } from '../credential-proof.js';
import { dpopProofRebuilder } from '../dpop-nonce/index.js';
import { resolveAuthorizationServer } from '../identifier/authorization-server.js';
import type { AuthorizationCodeGrant, CredentialOffer } from '../offer/oid4vci-offer.js';
import { requestCredential } from '../oid4vci.js';
import { fetchAuthorizationServerMetadata } from '../oid4vci-as-metadata.js';
import { credentialRequestDpop } from '../oid4vci-credential-dpop.js';
import { resolveProofNonceAndDpopNonce } from '../oid4vci-proof-nonce.js';
import { requestTokenPreAuthorized } from '../token/oid4vci-token.js';
import { resolvePreAuthorizedTokenEndpoint } from '../token/oid4vci-token-endpoint.js';
import {
  resolveCredentialConfigurationId,
  resolveCredentialDefinitionType,
  resolveCredentialVct,
} from './credential-definition.js';
import { facadeFailure, type ResolvedReceiveDeps } from './deps.js';
import { resolveAuthorizationScope } from './scope.js';

/**
 * `authorization_code` 経路。AS Metadata を引いて 4 エンドポイントを揃え、
 * `receiveCredentialViaAuthorizationCode` へ委譲する。
 */
export async function viaAuthorizationCode(
  offer: CredentialOffer,
  grant: AuthorizationCodeGrant,
  issuer: IssuerEndpoints,
  deps: ResolvedReceiveDeps,
): Promise<string> {
  // 認可 UI・`client_id`・`redirect_uri` はこの経路でのみ必須。未指定を「認可をスキップする」と
  // 解釈すると、ユーザーの同意も認可コードも無いまま Token Request へ進む経路が生まれる。
  if (deps.authorize === undefined) {
    throw facadeFailure('missing_authorize');
  }
  // `profile: 'haip'` の `authorization_code` 経路は Wallet Attestation（Appendix E）が必須（HAIP 1.0 §4.4.1。Q16）。
  // 無ければ、無認証の PAR / Token を送らないよう、AS Metadata の取得より前に拒否する。`profile` 未指定は必須にしない。
  if (deps.profile === 'haip' && deps.getClientAttestation === undefined) {
    throw facadeFailure('client_authentication_required');
  }
  // `client_id` は Wallet Attestation を使うときは省略でき、その `sub` を使う。
  if (
    (deps.clientId === undefined && deps.getClientAttestation === undefined) ||
    deps.redirectUri === undefined
  ) {
    throw facadeFailure('missing_client_registration');
  }
  // `scope` は PAR を送る前に決める（取れなければ AS Metadata の取得より前に拒否し、通信を増やさない）。
  const scope = resolveAuthorizationScope(offer, issuer, deps.scope);
  const as = resolveAuthorizationServer(
    grant,
    issuer.authorizationServers,
    offer.credential_issuer,
  );
  const asEndpoints = await fetchAuthorizationServerMetadata(as, deps.fetchImpl);
  const result = await receiveCredentialViaAuthorizationCode(
    {
      endpoints: {
        parEndpoint: asEndpoints.parEndpoint,
        authorizationEndpoint: asEndpoints.authorizationEndpoint,
        // 認可コードを発行した AS の Token Endpoint で引き換える（RFC 6749 §4.1.3。OID4VCI 1.0 の
        // Issuer Metadata に `token_endpoint` は無い）。Issuer と AS が別ホストでも
        // コードと `code_verifier` は AS 以外へ流れない。
        tokenEndpoint: asEndpoints.tokenEndpoint,
        credentialEndpoint: issuer.credentialEndpoint,
        nonceEndpoint: issuer.nonceEndpoint,
      },
      // JWT Proof の `aud` は Credential Issuer Identifier（OID4VCI 1.0 §8.2.1.1）。
      credentialIssuer: offer.credential_issuer,
      // 認可応答の `iss` を AS Metadata の `issuer` と完全一致で照合させる（AS mix-up 対策）。
      authorizationServerIssuer: asEndpoints.issuer,
      clientId: deps.clientId,
      redirectUri: deps.redirectUri,
      format: deps.format,
      credentialDefinition: { type: resolveCredentialDefinitionType(offer, issuer) },
      vct: resolveCredentialVct(offer, issuer),
      credentialConfigurationId: resolveCredentialConfigurationId(
        offer,
        deps.finalCredentialRequest,
      ),
      // Key Attestation の載せ方を決めるための Issuer の `proof_types_supported`（通信前の判定に使う）。
      proofTypes: proofTypesOf(issuer, offer),
      scope,
      clientAssertion: deps.clientAssertion,
      clientAssertionType: deps.clientAssertionType,
    },
    {
      signer: deps.signer,
      holderDid: deps.holderDid,
      keyId: deps.keyId,
      authorize: deps.authorize,
      // 値が undefined でも own プロパティとして載せ、下流の DI 解決が汚染値を掴まないようにする。
      fetchImpl: deps.fetchImpl,
      createDpopProof: deps.createDpopProof,
      keyAttestationProvider: deps.keyAttestationProvider,
      getClientAttestation: deps.getClientAttestation,
      clientAttestationSigner: deps.clientAttestationSigner,
      // 相関 ID は下位フローがそのまま PAR / Token / Credential の 3 経路へ載せる。
      correlationContext: deps.correlationContext,
    },
  );
  if (result.status === 'deferred') {
    throw new VericertsError(ErrorCodes.CREDENTIAL_REQUEST_FAILED, {
      context: { reason: 'deferred_not_supported' },
    });
  }
  return result.credential;
}

/** `pre-authorized_code` 経路。Token → JWT Proof → Credential を直接繋ぐ。 */
export async function viaPreAuthorizedCode(
  offer: CredentialOffer,
  grant: object,
  issuer: IssuerEndpoints,
  deps: ResolvedReceiveDeps,
): Promise<string> {
  const code = ownProperty<unknown>(grant, 'pre-authorized_code');
  // **多層防御。到達不能である。** `parseGrants`（`oid4vci-offer-grants.ts`）は
  // `pre-authorized_code` が非空文字列でない grant を `3003`（`context.reason` なし）で先に弾き、
  // 妥当だったときだけ `grants` にキーを加える。この検査は他の経路から渡された値にも同じ制約を適用する。
  if (typeof code !== 'string' || code.length === 0) {
    throw new VericertsError(ErrorCodes.OFFER_URI_PARSE_FAILED, {
      context: { reason: 'unsupported_grant' },
    });
  }
  // Token Endpoint は AS Metadata の `token_endpoint`。AS は `authorization_code` 経路と同じ規則
  // （grant の `authorization_server` を `authorization_servers` と照合。無ければ先頭、それも無ければ
  // `credential_issuer` 自身。OID4VCI 1.0 §4.1.1 / §11.2.3）で選ぶ。旧 Draft の Issuer Metadata
  // `token_endpoint` は AS Metadata に**到達できない**ときだけ使う（検査起因の拒否は迂回しない）。
  const { tokenEndpoint } = await resolvePreAuthorizedTokenEndpoint(
    grant,
    issuer,
    offer.credential_issuer,
    deps.fetchImpl,
  );
  // Key Attestation の載せ方は通信前に決める（`key_attestations_required` なのに供給元が無い・`attestation` のみ告知で
  // 旧 Draft 形、は 1 回限りの pre-authorized_code を使う前に拒否する）。
  const proofPlan = planCredentialProof(
    proofTypesOf(issuer, offer),
    deps.keyAttestationProvider,
    deps.finalCredentialRequest,
  );
  // Token Endpoint 用の proof（RFC 9449 §5）。`htu` は
  // 送信先ごとに束縛される（RFC 9449 §4.3）ため、Credential Endpoint 用とは
  // **別に生成する**（使い回すと `htu` が食い違って AS に拒否される）。`createDpopProof` 未指定なら
  // `undefined` のままで、`DPoP` ヘッダは出ない = 従来どおり Bearer 束縛の access_token を得る。
  const token = await requestTokenPreAuthorized(tokenEndpoint, {
    preAuthorizedCode: code,
    txCode: deps.txCode,
    clientAssertion: deps.clientAssertion,
    clientAssertionType: deps.clientAssertionType,
    dpop: deps.createDpopProof?.(tokenEndpoint),
    // `use_dpop_nonce`（RFC 9449 §8）を受けたら nonce 付き proof で 1 回だけ再送する。
    rebuildDpop: dpopProofRebuilder(deps.createDpopProof, tokenEndpoint),
    // Token と Credential で同じ相関 ID を載せる（1 回の受領操作 = 1 本のトレース）。
    correlationContext: deps.correlationContext,
    fetchImpl: deps.fetchImpl,
  });
  // `nonce` は Token Response の `c_nonce`（旧 Draft）→ Nonce Endpoint → 省略の順で解決する。
  // `aud` は Credential Issuer Identifier（OID4VCI 1.0 §8.2.1.1）。
  const { nonce, dpopNonce } = await resolveProofNonceAndDpopNonce(
    token.cNonce,
    issuer.nonceEndpoint,
    deps.fetchImpl,
  );
  const proof = await buildCredentialProof(proofPlan, {
    nonce,
    audience: offer.credential_issuer,
    holderDid: deps.holderDid,
    keyId: deps.keyId,
    signer: deps.signer,
  });
  // **AS が DPoP 束縛トークンを返した場合にだけ** Credential Endpoint 用の proof を載せる。
  // 判定と `ath` 用の access_token 受け渡しは `credentialRequestDpop` に集約する。
  const credentialDpop = credentialRequestDpop(
    token.tokenType,
    token.accessToken,
    issuer.credentialEndpoint,
    deps.createDpopProof,
    // Nonce Endpoint の `DPoP-Nonce` は、Credential Endpoint への最初の proof から載せる。
    dpopNonce,
  );
  const result = await requestCredential({
    credentialEndpoint: issuer.credentialEndpoint,
    accessToken: token.accessToken,
    format: deps.format,
    credentialDefinition: { type: resolveCredentialDefinitionType(offer, issuer) },
    // SD-JWT VC は告知された `vct` で型を伝える。告知が無ければ従来どおり credential_definition。
    vct: resolveCredentialVct(offer, issuer),
    credentialConfigurationId: resolveCredentialConfigurationId(offer, deps.finalCredentialRequest),
    ...proof,
    dpop: credentialDpop,
    rebuildDpop: dpopProofRebuilder(deps.createDpopProof, issuer.credentialEndpoint, {
      accessToken: token.accessToken,
    }),
    tokenType: token.tokenType,
    correlationContext: deps.correlationContext,
    fetchImpl: deps.fetchImpl,
  });
  if (result.status === 'deferred') {
    throw new VericertsError(ErrorCodes.CREDENTIAL_REQUEST_FAILED, {
      context: { reason: 'deferred_not_supported' },
    });
  }
  return result.credential;
}
