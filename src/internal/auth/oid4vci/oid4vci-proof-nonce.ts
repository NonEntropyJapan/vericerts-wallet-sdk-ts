/**
 * JWT Proof の `nonce` の解決（OID4VCI 1.0 §7 / §8.2.1.1）。
 *
 * `receiveCredential`（facade）/ `receiveCredentialViaAuthorizationCode` / EUDI `receivePID` /
 * `receiveEAA` の 3 経路が同じ解決順を使う（経路ごとに書き写すと、片方だけ Nonce Endpoint 方式の
 * Issuer から受領できなくなる）。
 *
 * 解決順（OID4VCI 1.0 の Nonce Endpoint を優先し、旧 Draft の Token Response は互換として残す）:
 * 1. Issuer Metadata に `nonce_endpoint` があれば Nonce Endpoint（`requestCNonce`）から取得する
 *    （OID4VCI 1.0 Final の標準。EUDI / HAIP の Issuer はこの方式）。
 * 2. 無ければ Token Response の `c_nonce`（旧 Draft 互換）。
 * 3. どちらも無ければ `undefined`（Issuer は nonce を要求しない。proof は `nonce` 無しで生成する）。
 *
 * Nonce Endpoint の応答に `DPoP-Nonce` があれば、Credential Endpoint への**最初の** DPoP proof の `nonce` に使えるよう
 * 併せて返す（`resolveProofNonceAndDpopNonce`。HAIP 1.0 §4 / RFC 9449 §8）。
 */

import type { FetchLike } from '../../fetch-di.js';
import { isNonBlankString } from '../../prototype-safety/non-empty-string.js';
import { requestCNonce } from '../eudi/issuance/nonce.js';

/** JWT Proof の `nonce` と、Credential Endpoint への最初の DPoP proof に載せる `DPoP-Nonce`。 */
export interface ResolvedProofNonce {
  /** JWT Proof の `nonce`。Issuer が nonce を要求しない場合は `undefined`。 */
  readonly nonce: string | undefined;
  /**
   * Nonce Endpoint の応答にあった `DPoP-Nonce`（RFC 9449 §8 / §9）。Nonce Endpoint を使わなかった、
   * または応答に無い（形が不正な）ときは `undefined`。Credential Endpoint への最初の proof の `nonce` に使う。
   */
  readonly dpopNonce: string | undefined;
}

/**
 * JWT Proof の `nonce` と、Nonce Endpoint が返した `DPoP-Nonce` を解決する。
 *
 * @param tokenCNonce Token Response の `c_nonce`（無ければ `undefined`）。
 * @param nonceEndpoint Issuer Metadata の `nonce_endpoint`（HTTPS。無ければ `undefined`）。
 * @param fetchImpl HTTP 呼び出しの差し替えシーム。
 * @throws Nonce Endpoint の取得に失敗した場合（VericertsError）。
 */
export async function resolveProofNonceAndDpopNonce(
  tokenCNonce: string | undefined,
  nonceEndpoint: string | undefined,
  fetchImpl: FetchLike | undefined,
): Promise<ResolvedProofNonce> {
  if (isNonBlankString(nonceEndpoint)) {
    const { cNonce, dpopNonce } = await requestCNonce(nonceEndpoint, fetchImpl);
    return { nonce: cNonce, dpopNonce };
  }
  return {
    nonce: isNonBlankString(tokenCNonce) ? tokenCNonce : undefined,
    dpopNonce: undefined,
  };
}

/**
 * Credential Request の JWT Proof に載せる `nonce` を解決する（公開 API。`DPoP-Nonce` は返さない）。
 *
 * @param tokenCNonce Token Response の `c_nonce`（無ければ `undefined`）。
 * @param nonceEndpoint Issuer Metadata の `nonce_endpoint`（HTTPS。無ければ `undefined`）。
 * @param fetchImpl HTTP 呼び出しの差し替えシーム。
 * @returns proof の `nonce`。Issuer が nonce を要求しない場合は `undefined`。
 * @throws Nonce Endpoint の取得に失敗した場合（VericertsError）。
 */
export async function resolveProofNonce(
  tokenCNonce: string | undefined,
  nonceEndpoint: string | undefined,
  fetchImpl: FetchLike | undefined,
): Promise<string | undefined> {
  return (await resolveProofNonceAndDpopNonce(tokenCNonce, nonceEndpoint, fetchImpl)).nonce;
}
