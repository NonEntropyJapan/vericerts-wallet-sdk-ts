/**
 * 受領フローが使う Issuer Metadata の取得方法を、`createWallet` の信頼材料から選ぶ（#4086）。
 *
 * `createWallet({ signedIssuerMetadata })` が指定されていれば署名付き Metadata の取得方針
 * （`internal/auth/eudi/issuance/signed-metadata.ts`）を、未指定なら従来の署名なしのみの取得
 * （`fetchIssuerMetadata`）を返す。`wallet.receiveCredential`・`receivePID`・`receiveEAA` が同じ関数で選ぶので、
 * 経路ごとに方針が食い違わない。方針は `ReceivedIssuerTrust` にだけ載せ、`receiveCredential` の deps
 * （`RECEIVE_DEPS_KEYS`）や拡張の `fetchIssuerMetadata` には出さない（方針は Trust Anchor を持つ `createWallet` の階層で一度だけ決めるため）。
 */

import {
  createSignedMetadataFetcher,
  fetchIssuerMetadata,
  type IssuerMetadataFetcher,
} from '../../internal/auth/eudi/issuance/index.js';
import { ownProperty } from '../../internal/prototype-safety/own-property.js';
import type { QtspServiceCertificate } from '../../internal/trust/etsi-tsl/index.js';
import type { ReceivedIssuerTrust } from './resolve.js';

/**
 * 受領フローに渡す Issuer Metadata の取得関数を返す。
 *
 * 純データ（方針・Trust Anchor）は `ownProperty` で読む（`resolve.ts` の読み取り規律）。
 *
 * @param trust `createWallet` が組み立てた信頼材料。
 */
export function issuerMetadataFetcherOf(trust: ReceivedIssuerTrust): IssuerMetadataFetcher {
  const policy = ownProperty<unknown>(trust, 'signedIssuerMetadata');
  if (policy === undefined) {
    return fetchIssuerMetadata;
  }
  return createSignedMetadataFetcher({
    policy,
    issuerTrustAnchors: ownProperty<readonly QtspServiceCertificate[]>(trust, 'issuerTrustAnchors'),
  });
}
