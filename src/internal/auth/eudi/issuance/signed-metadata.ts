/**
 * 署名付き Credential Issuer Metadata の取得方針（OID4VCI 1.0 §12.2.2・§12.2.3 / HAIP 1.0 §4.1 / #4086）。
 *
 * `createWallet({ signedIssuerMetadata: 'prefer' | 'require' })` が有効なときだけ、Metadata の取得に
 * `Accept: application/jwt` を付け、`application/jwt` の応答を `signed-metadata-verify.ts` で
 * `issuerTrustAnchors` まで検証して使う。未指定の取得（`fetchIssuerMetadata`）は一切変わらない。
 *
 * | 応答 | `prefer` | `require` |
 * | --- | --- | --- |
 * | `application/jwt`、検証に成功 | 署名付きの値だけを使う | 同左 |
 * | `application/jwt`、検証に失敗 | 3004（`signed_metadata_invalid` / `signed_metadata_untrusted`） | 同左 |
 * | `application/jwt`、`issuerTrustAnchors` が空・未設定 | 3004（`signed_metadata_untrusted`。実行時） | 同左 |
 * | `application/json`（署名なし） | 従来どおり（署名が無いことは検証失敗ではない） | 3004（`signed_metadata_required`） |
 * | どちらでもない `Content-Type` | 従来のエラー（3004 `invalid_content_type`） | 同左 |
 *
 * **検証失敗を平文へ落とさない。** 署名の破損・改ざんで平文 JSON へ取り直せると、署名を壊すだけで署名付きの
 * 保証が外せる（ダウングレード）。取り直しも再取得もしない（取得は 1 回）。署名付きを採ったら署名なしの値は
 * 混ぜない — 検証済み payload だけを従来と同じ入口検査（`issuerEndpointsFromDocument`）へ通す。
 *
 * **この取得方針は `createWallet` の階層だけに出す**（Trust Anchor を持つ階層で一度だけ決め、呼び出しごとに
 * 方針が食い違わないようにするため）。`receiveCredential` の deps（`RECEIVE_DEPS_KEYS`）にも、拡張が使う公開の
 * `fetchIssuerMetadata` にも出さない。受領フローは {@link IssuerMetadataFetcher} を内部引数として受け取る。
 */

import type { FetchLike } from '../../../fetch-di.js';
import { grantedTrustAnchors, type QtspServiceCertificate } from '../../../trust/etsi-tsl/index.js';
import { fetchWellKnownJsonOrJwt } from '../../well-known-json/index.js';
import {
  ISSUER_METADATA_PATH,
  type IssuerEndpoints,
  issuerEndpointsFromDocument,
  metadataFailure,
} from './metadata.js';
import { verifySignedIssuerMetadata } from './signed-metadata-verify.js';

/** Issuer Metadata を取得して `IssuerEndpoints` へ解決する関数（`fetchIssuerMetadata` と同じ形）。 */
export type IssuerMetadataFetcher = (
  credentialIssuer: string,
  fetchImpl?: FetchLike,
  credentialConfigurationIds?: readonly string[],
) => Promise<IssuerEndpoints>;

/** {@link createSignedMetadataFetcher} の入力。 */
export interface SignedMetadataFetcherOptions {
  /**
   * `'prefer'`（署名付きがあれば使う）/ `'require'`（署名付きが得られなければ拒否）。型の無い呼び出し側が
   * 別の値を渡した場合は、黙って無効化せず取得前に 3004（`signed_metadata_policy_invalid`）で拒否する。
   */
  readonly policy: unknown;
  /** `createWallet({ issuerTrustAnchors })` の値（未設定なら `undefined`）。 */
  readonly issuerTrustAnchors: readonly QtspServiceCertificate[] | undefined;
}

/** 現在時刻（Unix 秒）。 */
function currentSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

/**
 * 署名付き Metadata の取得方針に従う {@link IssuerMetadataFetcher} を作る。
 *
 * @param options 方針・Trust Anchor。
 * @param nowSeconds 検証の基準時刻（Unix 秒）を返す関数。省略時は現在時刻（テストで注入する）。
 */
export function createSignedMetadataFetcher(
  options: SignedMetadataFetcherOptions,
  nowSeconds: () => number = currentSeconds,
): IssuerMetadataFetcher {
  const { policy, issuerTrustAnchors } = options;
  return async (credentialIssuer, fetchImpl, credentialConfigurationIds) => {
    if (policy !== 'prefer' && policy !== 'require') {
      throw metadataFailure('signed_metadata_policy_invalid');
    }
    const fetched = await fetchWellKnownJsonOrJwt(
      credentialIssuer,
      ISSUER_METADATA_PATH,
      fetchImpl,
      metadataFailure,
    );
    if (fetched.kind === 'json') {
      if (policy === 'require') {
        throw metadataFailure('signed_metadata_required');
      }
      return issuerEndpointsFromDocument(
        fetched.document,
        credentialIssuer,
        credentialConfigurationIds,
      );
    }
    // granted でないサービス証明書は Trust Anchor に採らない（`extractQtspCertificates` の規約）。
    const trustAnchorsDer = Array.isArray(issuerTrustAnchors)
      ? grantedTrustAnchors(issuerTrustAnchors)
      : [];
    const payload = await verifySignedIssuerMetadata(
      fetched.jwt,
      credentialIssuer,
      trustAnchorsDer,
      nowSeconds(),
    );
    return issuerEndpointsFromDocument(payload, credentialIssuer, credentialConfigurationIds);
  };
}
