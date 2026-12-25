/**
 * 署名付き Credential Issuer Metadata の取得方針（OID4VCI 1.0 §12.2.2・§12.2.3 / HAIP 1.0 §4.1 / #4086）。
 *
 * `signedIssuerMetadata: 'prefer' | 'require'` を指定したとき（`createWallet`、または公開の
 * `fetchIssuerMetadata` の `options`）だけ、Metadata の取得に `Accept: application/jwt` を付け、
 * `application/jwt` の応答を `signed-metadata-verify.ts` で `issuerTrustAnchors` まで検証して使う。
 * 未指定・`'off'` の取得は署名なしのみで一切変わらない。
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
 * **受領フローの方針は `createWallet` の階層で一度だけ決める**（呼び出しごとに方針が食い違わないようにするため）。
 * `receiveCredential` の deps（`RECEIVE_DEPS_KEYS`）には出さず、受領フローは {@link IssuerMetadataFetcher} を
 * 内部引数として受け取る。公開の `fetchIssuerMetadata` は {@link fetchIssuerMetadataWithOptions} で方針を受ける。
 */

import type { FetchLike } from '../../../fetch-di.js';
import { ownProperty } from '../../../prototype-safety/own-property.js';
import { grantedTrustAnchors, type QtspServiceCertificate } from '../../../trust/etsi-tsl/index.js';
import { fetchWellKnownJsonOrJwt } from '../../well-known-json/index.js';
import {
  fetchIssuerMetadata,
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

/** 公開の `fetchIssuerMetadata` の第 4 引数。 */
export interface FetchIssuerMetadataOptions {
  /**
   * 署名付き Metadata の取得方針。未指定・`'off'` は署名なし（`application/json`）だけを取得する。
   * `'prefer'` は署名付き（`application/jwt`）が返れば検証して使い、`'require'` は署名付きが得られなければ拒否する。
   */
  readonly signedIssuerMetadata?: 'off' | 'prefer' | 'require';
  /** 署名付き Metadata の `x5c` を検証する Trust Anchor（`granted` のものだけを採る）。 */
  readonly issuerTrustAnchors?: readonly QtspServiceCertificate[];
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

/**
 * Credential Issuer Metadata を取得し、エンドポイント群へ解決する。
 *
 * 方針は `createWallet({ signedIssuerMetadata })` と同じく fail-closed。署名付きの検証に失敗したら
 * `'prefer'` でも拒否し、平文 JSON への取り直し・再取得はしない。
 *
 * @param credentialIssuer Credential Issuer Identifier（HTTPS URL）。
 * @param fetchImpl HTTP 呼び出しの差し替えシーム。省略時はグローバル `fetch`。
 * @param credentialConfigurationIds 指定時、これらの id の configuration 情報を解決する。
 * @param options 署名付き Metadata の取得方針と Trust Anchor。省略時は署名なしのみを取得する。
 * @throws 取得・入口検査の失敗、署名付きの検証失敗（`signed_metadata_invalid` / `signed_metadata_untrusted`）、
 *   `'require'` で署名なし（`signed_metadata_required`）、方針が不正な値（`signed_metadata_policy_invalid`）の場合
 *   （VericertsError、code `3004`。理由は `context.reason`）。
 * @experimental
 */
export async function fetchIssuerMetadataWithOptions(
  credentialIssuer: string,
  fetchImpl?: FetchLike,
  credentialConfigurationIds?: readonly string[],
  options: FetchIssuerMetadataOptions = {},
): Promise<IssuerEndpoints> {
  // 型の無い呼び出し側が方針の値を直接渡す（`'require'` 等）と、own 読みでは「未指定」になり署名なし取得へ
  // 落ちる。オブジェクトでない値は通信前に拒否する。
  if (typeof options !== 'object' || options === null || Array.isArray(options)) {
    throw metadataFailure('signed_metadata_policy_invalid');
  }
  const policy = ownProperty<unknown>(options, 'signedIssuerMetadata');
  const fetcher =
    policy === undefined || policy === 'off'
      ? fetchIssuerMetadata
      : createSignedMetadataFetcher({
          policy,
          issuerTrustAnchors: ownProperty(options, 'issuerTrustAnchors'),
        });
  return fetcher(credentialIssuer, fetchImpl, credentialConfigurationIds);
}
