/**
 * `createWallet({ signedIssuerMetadata })` による署名付き Credential Issuer Metadata の受領
 * （OID4VCI 1.0 §12.2.3 / HAIP §4.1 / #4086）。
 *
 * `receivePID` / `receiveEAA` が Metadata を `Accept: application/jwt` で取り、`x5c` →
 * `issuerTrustAnchors` で検証して使う。検証失敗は `prefer` でも 3004（平文へ取り直さない）。
 * `issuerTrustAnchors` が空・未設定で署名付きが返ったときは `createWallet` ではなく**実行時**に
 * `signed_metadata_untrusted`。オプション未指定の既存挙動は変わらず、`Object.prototype` 汚染でも有効化されない。
 *
 * ネットワークは `eudiFetchImpl` の注入のみで再現し、グローバル `fetch` は差し替えない。
 */

import { describe, expect, it } from 'bun:test';
import { withPollutedPrototypeAsync } from '../../../../internal/__tests__/prototype-pollution.fixtures.js';
import {
  jwtResponse,
  type MetadataChainFixture,
  makeMetadataChain,
  signedMetadataClaims,
  signMetadata,
} from '../../../../internal/auth/eudi/issuance/__tests__/signed-metadata-fixtures.js';
import type { FetchLike } from '../../../../internal/auth/oid4vci/oid4vci.js';
import { createRecordCatalogueSource, PID_VCT } from '../../../../internal/eudi/pid/index.js';
import type { WalletOptions } from '../../../options.js';
import { failureOf } from '../../failure.fixtures.js';
import {
  buildSdJwtVc,
  CATALOGUE_ENTRY,
  CREDENTIAL_URL,
  createStub,
  EAA_CLAIMS,
  EAA_VCT,
  ISSUER,
  METADATA_URL,
  NONCE_URL,
  offerURI,
  setupWallet,
  TOKEN_URL,
  VALID_PID_CLAIMS,
} from '../eudi-fixtures.js';

/** 署名付き Metadata が運ぶクレーム（Endpoint は既定スタブの経路と揃える）。 */
const CLAIMS = signedMetadataClaims({
  token_endpoint: TOKEN_URL,
  nonce_endpoint: NONCE_URL,
  credential_endpoint: CREDENTIAL_URL,
});

/** Metadata の well-known だけを差し替えた Issuer スタブ。Metadata 要求の `Accept` を記録する。 */
function issuerStub(
  metadata: () => Response,
  sdJwt: string = buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS),
): { fetchImpl: FetchLike; metadataAccepts: (string | undefined)[] } {
  const base = createStub(sdJwt);
  const metadataAccepts: (string | undefined)[] = [];
  const fetchImpl: FetchLike = (url, init) => {
    if (url === METADATA_URL) {
      metadataAccepts.push(init.headers.Accept);
      return Promise.resolve(metadata());
    }
    return base.fetchImpl(url, init);
  };
  return { fetchImpl, metadataAccepts };
}

function walletWith(
  stub: { fetchImpl: FetchLike },
  fx: Pick<MetadataChainFixture, 'anchors'> | undefined,
  options: Omit<WalletOptions, 'storage' | 'eudiFetchImpl'> = {},
) {
  return setupWallet({
    eudiFetchImpl: stub.fetchImpl,
    ...(fx === undefined ? {} : { issuerTrustAnchors: fx.anchors }),
    ...options,
  });
}

describe('signedIssuerMetadata: 署名付き Metadata の受領', () => {
  it.each([
    'prefer',
    'require',
  ] as const)('%s: 署名付き Metadata から PID を受領できる', async (policy) => {
    const fx = makeMetadataChain();
    const stub = issuerStub(() => jwtResponse(signMetadata(fx, { claims: CLAIMS })));
    const wallet = await walletWith(stub, fx, { signedIssuerMetadata: policy });

    const pid = await wallet.receivePID(offerURI());

    expect(pid.claims.family_name).toBe('Bianchi');
    expect(stub.metadataAccepts[0]).toContain('application/jwt');
  });

  it('(Q)EAA も署名付き Metadata から受領できる', async () => {
    const fx = makeMetadataChain();
    const stub = issuerStub(
      () => jwtResponse(signMetadata(fx, { claims: CLAIMS })),
      buildSdJwtVc(EAA_VCT, EAA_CLAIMS),
    );
    const wallet = await walletWith(stub, fx, {
      signedIssuerMetadata: 'require',
      eudiCatalogue: createRecordCatalogueSource({ [EAA_VCT]: CATALOGUE_ENTRY }),
    });

    const eaa = await wallet.receiveEAA(offerURI(EAA_VCT));

    expect(eaa.vct).toBe(EAA_VCT);
  });

  it('prefer: 署名なし JSON の Issuer は従来どおり受領できる', async () => {
    const fx = makeMetadataChain();
    const stub = issuerStub(() =>
      Response.json({
        credential_issuer: ISSUER,
        credential_endpoint: CREDENTIAL_URL,
        token_endpoint: TOKEN_URL,
        nonce_endpoint: NONCE_URL,
      }),
    );
    const wallet = await walletWith(stub, fx, { signedIssuerMetadata: 'prefer' });

    const pid = await wallet.receivePID(offerURI());

    expect(pid.claims.family_name).toBe('Bianchi');
  });
});

describe('signedIssuerMetadata: 拒否', () => {
  it('require: 署名なし JSON は 3004(signed_metadata_required)', async () => {
    const fx = makeMetadataChain();
    const stub = issuerStub(() =>
      Response.json({ credential_issuer: ISSUER, credential_endpoint: CREDENTIAL_URL }),
    );
    const wallet = await walletWith(stub, fx, { signedIssuerMetadata: 'require' });

    expect(await failureOf(() => wallet.receivePID(offerURI()))).toEqual({
      code: '3004',
      reason: 'signed_metadata_required',
    });
  });

  it('prefer: 署名付きの検証失敗（署名不一致）は 3004 で、平文へ取り直さない', async () => {
    const fx = makeMetadataChain();
    const other = makeMetadataChain();
    const stub = issuerStub(() =>
      jwtResponse(signMetadata(fx, { claims: CLAIMS, signer: other.signer })),
    );
    const wallet = await walletWith(stub, fx, { signedIssuerMetadata: 'prefer' });

    expect(await failureOf(() => wallet.receivePID(offerURI()))).toEqual({
      code: '3004',
      reason: 'signed_metadata_invalid',
    });
    expect(stub.metadataAccepts).toHaveLength(1);
  });

  it.each([
    undefined,
    [],
  ] as const)('issuerTrustAnchors が %p のまま署名付きが返ると、createWallet は成功し実行時に 3004(signed_metadata_untrusted)', async (anchors) => {
    const fx = makeMetadataChain();
    const stub = issuerStub(() => jwtResponse(signMetadata(fx, { claims: CLAIMS })));

    const wallet = await walletWith(stub, anchors === undefined ? undefined : { anchors }, {
      signedIssuerMetadata: 'prefer',
    });

    expect(await failureOf(() => wallet.receivePID(offerURI()))).toEqual({
      code: '3004',
      reason: 'signed_metadata_untrusted',
    });
  });
});

describe('signedIssuerMetadata 未指定', () => {
  it('Accept は application/json のままで、署名付きの応答は従来のエラー（invalid_content_type）', async () => {
    const fx = makeMetadataChain();
    const stub = issuerStub(() => jwtResponse(signMetadata(fx, { claims: CLAIMS })));
    const wallet = await walletWith(stub, fx);

    expect(await failureOf(() => wallet.receivePID(offerURI()))).toEqual({
      code: '3004',
      reason: 'invalid_content_type',
    });
    expect(stub.metadataAccepts).toEqual(['application/json']);
  });

  it('Object.prototype の汚染で署名付き Metadata が有効化されない', async () => {
    const stub = issuerStub(() =>
      Response.json({
        credential_issuer: ISSUER,
        credential_endpoint: CREDENTIAL_URL,
        token_endpoint: TOKEN_URL,
        nonce_endpoint: NONCE_URL,
      }),
    );
    const wallet = await walletWith(stub, undefined);

    const pid = await withPollutedPrototypeAsync({ signedIssuerMetadata: 'require' }, () =>
      wallet.receivePID(offerURI()),
    );

    expect(pid.claims.family_name).toBe('Bianchi');
    expect(stub.metadataAccepts).toEqual(['application/json']);
  });
});
