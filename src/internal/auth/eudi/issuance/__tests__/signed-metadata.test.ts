/**
 * 署名付き Credential Issuer Metadata の取得方針（OID4VCI 1.0 §12.2.2・§12.2.3 / HAIP §4.1 / #4086）。
 *
 * `prefer` / `require` で `Accept: application/jwt` を付け、`application/jwt` の応答を `x5c` →
 * Trust Anchor で検証して使う。署名なし（`application/json`）の扱いは `prefer` が従来どおり、`require` は
 * 拒否。検証失敗は平文へ落とさず `3004`（取り直しもしない）。署名付きの検証規則そのものの拒否は
 * `signed-metadata.rejections.test.ts` が持つ。
 *
 * ネットワークは `fetchImpl` の注入のみで再現し、`now` も注入する（実時計・sleep を使わない）。
 */

import { describe, expect, test } from 'bun:test';
import { ErrorCodes, VericertsError } from '../../../../errors.js';
import { createSignedMetadataFetcher } from '../signed-metadata.js';
import {
  CREDENTIAL_URL,
  ISSUER,
  jsonResponse,
  METADATA_URL,
  metadataResponse,
  NONCE_URL,
  TOKEN_URL,
} from './issuance-fixtures.js';
import {
  makeMetadataChain,
  NOW,
  recordingFetch,
  signedMetadataClaims,
  signedMetadataStub,
  signMetadata,
} from './signed-metadata-fixtures.js';

const POLICIES: ('prefer' | 'require')[] = ['prefer', 'require'];

/** 失敗した `VericertsError` の `code` と `context` を取り出す（投げなければ失敗）。 */
async function failureOf(run: () => Promise<unknown>): Promise<VericertsError> {
  try {
    await run();
  } catch (e) {
    expect(e).toBeInstanceOf(VericertsError);
    return e as VericertsError;
  }
  throw new Error('should throw');
}

describe('署名付き Issuer Metadata の受理', () => {
  test.each(
    POLICIES,
  )('%s: Trust Anchor に連鎖する x5c の署名付き Metadata から Endpoint を解決する', async (policy) => {
    const fx = makeMetadataChain();
    const claims = signedMetadataClaims({ nonce_endpoint: NONCE_URL });
    const stub = signedMetadataStub(signMetadata(fx, { claims }));
    const fetchMetadata = createSignedMetadataFetcher(
      {
        policy,
        issuerTrustAnchors: fx.anchors,
      },
      () => NOW,
    );

    const endpoints = await fetchMetadata(ISSUER, stub.fetchImpl, ['urn:eudi:pid:1']);

    expect(endpoints.credentialEndpoint).toBe(CREDENTIAL_URL);
    expect(endpoints.nonceEndpoint).toBe(NONCE_URL);
    expect(stub.calls.map((call) => call.url)).toEqual([METADATA_URL]);
  });

  test('Accept に application/jwt を載せる（application/json も受ける）', async () => {
    const fx = makeMetadataChain();
    const stub = signedMetadataStub(signMetadata(fx));

    await createSignedMetadataFetcher(
      {
        policy: 'require',
        issuerTrustAnchors: fx.anchors,
      },
      () => NOW,
    )(ISSUER, stub.fetchImpl);

    const accept = stub.calls[0]?.headers.Accept ?? '';
    expect(accept).toContain('application/jwt');
    expect(accept).toContain('application/json');
  });

  test('中間 CA を挟んだ x5c（[leaf, 中間]）でも検証できる', async () => {
    const fx = makeMetadataChain({ intermediate: true });
    const stub = signedMetadataStub(signMetadata(fx));

    const endpoints = await createSignedMetadataFetcher(
      {
        policy: 'require',
        issuerTrustAnchors: fx.anchors,
      },
      () => NOW,
    )(ISSUER, stub.fetchImpl);

    expect(endpoints.credentialEndpoint).toBe(CREDENTIAL_URL);
  });

  test('URI SAN を持たず dNSName だけを持つ leaf でも、origin のみの sub で束縛できる（#4085 と同じ規則）', async () => {
    const fx = makeMetadataChain({ san: null, dnsNames: ['issuer.example.eu'] });
    const stub = signedMetadataStub(signMetadata(fx));

    const endpoints = await createSignedMetadataFetcher(
      {
        policy: 'require',
        issuerTrustAnchors: fx.anchors,
      },
      () => NOW,
    )(ISSUER, stub.fetchImpl);

    expect(endpoints.credentialEndpoint).toBe(CREDENTIAL_URL);
  });

  test('exp が未来なら受理し、Content-Type のパラメータ（charset）は無視する', async () => {
    const fx = makeMetadataChain();
    const claims = signedMetadataClaims({ exp: NOW + 600 });
    const stub = signedMetadataStub(signMetadata(fx, { claims }), 'application/jwt; charset=utf-8');

    const endpoints = await createSignedMetadataFetcher(
      {
        policy: 'require',
        issuerTrustAnchors: fx.anchors,
      },
      () => NOW,
    )(ISSUER, stub.fetchImpl);

    expect(endpoints.credentialEndpoint).toBe(CREDENTIAL_URL);
  });

  test('署名付きを採ったら署名なし JSON の値は混ざらない（取得は 1 回・token_endpoint は未告知のまま）', async () => {
    const fx = makeMetadataChain();
    const jwt = signMetadata(fx);
    // 署名なしの JSON なら `token_endpoint` を告知するが、署名付きは告知しない。
    const stub = recordingFetch({ [METADATA_URL]: metadataResponse });
    const signed = signedMetadataStub(jwt);

    const endpoints = await createSignedMetadataFetcher(
      {
        policy: 'prefer',
        issuerTrustAnchors: fx.anchors,
      },
      () => NOW,
    )(ISSUER, signed.fetchImpl);

    expect(endpoints.tokenEndpoint).toBeUndefined();
    expect(signed.calls).toHaveLength(1);
    expect(stub.calls).toHaveLength(0);
  });
});

describe('署名なし（application/json）の扱い', () => {
  test('prefer: 平文 JSON は従来どおり処理する（署名が無いことは検証失敗ではない）', async () => {
    const fx = makeMetadataChain();
    const stub = recordingFetch({ [METADATA_URL]: metadataResponse });

    const endpoints = await createSignedMetadataFetcher(
      {
        policy: 'prefer',
        issuerTrustAnchors: fx.anchors,
      },
      () => NOW,
    )(ISSUER, stub.fetchImpl);

    expect(endpoints.credentialEndpoint).toBe(CREDENTIAL_URL);
    expect(endpoints.tokenEndpoint).toBe(TOKEN_URL);
    expect(stub.calls).toHaveLength(1);
  });

  test('prefer: Trust Anchor が未設定でも、署名なしなら従来どおり成功する', async () => {
    const stub = recordingFetch({ [METADATA_URL]: metadataResponse });

    const endpoints = await createSignedMetadataFetcher(
      {
        policy: 'prefer',
        issuerTrustAnchors: undefined,
      },
      () => NOW,
    )(ISSUER, stub.fetchImpl);

    expect(endpoints.credentialEndpoint).toBe(CREDENTIAL_URL);
  });

  test('require: 署名なしが返ったら 3004（signed_metadata_required）。取り直さない', async () => {
    const fx = makeMetadataChain();
    const stub = recordingFetch({ [METADATA_URL]: metadataResponse });

    const error = await failureOf(() =>
      createSignedMetadataFetcher(
        {
          policy: 'require',
          issuerTrustAnchors: fx.anchors,
        },
        () => NOW,
      )(ISSUER, stub.fetchImpl),
    );

    expect(error.code).toBe(ErrorCodes.ISSUER_COMMUNICATION_FAILED);
    expect(error.context).toEqual({ reason: 'signed_metadata_required' });
    expect(stub.calls).toHaveLength(1);
  });

  test.each(
    POLICIES,
  )('%s: application/jwt でも application/json でもない Content-Type は従来のエラー（3004 invalid_content_type）', async (policy) => {
    const fx = makeMetadataChain();
    const stub = recordingFetch({
      [METADATA_URL]: () =>
        new Response(signMetadata(fx), { status: 200, headers: { 'Content-Type': 'text/plain' } }),
    });

    const error = await failureOf(() =>
      createSignedMetadataFetcher(
        {
          policy,
          issuerTrustAnchors: fx.anchors,
        },
        () => NOW,
      )(ISSUER, stub.fetchImpl),
    );

    expect(error.code).toBe(ErrorCodes.ISSUER_COMMUNICATION_FAILED);
    expect(error.context).toEqual({ reason: 'invalid_content_type' });
    expect(stub.calls).toHaveLength(1);
  });

  test('署名なしの Metadata でも credential_issuer の不一致は従来どおり 3004', async () => {
    const stub = recordingFetch({
      [METADATA_URL]: () =>
        jsonResponse({
          credential_issuer: 'https://other.example.eu',
          credential_endpoint: CREDENTIAL_URL,
        }),
    });

    const error = await failureOf(() =>
      createSignedMetadataFetcher(
        {
          policy: 'prefer',
          issuerTrustAnchors: undefined,
        },
        () => NOW,
      )(ISSUER, stub.fetchImpl),
    );

    expect(error.context).toEqual({ reason: 'issuer_mismatch' });
  });
});
