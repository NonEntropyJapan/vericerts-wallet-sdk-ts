/**
 * 署名付き Metadata の入口検査と取得方針の値（OID4VCI 1.0 §12.2.3 / #4086）。
 *
 * 検証済み payload は署名なしと同じ入口検査（`credential_issuer` の一致・エンドポイントの公開 HTTPS）を通る。
 * `signedIssuerMetadata` が `'prefer'` / `'require'` 以外なら、黙って無効化せず取得前に 3004 で拒否する。
 */

import { describe, expect, test } from 'bun:test';
import { ErrorCodes, VericertsError } from '../../../../errors.js';
import { createSignedMetadataFetcher } from '../signed-metadata.js';
import { ISSUER, METADATA_URL, metadataResponse } from './issuance-fixtures.js';
import {
  makeMetadataChain,
  NOW,
  recordingFetch,
  signedMetadataClaims,
  signedMetadataStub,
  signMetadata,
} from './signed-metadata-fixtures.js';

/** 失敗した `VericertsError`（投げなければ失敗）。 */
async function failureOf(run: () => Promise<unknown>): Promise<VericertsError> {
  try {
    await run();
  } catch (e) {
    expect(e).toBeInstanceOf(VericertsError);
    return e as VericertsError;
  }
  throw new Error('should throw');
}

describe('署名付きの Metadata も従来の入口検査を通る', () => {
  test('credential_endpoint が非 HTTPS なら 3004（non_https_endpoint）', async () => {
    const fx = makeMetadataChain();
    const claims = signedMetadataClaims({
      credential_endpoint: 'http://issuer.example.eu/credential',
    });
    const stub = signedMetadataStub(signMetadata(fx, { claims }));

    const error = await failureOf(() =>
      createSignedMetadataFetcher(
        {
          policy: 'require',
          issuerTrustAnchors: fx.anchors,
        },
        () => NOW,
      )(ISSUER, stub.fetchImpl),
    );

    expect(error.context).toEqual({ reason: 'non_https_endpoint' });
  });

  test('payload の credential_issuer が取得元と違えば 3004（issuer_mismatch）', async () => {
    const fx = makeMetadataChain();
    const claims = signedMetadataClaims({ credential_issuer: 'https://other.example.eu' });
    const stub = signedMetadataStub(signMetadata(fx, { claims }));

    const error = await failureOf(() =>
      createSignedMetadataFetcher(
        {
          policy: 'require',
          issuerTrustAnchors: fx.anchors,
        },
        () => NOW,
      )(ISSUER, stub.fetchImpl),
    );

    expect(error.context).toEqual({ reason: 'issuer_mismatch' });
  });
});

describe('policy の値', () => {
  test.each([
    'always',
    'REQUIRE',
    true,
    '',
  ])('prefer / require 以外（%p）は通信せず 3004（signed_metadata_policy_invalid）', async (policy) => {
    const stub = recordingFetch({ [METADATA_URL]: metadataResponse });

    const error = await failureOf(() =>
      createSignedMetadataFetcher(
        {
          policy,
          issuerTrustAnchors: undefined,
        },
        () => NOW,
      )(ISSUER, stub.fetchImpl),
    );

    expect(error.code).toBe(ErrorCodes.ISSUER_COMMUNICATION_FAILED);
    expect(error.context).toEqual({ reason: 'signed_metadata_policy_invalid' });
    expect(stub.calls).toHaveLength(0);
  });
});
