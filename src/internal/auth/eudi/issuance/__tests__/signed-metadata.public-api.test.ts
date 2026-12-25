/**
 * 公開 API `fetchIssuerMetadata`（`./experimental/oid4vci`）の署名付き Metadata の取得方針指定。
 *
 * 検証規則そのものの拒否は `signed-metadata.rejections.test.ts` が持つ。ここは公開の入口から方針と
 * Trust Anchor が検証まで届くこと、未指定・`'off'` が従来の署名なし取得のままであることを確かめる。
 */

import { describe, expect, test } from 'bun:test';
import {
  type FetchIssuerMetadataOptions,
  fetchIssuerMetadata,
} from '../../../../../exports/experimental/oid4vci.js';
import { ErrorCodes, VericertsError } from '../../../../errors.js';
import { CREDENTIAL_URL, ISSUER, METADATA_URL, metadataResponse } from './issuance-fixtures.js';
import {
  jwtResponse,
  type MetadataChainFixture,
  makeMetadataChain,
  recordingFetch,
  signedMetadataClaims,
  signedMetadataStub,
  signMetadata,
} from './signed-metadata-fixtures.js';

/** 署名付き payload だけが持つ Credential Endpoint（署名なし応答の値と区別する）。 */
const SIGNED_CREDENTIAL_URL = `${ISSUER}/signed-credential`;
const CONFIGURATION_ID = 'pid-configuration';
const CONFIGURATIONS = {
  [CONFIGURATION_ID]: { format: 'dc+sd-jwt', vct: 'urn:eudi:pid:1' },
};

function signedJwt(fx: MetadataChainFixture): string {
  return signMetadata(fx, {
    claims: signedMetadataClaims({
      credential_endpoint: SIGNED_CREDENTIAL_URL,
      credential_configurations_supported: CONFIGURATIONS,
    }),
  });
}

/** 署名の先頭 1 文字を差し替える。 */
function tamperSignature(jwt: string): string {
  const start = jwt.lastIndexOf('.') + 1;
  return `${jwt.slice(0, start)}${jwt[start] === 'A' ? 'B' : 'A'}${jwt.slice(start + 1)}`;
}

/** 3004 で失敗し、`context.reason` が一致することを確かめる。 */
async function expectRejected(run: Promise<unknown>, reason: string): Promise<void> {
  const error = await run.then(
    () => {
      throw new Error('should throw');
    },
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(VericertsError);
  expect((error as VericertsError).code).toBe(ErrorCodes.ISSUER_COMMUNICATION_FAILED);
  expect((error as VericertsError).context).toEqual({ reason });
}

describe("fetchIssuerMetadata: signedIssuerMetadata: 'prefer'", () => {
  test('署名付きを検証して payload の値を使う（Accept に application/jwt）', async () => {
    const fx = makeMetadataChain();
    const stub = signedMetadataStub(signedJwt(fx));

    const endpoints = await fetchIssuerMetadata(ISSUER, stub.fetchImpl, undefined, {
      signedIssuerMetadata: 'prefer',
      issuerTrustAnchors: fx.anchors,
    });

    expect(endpoints.credentialEndpoint).toBe(SIGNED_CREDENTIAL_URL);
    expect(stub.calls[0]?.headers.Accept).toContain('application/jwt');
  });

  test('署名の改ざんは平文へ落とさず signed_metadata_invalid（取得は 1 回）', async () => {
    const fx = makeMetadataChain();
    const stub = signedMetadataStub(tamperSignature(signedJwt(fx)));

    await expectRejected(
      fetchIssuerMetadata(ISSUER, stub.fetchImpl, undefined, {
        signedIssuerMetadata: 'prefer',
        issuerTrustAnchors: fx.anchors,
      }),
      'signed_metadata_invalid',
    );
    expect(stub.calls).toHaveLength(1);
  });

  test('署名なし JSON は受け付ける', async () => {
    const stub = recordingFetch({ [METADATA_URL]: metadataResponse });

    const endpoints = await fetchIssuerMetadata(ISSUER, stub.fetchImpl, undefined, {
      signedIssuerMetadata: 'prefer',
    });

    expect(endpoints.credentialEndpoint).toBe(CREDENTIAL_URL);
  });

  test('信頼していない CA の署名は signed_metadata_untrusted', async () => {
    const stub = signedMetadataStub(signedJwt(makeMetadataChain()));

    await expectRejected(
      fetchIssuerMetadata(ISSUER, stub.fetchImpl, undefined, {
        signedIssuerMetadata: 'prefer',
        issuerTrustAnchors: makeMetadataChain().anchors,
      }),
      'signed_metadata_untrusted',
    );
  });
});

describe("fetchIssuerMetadata: signedIssuerMetadata: 'require'", () => {
  test('署名付きから credentialConfigurationIds を解決する', async () => {
    const fx = makeMetadataChain();
    const stub = signedMetadataStub(signedJwt(fx));

    const endpoints = await fetchIssuerMetadata(ISSUER, stub.fetchImpl, [CONFIGURATION_ID], {
      signedIssuerMetadata: 'require',
      issuerTrustAnchors: fx.anchors,
    });

    expect(endpoints.credentialEndpoint).toBe(SIGNED_CREDENTIAL_URL);
    expect(endpoints.credentialVcts?.get(CONFIGURATION_ID)).toBe('urn:eudi:pid:1');
  });

  test('署名なしは signed_metadata_required', async () => {
    const stub = recordingFetch({ [METADATA_URL]: metadataResponse });

    await expectRejected(
      fetchIssuerMetadata(ISSUER, stub.fetchImpl, undefined, {
        signedIssuerMetadata: 'require',
        issuerTrustAnchors: makeMetadataChain().anchors,
      }),
      'signed_metadata_required',
    );
  });

  test.each([
    ['別の CA', () => makeMetadataChain().anchors],
    ['未指定', () => undefined],
  ])('Trust Anchor が%sなら signed_metadata_untrusted', async (_label, anchors) => {
    const stub = signedMetadataStub(signedJwt(makeMetadataChain()));

    await expectRejected(
      fetchIssuerMetadata(ISSUER, stub.fetchImpl, undefined, {
        signedIssuerMetadata: 'require',
        issuerTrustAnchors: anchors(),
      }),
      'signed_metadata_untrusted',
    );
  });

  test('Object.prototype の issuerTrustAnchors は Trust Anchor に採らない', async () => {
    const fx = makeMetadataChain();
    const stub = signedMetadataStub(signedJwt(fx));
    Object.defineProperty(Object.prototype, 'issuerTrustAnchors', {
      configurable: true,
      value: fx.anchors,
    });
    try {
      await expectRejected(
        fetchIssuerMetadata(ISSUER, stub.fetchImpl, undefined, {
          signedIssuerMetadata: 'require',
        }),
        'signed_metadata_untrusted',
      );
    } finally {
      Reflect.deleteProperty(Object.prototype, 'issuerTrustAnchors');
    }
  });
});

describe("fetchIssuerMetadata: 方針の未指定と 'off' は署名なしの取得", () => {
  const calls = [
    [
      '位置引数 3 つ',
      (fetchImpl: Parameters<typeof fetchIssuerMetadata>[1]) =>
        fetchIssuerMetadata(ISSUER, fetchImpl, [CONFIGURATION_ID]),
    ],
    [
      "'off'",
      (fetchImpl: Parameters<typeof fetchIssuerMetadata>[1]) =>
        fetchIssuerMetadata(ISSUER, fetchImpl, [CONFIGURATION_ID], {
          signedIssuerMetadata: 'off',
        } satisfies FetchIssuerMetadataOptions),
    ],
  ] as const;

  test.each(calls)('%s: JSON を解決し、Accept に application/jwt を載せない', async (_l, call) => {
    const stub = recordingFetch({
      [METADATA_URL]: () =>
        Response.json({
          credential_issuer: ISSUER,
          credential_endpoint: CREDENTIAL_URL,
          credential_configurations_supported: CONFIGURATIONS,
        }),
    });

    const endpoints = await call(stub.fetchImpl);

    expect(endpoints.credentialEndpoint).toBe(CREDENTIAL_URL);
    expect(endpoints.credentialVcts?.get(CONFIGURATION_ID)).toBe('urn:eudi:pid:1');
    expect(stub.calls[0]?.headers.Accept ?? '').not.toContain('application/jwt');
  });

  test.each(calls)('%s: application/jwt の応答は invalid_content_type', async (_l, call) => {
    const jwt = signedJwt(makeMetadataChain());
    const stub = recordingFetch({ [METADATA_URL]: () => jwtResponse(jwt) });

    await expectRejected(call(stub.fetchImpl), 'invalid_content_type');
  });
});

describe('fetchIssuerMetadata: 方針の値', () => {
  // 配列の行は引数へ展開されるため、空配列は `[[]]` で渡す。
  test.each([
    'require',
    5,
    null,
    [[]],
  ])('第 4 引数がオブジェクトでない（%p）なら通信せず拒否する', async (options) => {
    const stub = recordingFetch({ [METADATA_URL]: metadataResponse });

    await expectRejected(
      fetchIssuerMetadata(ISSUER, stub.fetchImpl, undefined, options as object),
      'signed_metadata_policy_invalid',
    );
    expect(stub.calls).toHaveLength(0);
  });

  test.each([
    'always',
    'REQUIRE',
    '',
    true,
    null,
  ])('不正な値（%p）は通信せず signed_metadata_policy_invalid', async (policy) => {
    const stub = recordingFetch({ [METADATA_URL]: metadataResponse });

    await expectRejected(
      fetchIssuerMetadata(ISSUER, stub.fetchImpl, undefined, {
        signedIssuerMetadata: policy as 'require',
      }),
      'signed_metadata_policy_invalid',
    );
    expect(stub.calls).toHaveLength(0);
  });
});
