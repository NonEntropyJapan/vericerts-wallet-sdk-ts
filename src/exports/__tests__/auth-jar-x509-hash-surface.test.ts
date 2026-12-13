/**
 * `x509_hash` 要求の公開面の回帰テスト（HAIP 1.0 §5 / OID4VP 1.0 §5.9.3）。
 *
 * 公開 `fetchJAR` / `parsePresentationRequest` は `x509_hash` の署名付き要求を受理し、
 * `PresentationRequest.verifier`（`./experimental` の `VerifierIdentification`）に識別情報を載せる。
 * 署名を検証しない公開 `parseJarRequest` は `x509_hash:` を受理しない。
 */

import { describe, expect, test } from 'bun:test';
import * as sdk from '../../index.js';
import { makeJarSigner, REQUEST_URI } from '../../internal/auth/jar/__tests__/jar-fixtures.js';
import {
  NOW,
  signX509HashJar,
  x509HashClaims,
  x509HashClientId,
  x509HashOf,
} from '../../internal/auth/jar/__tests__/x509-hash/jar-x509-hash-fixtures.js';
import * as experimental from '../experimental.js';

const VERIFIER = makeJarSigner();
const JAR_JWT = signX509HashJar(VERIFIER);

async function stubFetch(): Promise<Response> {
  return new Response(JAR_JWT, { status: 200 });
}

describe('公開エクスポート: x509_hash', () => {
  test('fetchJAR は x509_hash 要求を受理し、verifier を公開型で受け取れる', async () => {
    const request: sdk.PresentationRequest = await sdk.fetchJAR(REQUEST_URI, {
      trustAnchors: VERIFIER.anchors,
      now: NOW,
      fetchImpl: stubFetch,
    });
    const verifier: experimental.VerifierIdentification | undefined = request.verifier;
    expect(request.clientId).toBe(x509HashClientId(VERIFIER.rp.der));
    expect(verifier?.clientIdPrefix).toBe('x509_hash');
    expect(verifier?.x509Hash).toBe(x509HashOf(VERIFIER.rp.der));
    expect(verifier?.identity?.legalName).toBe('Example Verifier');
  });

  test('公開 verifyJarSignature は x509_hash 要求を通す（戻り値なし）', async () => {
    await expect(
      experimental.verifyJarSignature(JAR_JWT, { trustAnchors: VERIFIER.anchors, now: NOW }),
    ).resolves.toBeUndefined();
  });

  test('公開 parseJarRequest（署名未検証）は x509_hash: を拒否する', () => {
    expect(() => sdk.parseJarRequest(JAR_JWT)).toThrow(
      expect.objectContaining({
        code: sdk.ErrorCodes.OID4VP_REQUEST_PARSE_FAILED,
        context: { reason: 'client_id_not_url' },
      }),
    );
  });

  test('VerifierIdentification はメインバレルに載らない', () => {
    // @ts-expect-error VerifierIdentification は `./experimental` サブパスにのみ載る
    type _MainBarrelVerifierIdentification = sdk.VerifierIdentification;
    expect(typeof experimental.verifyJarSignature).toBe('function');
  });

  test('bindX509HashResponseUriToSanOrigin は公開 verifyJarSignature / fetchJAR / parsePresentationRequest の型に載り、実際に効く', async () => {
    const portal = makeJarSigner({ origin: 'https://portal.example.com' });
    const jar = signX509HashJar(portal, {
      claims: x509HashClaims(portal.rp.der, { response_uri: 'https://other.example.org/cb' }),
    });
    const bound: Partial<experimental.JarTrustOptions> = {
      bindX509HashResponseUriToSanOrigin: true,
    };
    const trust = { trustAnchors: portal.anchors, now: NOW, ...bound };
    const fetchImpl = async (): Promise<Response> => new Response(jar, { status: 200 });
    const mismatch = expect.objectContaining({
      code: sdk.ErrorCodes.OID4VP_REQUEST_PARSE_FAILED,
      context: { reason: 'jar_x509_hash_response_uri_origin_mismatch' },
    });

    await expect(experimental.verifyJarSignature(jar, trust)).rejects.toEqual(mismatch);
    await expect(sdk.fetchJAR(REQUEST_URI, { ...trust, fetchImpl })).rejects.toEqual(mismatch);
    await expect(
      sdk.parsePresentationRequest(`openid4vp://?request_uri=${encodeURIComponent(REQUEST_URI)}`, {
        ...trust,
        fetchImpl,
      }),
    ).rejects.toEqual(mismatch);
    // 指定しなければ従来どおり受理される。
    await expect(
      sdk.fetchJAR(REQUEST_URI, { trustAnchors: portal.anchors, now: NOW, fetchImpl }),
    ).resolves.toMatchObject({ clientId: x509HashClientId(portal.rp.der) });
  });
});
