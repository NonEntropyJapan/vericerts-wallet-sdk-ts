/**
 * ファサード `receiveCredential` の Nonce Endpoint の `DPoP-Nonce`（HAIP 1.0 §4 / RFC 9449 §8）。
 *
 * Nonce Endpoint の応答にある `DPoP-Nonce` を Credential Endpoint への**最初の** proof の `nonce` に載せる。
 * Nonce Endpoint への要求自体には DPoP proof を付けず、`use_dpop_nonce` の再送は各要求 1 回に限る。
 * Credential の proof は `ath`（access_token の SHA-256）を含む（実際の `createDpopProof` で署名して確かめる）。
 */

import { describe, expect, test } from 'bun:test';
import { base64urlnopad } from '@scure/base';
import { createPrivateKeySigner } from '../../../../../credential/vc/signer.js';
import { createDpopProof } from '../../../../dpop/dpop.js';
import { computeAth } from '../../../../dpop/dpop-common.js';
import type { DpopProofContext } from '../../../oid4vci-credential-dpop.js';
import { receiveCredential } from '../../receive.js';
import {
  ACCESS_TOKEN,
  AS,
  AS_METADATA_URL,
  asMetadataResponse,
  authorizationCodeDeps,
  authorizationCodeOfferURI,
  CREDENTIAL_URL,
  createStubFetch,
  credentialResponse,
  facadeDeps,
  ISSUER,
  ISSUER_METADATA_URL,
  issuerMetadataResponse,
  PAR_URL,
  parResponse,
  preAuthorizedOfferURI,
  TOKEN_URL,
  tokenResponse,
} from '../facade-fixtures.js';

const NONCE_URL = `${ISSUER}/nonce`;
const DPOP_NONCE = 'nonce-from-nonce-endpoint';
const RS_NONCE = 'rs-nonce';

/** Nonce Endpoint の応答（`DPoP-Nonce` ヘッダは `dpopNonce` が指定されたときだけ載せる）。 */
function nonceResponse(dpopNonce: string | undefined): () => Response {
  return () =>
    new Response(JSON.stringify({ c_nonce: 'c-nonce-from-endpoint' }), {
      status: 200,
      headers: {
        'Content-Type': 'application/json',
        ...(dpopNonce === undefined ? {} : { 'DPoP-Nonce': dpopNonce }),
      },
    });
}

function nonceEndpointStub(options: {
  readonly tokenType: string;
  readonly dpopNonce: string | undefined;
  readonly credential?: () => Response;
}) {
  return createStubFetch({
    [ISSUER_METADATA_URL]: () => issuerMetadataResponse({ nonce_endpoint: NONCE_URL }),
    [NONCE_URL]: nonceResponse(options.dpopNonce),
    [TOKEN_URL]: tokenResponse(options.tokenType),
    [CREDENTIAL_URL]: options.credential ?? credentialResponse,
  });
}

/** 呼ばれた `(htu, ctx)` を記録して proof を返す。 */
function recordingProof(requests: { htu: string; ctx: DpopProofContext | undefined }[]) {
  return (htu: string, ctx?: DpopProofContext): string => {
    requests.push({ htu, ctx });
    return `proof(${htu},${ctx?.nonce ?? '-'})`;
  };
}

describe('receiveCredential: Nonce Endpoint の DPoP-Nonce', () => {
  test('最初の Credential proof に Nonce Endpoint の DPoP-Nonce を載せ、再送は起きない', async () => {
    const stub = nonceEndpointStub({ tokenType: 'DPoP', dpopNonce: DPOP_NONCE });
    const requests: { htu: string; ctx: DpopProofContext | undefined }[] = [];
    await receiveCredential(
      preAuthorizedOfferURI(),
      facadeDeps(stub, { createDpopProof: recordingProof(requests) }),
    );
    const credentialCalls = stub.calls.filter((c) => c.url === CREDENTIAL_URL);
    expect(credentialCalls).toHaveLength(1);
    expect(credentialCalls[0]?.headers.DPoP).toBe(`proof(${CREDENTIAL_URL},${DPOP_NONCE})`);
    // nonce は宛先ごと: Token Endpoint の proof には持ち越さない（Token は Nonce Endpoint より前に送る）。
    expect(stub.callTo(TOKEN_URL)?.headers.DPoP).toBe(`proof(${TOKEN_URL},-)`);
    expect(requests.find((r) => r.htu === CREDENTIAL_URL)?.ctx).toEqual({
      accessToken: ACCESS_TOKEN,
      nonce: DPOP_NONCE,
    });
  });

  test('Nonce Endpoint への要求には DPoP proof を付けない', async () => {
    const stub = nonceEndpointStub({ tokenType: 'DPoP', dpopNonce: DPOP_NONCE });
    const requests: { htu: string; ctx: DpopProofContext | undefined }[] = [];
    await receiveCredential(
      preAuthorizedOfferURI(),
      facadeDeps(stub, { createDpopProof: recordingProof(requests) }),
    );
    expect(stub.callTo(NONCE_URL)).toBeDefined();
    expect(stub.callTo(NONCE_URL)?.headers.DPoP).toBeUndefined();
    expect(requests.map((r) => r.htu)).not.toContain(NONCE_URL);
  });

  test('Nonce Endpoint が DPoP-Nonce を返さなければ nonce なしで送る（従来どおり）', async () => {
    const stub = nonceEndpointStub({ tokenType: 'DPoP', dpopNonce: undefined });
    const requests: { htu: string; ctx: DpopProofContext | undefined }[] = [];
    await receiveCredential(
      preAuthorizedOfferURI(),
      facadeDeps(stub, { createDpopProof: recordingProof(requests) }),
    );
    expect(stub.callTo(CREDENTIAL_URL)?.headers.DPoP).toBe(`proof(${CREDENTIAL_URL},-)`);
    expect(requests.find((r) => r.htu === CREDENTIAL_URL)?.ctx).toEqual({
      accessToken: ACCESS_TOKEN,
    });
  });

  test.each([
    ['空白を含む', 'bad nonce'],
    ['長すぎる', 'a'.repeat(513)],
  ])('形が不正な DPoP-Nonce（%s）は使わず、受領は成立する', async (_l, malformed) => {
    const stub = nonceEndpointStub({ tokenType: 'DPoP', dpopNonce: malformed });
    await receiveCredential(
      preAuthorizedOfferURI(),
      facadeDeps(stub, { createDpopProof: recordingProof([]) }),
    );
    expect(stub.callTo(CREDENTIAL_URL)?.headers.DPoP).toBe(`proof(${CREDENTIAL_URL},-)`);
  });

  test('Bearer を受けた Credential には DPoP ヘッダを付けず、DPoP-Nonce も使わない', async () => {
    const stub = nonceEndpointStub({ tokenType: 'Bearer', dpopNonce: DPOP_NONCE });
    await receiveCredential(
      preAuthorizedOfferURI(),
      facadeDeps(stub, { createDpopProof: recordingProof([]) }),
    );
    const credential = stub.callTo(CREDENTIAL_URL);
    expect(credential?.headers.Authorization).toStartWith('Bearer ');
    expect(credential?.headers.DPoP).toBeUndefined();
  });

  test('DPoP-Nonce 付きの最初の proof を RS が use_dpop_nonce で拒否しても、再送は 1 回だけ', async () => {
    let attempts = 0;
    const stub = nonceEndpointStub({
      tokenType: 'DPoP',
      dpopNonce: DPOP_NONCE,
      credential: () => {
        attempts += 1;
        // 常にチャレンジを返す RS。1 回だけ再送し、それでも拒否されたら再々送しない。
        return new Response('', {
          status: 401,
          headers: {
            'WWW-Authenticate': 'DPoP error="use_dpop_nonce"',
            'DPoP-Nonce': RS_NONCE,
          },
        });
      },
    });
    await expect(
      receiveCredential(
        preAuthorizedOfferURI(),
        facadeDeps(stub, { createDpopProof: recordingProof([]) }),
      ),
    ).rejects.toMatchObject({ code: '8020' });
    expect(attempts).toBe(2);
    expect(stub.calls.filter((c) => c.url === CREDENTIAL_URL).map((c) => c.headers.DPoP)).toEqual([
      `proof(${CREDENTIAL_URL},${DPOP_NONCE})`,
      `proof(${CREDENTIAL_URL},${RS_NONCE})`,
    ]);
  });
});

describe('receiveCredential: 実際の DPoP proof（ath / nonce）', () => {
  test('Credential の proof は ath（access_token の SHA-256）と Nonce Endpoint の nonce を含み、htu は Credential Endpoint', async () => {
    const dpopSigner = createPrivateKeySigner(new Uint8Array(32).fill(5), 'ES256');
    const stub = nonceEndpointStub({ tokenType: 'DPoP', dpopNonce: DPOP_NONCE });
    await receiveCredential(
      preAuthorizedOfferURI(),
      facadeDeps(stub, {
        createDpopProof: (htu, ctx) =>
          createDpopProof(
            { htm: 'POST', htu, accessToken: ctx?.accessToken, nonce: ctx?.nonce },
            dpopSigner,
          ),
      }),
    );
    const payloadOf = (proof: string | undefined): Record<string, unknown> =>
      JSON.parse(
        new TextDecoder().decode(base64urlnopad.decode(proof?.split('.')[1] ?? '')),
      ) as Record<string, unknown>;
    const credentialPayload = payloadOf(stub.callTo(CREDENTIAL_URL)?.headers.DPoP);
    expect(credentialPayload.htu).toBe(CREDENTIAL_URL);
    expect(credentialPayload.htm).toBe('POST');
    expect(credentialPayload.ath).toBe(computeAth(ACCESS_TOKEN));
    expect(credentialPayload.nonce).toBe(DPOP_NONCE);
    // Token の proof には access_token が無いので `ath` を含まない。
    expect(payloadOf(stub.callTo(TOKEN_URL)?.headers.DPoP).ath).toBeUndefined();
  });

  test('authorization_code 経路でも最初の Credential proof に Nonce Endpoint の DPoP-Nonce を載せる', async () => {
    const stub = createStubFetch({
      [ISSUER_METADATA_URL]: () =>
        issuerMetadataResponse({ authorization_servers: [AS], nonce_endpoint: NONCE_URL }),
      [AS_METADATA_URL]: () => asMetadataResponse(),
      [PAR_URL]: parResponse,
      [NONCE_URL]: nonceResponse(DPOP_NONCE),
      [TOKEN_URL]: tokenResponse('DPoP'),
      [CREDENTIAL_URL]: credentialResponse,
    });
    await receiveCredential(
      authorizationCodeOfferURI(),
      authorizationCodeDeps(stub, { createDpopProof: recordingProof([]) }),
    );
    expect(stub.callTo(NONCE_URL)?.headers.DPoP).toBeUndefined();
    expect(stub.callTo(CREDENTIAL_URL)?.headers.DPoP).toBe(
      `proof(${CREDENTIAL_URL},${DPOP_NONCE})`,
    );
  });
});
