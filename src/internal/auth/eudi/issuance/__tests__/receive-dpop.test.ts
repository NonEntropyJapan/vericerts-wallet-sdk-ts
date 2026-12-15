/**
 * `receivePIDCredential` / `receiveEAACredential` の DPoP 結線（HAIP 1.0 §4 / RFC 9449）。
 *
 * - `createDpopProof` を渡すと Token Request に proof が付き、AS が `token_type: DPoP` を返したときだけ
 *   Credential Request にも proof（`ath` 用に access_token つき）が付く。Bearer なら付けない。
 * - Nonce Endpoint の `DPoP-Nonce` は Credential Endpoint への最初の proof に載る。
 * - `profile: 'haip'` で `createDpopProof` が無ければ、Offer の取得より前に `8010`（`dpop_proof_required`）。
 *   未知の `profile` は `3002`（`unknown_profile`）。どちらも通信 0 回。
 */

import { describe, expect, test } from 'bun:test';
import { ErrorCodes } from '../../../../errors.js';
import type { DpopProofContext } from '../../../oid4vci/oid4vci-credential-dpop.js';
import { receivePIDCredential } from '../receive.js';
import {
  AS_METADATA_URL,
  asMetadataResponse,
  buildSdJwtVc,
  CREDENTIAL_URL,
  createStubFetch,
  credentialResponse,
  defaultOfferURI,
  jsonResponse,
  METADATA_URL,
  metadataWithNonceResponse,
  NONCE_URL,
  receiveDeps,
  TOKEN_URL,
  tokenResponse,
  VALID_PID_CLAIMS,
} from './issuance-fixtures.js';

const DPOP_NONCE = 'dpop-nonce-from-nonce-endpoint';

function stub(tokenType: string, dpopNonce?: string) {
  return createStubFetch({
    [METADATA_URL]: metadataWithNonceResponse,
    [AS_METADATA_URL]: () => asMetadataResponse(),
    [NONCE_URL]: () =>
      new Response(JSON.stringify({ c_nonce: 'c-nonce-from-endpoint' }), {
        status: 200,
        headers: {
          'Content-Type': 'application/json',
          ...(dpopNonce === undefined ? {} : { 'DPoP-Nonce': dpopNonce }),
        },
      }),
    [TOKEN_URL]: () => tokenResponse(tokenType),
    [CREDENTIAL_URL]: () => credentialResponse(buildSdJwtVc({ claims: VALID_PID_CLAIMS })),
  });
}

function recorder(requests: { htu: string; ctx: DpopProofContext | undefined }[]) {
  return (htu: string, ctx?: DpopProofContext): string => {
    requests.push({ htu, ctx });
    return `proof(${htu},${ctx?.nonce ?? '-'})`;
  };
}

describe('receivePIDCredential: DPoP', () => {
  test('DPoP 束縛トークン: Token と Credential に htu ごとの proof、Credential は access_token（ath 用）と Nonce Endpoint の nonce つき', async () => {
    const s = stub('DPoP', DPOP_NONCE);
    const requests: { htu: string; ctx: DpopProofContext | undefined }[] = [];
    await receivePIDCredential(defaultOfferURI(), {
      ...receiveDeps(s.fetchImpl),
      createDpopProof: recorder(requests),
    });
    const tokenCall = s.calls.find((c) => c.url === TOKEN_URL);
    expect(tokenCall?.headers.DPoP).toBe(`proof(${TOKEN_URL},-)`);
    const credentialCalls = s.calls.filter((c) => c.url === CREDENTIAL_URL);
    expect(credentialCalls).toHaveLength(1);
    expect(credentialCalls[0]?.headers.Authorization).toStartWith('DPoP ');
    expect(credentialCalls[0]?.headers.DPoP).toBe(`proof(${CREDENTIAL_URL},${DPOP_NONCE})`);
    expect(requests.find((r) => r.htu === CREDENTIAL_URL)?.ctx).toEqual({
      accessToken: 'access-token-abc',
      nonce: DPOP_NONCE,
    });
    // Nonce Endpoint への要求には proof を付けない。
    expect(s.calls.find((c) => c.url === NONCE_URL)?.headers.DPoP).toBeUndefined();
  });

  test('Bearer を受けたら Credential に DPoP ヘッダを付けない（Token には付く）', async () => {
    const s = stub('Bearer', DPOP_NONCE);
    await receivePIDCredential(defaultOfferURI(), {
      ...receiveDeps(s.fetchImpl),
      createDpopProof: recorder([]),
    });
    expect(s.calls.find((c) => c.url === TOKEN_URL)?.headers.DPoP).toBe(`proof(${TOKEN_URL},-)`);
    const credential = s.calls.find((c) => c.url === CREDENTIAL_URL);
    expect(credential?.headers.Authorization).toStartWith('Bearer ');
    expect(credential?.headers.DPoP).toBeUndefined();
  });

  test('createDpopProof 未指定なら従来どおり（DPoP ヘッダなしの Bearer 受領）', async () => {
    const s = stub('Bearer');
    await receivePIDCredential(defaultOfferURI(), receiveDeps(s.fetchImpl));
    for (const url of [TOKEN_URL, CREDENTIAL_URL]) {
      expect(s.calls.find((c) => c.url === url)?.headers.DPoP).toBeUndefined();
    }
  });

  test('Token が use_dpop_nonce を返したら nonce つき proof で 1 回だけ再送する', async () => {
    let tokenAttempts = 0;
    const s = createStubFetch({
      [METADATA_URL]: metadataWithNonceResponse,
      [AS_METADATA_URL]: () => asMetadataResponse(),
      [NONCE_URL]: () => jsonResponse({ c_nonce: 'c-nonce-from-endpoint' }),
      [TOKEN_URL]: () => {
        tokenAttempts += 1;
        return tokenAttempts === 1
          ? new Response(JSON.stringify({ error: 'use_dpop_nonce' }), {
              status: 400,
              headers: { 'Content-Type': 'application/json', 'DPoP-Nonce': 'as-nonce' },
            })
          : tokenResponse('DPoP');
      },
      [CREDENTIAL_URL]: () => credentialResponse(buildSdJwtVc({ claims: VALID_PID_CLAIMS })),
    });
    await receivePIDCredential(defaultOfferURI(), {
      ...receiveDeps(s.fetchImpl),
      createDpopProof: recorder([]),
    });
    expect(s.calls.filter((c) => c.url === TOKEN_URL).map((c) => c.headers.DPoP)).toEqual([
      `proof(${TOKEN_URL},-)`,
      `proof(${TOKEN_URL},as-nonce)`,
    ]);
  });

  test("profile: 'haip' で createDpopProof が無ければ通信前に 8010 dpop_proof_required", async () => {
    const s = stub('DPoP');
    await expect(
      receivePIDCredential(defaultOfferURI(), { ...receiveDeps(s.fetchImpl), profile: 'haip' }),
    ).rejects.toMatchObject({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      context: { reason: 'dpop_proof_required' },
    });
    expect(s.calls).toHaveLength(0);
  });

  test("profile: 'haip' で createDpopProof を渡せば受領できる", async () => {
    const s = stub('DPoP', DPOP_NONCE);
    await receivePIDCredential(defaultOfferURI(), {
      ...receiveDeps(s.fetchImpl),
      profile: 'haip',
      createDpopProof: recorder([]),
    });
    expect(s.calls.find((c) => c.url === CREDENTIAL_URL)?.headers.DPoP).toBe(
      `proof(${CREDENTIAL_URL},${DPOP_NONCE})`,
    );
  });

  test.each([
    ['HAIP', 'HAIP'],
    ['foo', 'foo'],
  ])('未知の profile=%s は通信前に 3002 unknown_profile', async (_l, profile) => {
    const s = stub('DPoP');
    await expect(
      receivePIDCredential(defaultOfferURI(), {
        ...receiveDeps(s.fetchImpl),
        profile,
        createDpopProof: recorder([]),
      } as never),
    ).rejects.toMatchObject({
      code: ErrorCodes.VC_SCHEMA_INVALID,
      context: { reason: 'unknown_profile' },
    });
    expect(s.calls).toHaveLength(0);
  });

  test('createDpopProof が関数でない値なら profile 未指定でも 8020 invalid_receive_deps（通信前）', async () => {
    const s = stub('DPoP');
    await expect(
      receivePIDCredential(defaultOfferURI(), {
        ...receiveDeps(s.fetchImpl),
        createDpopProof: 'nope',
      } as never),
    ).rejects.toMatchObject({
      code: ErrorCodes.CREDENTIAL_REQUEST_FAILED,
      context: { reason: 'invalid_receive_deps' },
    });
    expect(s.calls).toHaveLength(0);
  });
});
