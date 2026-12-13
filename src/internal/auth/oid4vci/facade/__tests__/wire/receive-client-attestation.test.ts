/**
 * ファサード `receiveCredential` の authorization_code 経路: Wallet Attestation（OID4VCI 1.0 Appendix E。HAIP 1.0 §4.4.1）。
 *
 * PAR と Token の両方へ `OAuth-Client-Attestation` / `-PoP` ヘッダで送る（PoP は draft-07 §5.2 の形、`aud` = AS の issuer）。
 * `client_id` は Attestation の `sub`。`profile: 'haip'` でだけ必須。`clientAssertion`（ARF の WUA）とは併用しない。
 * pre-authorized_code 経路は変えない。拒否は 8010 の `reason` で、PAR を 1 バイトも送る前に行う。
 */

import { describe, expect, test } from 'bun:test';
import { base64urlnopad } from '@scure/base';
import { createPrivateKeySigner } from '../../../../../credential/vc/signer.js';
import { ErrorCodes } from '../../../../../errors.js';
import {
  buildClientAttestationJwt,
  CLIENT_ATTESTATION_SUB,
} from '../../../__tests__/key-attestation-fixtures.js';
import { receiveCredential } from '../../receive.js';
import {
  AS,
  AS_METADATA_URL,
  asMetadataResponse,
  authorizationCodeDeps,
  authorizationCodeOfferURI,
  CONFIGURATION_ID,
  CONFIGURATION_SCOPE,
  CREDENTIAL_URL,
  createStubFetch,
  credentialResponse,
  facadeDeps,
  ISSUER_METADATA_URL,
  issuerMetadataResponse,
  PAR_URL,
  parResponse,
  preAuthorizedOfferURI,
  type StubFetch,
  TOKEN_URL,
  tokenResponse,
} from '../facade-fixtures.js';

const ATTESTATION_HEADER = 'OAuth-Client-Attestation';
const POP_HEADER = 'OAuth-Client-Attestation-PoP';
const HOLDER_PUBLIC_KEY = createPrivateKeySigner(new Uint8Array(32).fill(9), 'ES256').publicKeyJwk;
const OTHER_PUBLIC_KEY = createPrivateKeySigner(new Uint8Array(32).fill(8), 'ES256').publicKeyJwk;
const ATTESTATION = buildClientAttestationJwt(HOLDER_PUBLIC_KEY);

function authorizationCodeStub(): StubFetch {
  return createStubFetch({
    [ISSUER_METADATA_URL]: () =>
      issuerMetadataResponse({
        authorization_servers: [AS],
        credential_configurations_supported: { [CONFIGURATION_ID]: { scope: CONFIGURATION_SCOPE } },
      }),
    [AS_METADATA_URL]: () => asMetadataResponse(),
    [PAR_URL]: parResponse,
    [TOKEN_URL]: tokenResponse(),
    [CREDENTIAL_URL]: credentialResponse,
  });
}

function popPayload(pop: string | undefined): Record<string, unknown> {
  return JSON.parse(
    new TextDecoder().decode(base64urlnopad.decode((pop ?? '').split('.')[1] ?? '')),
  ) as Record<string, unknown>;
}

function popHeader(pop: string | undefined): Record<string, unknown> {
  return JSON.parse(
    new TextDecoder().decode(base64urlnopad.decode((pop ?? '').split('.')[0] ?? '')),
  ) as Record<string, unknown>;
}

/** `clientId` を省略した authorization_code 用の依存（`client_id` は Attestation の `sub`）。 */
function attestedDeps(
  stub: StubFetch,
  getClientAttestation: (ctx: { audience: string }) => string | Promise<string>,
  overrides: Record<string, unknown> = {},
) {
  const { clientId: _omitted, ...deps } = authorizationCodeDeps(stub);
  return { ...deps, getClientAttestation, ...overrides };
}

describe('receiveCredential: authorization_code 経路の Wallet Attestation', () => {
  test('PAR と Token の両方に OAuth-Client-Attestation / -PoP を送り、client_id は sub になる', async () => {
    const stub = authorizationCodeStub();
    await receiveCredential(
      authorizationCodeOfferURI(),
      attestedDeps(stub, () => ATTESTATION),
    );

    for (const url of [PAR_URL, TOKEN_URL]) {
      const call = stub.callTo(url);
      expect(call?.headers[ATTESTATION_HEADER]).toBe(ATTESTATION);
      const pop = call?.headers[POP_HEADER];
      expect(popHeader(pop).typ).toBe('oauth-client-attestation-pop+jwt');
      expect(popPayload(pop)).toMatchObject({ iss: CLIENT_ATTESTATION_SUB, aud: AS });
    }
    expect(stub.formTo(PAR_URL)?.get('client_id')).toBe(CLIENT_ATTESTATION_SUB);
    expect(new URLSearchParams(stub.callTo(TOKEN_URL)?.body ?? '').get('client_id')).toBe(
      CLIENT_ATTESTATION_SUB,
    );
    // ヘッダで送り、client_assertion は送らない。
    expect(stub.formTo(PAR_URL)?.has('client_assertion')).toBe(false);
  });

  test('PAR と Token の PoP は別物（jti が違う）。供給元は 1 回の受領で 1 回、audience だけを渡される', async () => {
    const stub = authorizationCodeStub();
    const contexts: unknown[] = [];
    await receiveCredential(
      authorizationCodeOfferURI(),
      attestedDeps(stub, (ctx) => {
        contexts.push(ctx);
        return ATTESTATION;
      }),
    );
    expect(contexts).toEqual([{ audience: AS }]);
    const parJti = popPayload(stub.callTo(PAR_URL)?.headers[POP_HEADER]).jti;
    const tokenJti = popPayload(stub.callTo(TOKEN_URL)?.headers[POP_HEADER]).jti;
    expect(parJti).not.toBe(tokenJti);
  });

  test('受領のたびに供給元を呼ぶ（SDK は受領をまたいでキャッシュしない）', async () => {
    let calls = 0;
    const provider = (): string => {
      calls += 1;
      return ATTESTATION;
    };
    await receiveCredential(
      authorizationCodeOfferURI(),
      attestedDeps(authorizationCodeStub(), provider),
    );
    await receiveCredential(
      authorizationCodeOfferURI(),
      attestedDeps(authorizationCodeStub(), provider),
    );
    expect(calls).toBe(2);
  });

  test('clientId を sub と同じ値で渡しても通る', async () => {
    const stub = authorizationCodeStub();
    await receiveCredential(
      authorizationCodeOfferURI(),
      attestedDeps(stub, () => ATTESTATION, { clientId: CLIENT_ATTESTATION_SUB }),
    );
    expect(stub.formTo(PAR_URL)?.get('client_id')).toBe(CLIENT_ATTESTATION_SUB);
  });

  test('clientId が sub と違えば PAR の前に 8010 client_id_attestation_sub_mismatch', async () => {
    const stub = authorizationCodeStub();
    await expect(
      receiveCredential(
        authorizationCodeOfferURI(),
        attestedDeps(stub, () => ATTESTATION, { clientId: 'someone-else' }),
      ),
    ).rejects.toMatchObject({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      context: { reason: 'client_id_attestation_sub_mismatch' },
    });
    expect(stub.callTo(PAR_URL)).toBeUndefined();
    expect(stub.callTo(TOKEN_URL)).toBeUndefined();
  });

  test.each([
    [
      '期限切れ（10103 ではない）',
      buildClientAttestationJwt(HOLDER_PUBLIC_KEY, { payload: { exp: 1 } }),
      'client_attestation_expired',
    ],
    [
      'PoP の署名鍵が cnf.jwk と不一致（10104 ではない）',
      buildClientAttestationJwt(OTHER_PUBLIC_KEY),
      'client_attestation_key_mismatch',
    ],
    [
      'x5c が無い',
      buildClientAttestationJwt(HOLDER_PUBLIC_KEY, { header: { x5c: null } }),
      'invalid_client_attestation',
    ],
  ])('%s は PAR の前に 8010 %#', async (_label, attestation, reason) => {
    const stub = authorizationCodeStub();
    const error = await receiveCredential(
      authorizationCodeOfferURI(),
      attestedDeps(stub, () => attestation),
    ).catch((e: unknown) => e);
    expect(error).toMatchObject({ code: ErrorCodes.TOKEN_REQUEST_FAILED, context: { reason } });
    expect(stub.callTo(TOKEN_URL)).toBeUndefined();
  });

  test('供給元が失敗したら 8010 client_attestation_unavailable', async () => {
    const stub = authorizationCodeStub();
    await expect(
      receiveCredential(
        authorizationCodeOfferURI(),
        attestedDeps(stub, () => Promise.reject(new Error('down'))),
      ),
    ).rejects.toMatchObject({ context: { reason: 'client_attestation_unavailable' } });
    expect(stub.callTo(PAR_URL)).toBeUndefined();
  });

  test('Token Request の PoP は、DPoP nonce の再送でも作り直される（jti を使い回さない）', async () => {
    let tokenCalls = 0;
    const stub = createStubFetch({
      [ISSUER_METADATA_URL]: () =>
        issuerMetadataResponse({
          authorization_servers: [AS],
          credential_configurations_supported: {
            [CONFIGURATION_ID]: { scope: CONFIGURATION_SCOPE },
          },
        }),
      [AS_METADATA_URL]: () => asMetadataResponse(),
      [PAR_URL]: parResponse,
      [TOKEN_URL]: () => {
        tokenCalls += 1;
        return tokenCalls === 1
          ? new Response(JSON.stringify({ error: 'use_dpop_nonce' }), {
              status: 400,
              headers: { 'Content-Type': 'application/json', 'DPoP-Nonce': 'as-nonce' },
            })
          : tokenResponse('DPoP')();
      },
      [CREDENTIAL_URL]: credentialResponse,
    });
    await receiveCredential(
      authorizationCodeOfferURI(),
      attestedDeps(stub, () => ATTESTATION, { createDpopProof: (htu: string) => `proof(${htu})` }),
    );
    const pops = stub.calls
      .filter((c) => c.url === TOKEN_URL)
      .map((c) => popPayload(c.headers[POP_HEADER]).jti);
    expect(pops).toHaveLength(2);
    expect(pops[0]).not.toBe(pops[1]);
  });
});

describe("receiveCredential: profile: 'haip' は Wallet Attestation を必須にする（authorization_code 経路のみ）", () => {
  const haipDeps = (stub: StubFetch, overrides: Record<string, unknown> = {}) =>
    authorizationCodeDeps(stub, {
      profile: 'haip',
      createDpopProof: (htu: string) => `proof(${htu})`,
      ...overrides,
    });

  test('getClientAttestation が無ければ PAR / Token を送らず 8010 client_authentication_required', async () => {
    const stub = authorizationCodeStub();
    await expect(
      receiveCredential(authorizationCodeOfferURI(), haipDeps(stub)),
    ).rejects.toMatchObject({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      context: { reason: 'client_authentication_required' },
    });
    expect(stub.callTo(PAR_URL)).toBeUndefined();
    expect(stub.callTo(TOKEN_URL)).toBeUndefined();
  });

  test('clientAssertion（ARF の WUA）だけでは満たさない', async () => {
    const stub = authorizationCodeStub();
    await expect(
      receiveCredential(
        authorizationCodeOfferURI(),
        haipDeps(stub, { clientAssertion: 'wua~pop', clientAssertionType: 'urn:x' }),
      ),
    ).rejects.toMatchObject({ context: { reason: 'client_authentication_required' } });
    expect(stub.callTo(PAR_URL)).toBeUndefined();
  });

  test('getClientAttestation があれば受領でき、PAR と Token にヘッダが載る', async () => {
    const stub = authorizationCodeStub();
    await receiveCredential(
      authorizationCodeOfferURI(),
      haipDeps(stub, { getClientAttestation: () => ATTESTATION, clientId: undefined }),
    );
    expect(stub.callTo(PAR_URL)?.headers[ATTESTATION_HEADER]).toBe(ATTESTATION);
    expect(stub.callTo(TOKEN_URL)?.headers[ATTESTATION_HEADER]).toBe(ATTESTATION);
  });

  test('profile 未指定の authorization_code 経路は、getClientAttestation が無くても今までどおり送れる', async () => {
    const stub = authorizationCodeStub();
    await receiveCredential(authorizationCodeOfferURI(), authorizationCodeDeps(stub));
    expect(Object.hasOwn(stub.callTo(PAR_URL)?.headers ?? {}, ATTESTATION_HEADER)).toBe(false);
    expect(Object.hasOwn(stub.callTo(TOKEN_URL)?.headers ?? {}, POP_HEADER)).toBe(false);
  });

  test("pre-authorized_code 経路は profile: 'haip' でも Wallet Attestation を要求せず、使わない", async () => {
    const stub = createStubFetch({
      [ISSUER_METADATA_URL]: () => issuerMetadataResponse(),
      [TOKEN_URL]: tokenResponse('DPoP'),
      [CREDENTIAL_URL]: credentialResponse,
    });
    let called = false;
    await receiveCredential(
      preAuthorizedOfferURI(),
      facadeDeps(stub, {
        profile: 'haip',
        createDpopProof: (htu: string) => `proof(${htu})`,
        getClientAttestation: () => {
          called = true;
          return ATTESTATION;
        },
      }),
    );
    expect(called).toBe(false);
    expect(Object.hasOwn(stub.callTo(TOKEN_URL)?.headers ?? {}, ATTESTATION_HEADER)).toBe(false);
  });
});

describe('receiveCredential: clientAssertion と getClientAttestation の併用', () => {
  test.each([
    ['authorization_code', authorizationCodeOfferURI],
    ['pre-authorized_code', preAuthorizedOfferURI],
  ])('%s の Offer でも、通信前に 8010 client_assertion_conflict（通信 0 回）', async (_label, offer) => {
    const stub = authorizationCodeStub();
    await expect(
      receiveCredential(
        offer(),
        attestedDeps(stub, () => ATTESTATION, {
          clientAssertion: 'wua~pop',
          clientAssertionType: 'urn:ietf:params:oauth:client-assertion-type:jwt-client-attestation',
        }),
      ),
    ).rejects.toMatchObject({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      context: { reason: 'client_assertion_conflict' },
    });
    expect(stub.calls).toHaveLength(0);
  });
});
