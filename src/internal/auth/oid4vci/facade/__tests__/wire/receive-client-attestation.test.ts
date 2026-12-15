/**
 * ファサード `receiveCredential` の authorization_code 経路: Wallet Attestation（OID4VCI 1.0 Appendix E。HAIP 1.0 §4.4.1）。
 *
 * PAR と Token の両方へ `OAuth-Client-Attestation` / `-PoP` ヘッダで送る（PoP は draft-07 §5.2 の形、`aud` = AS の issuer）。
 * `client_id` は Attestation の `sub`。`profile: 'haip'` でだけ必須。`clientAssertion`（ARF の WUA）とは併用しない。
 * pre-authorized_code 経路は変えない。拒否は 8010 の `reason` で、PAR を 1 バイトも送る前に行う。
 */

import { describe, expect, test } from 'bun:test';
import { createPublicKey, verify } from 'node:crypto';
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
  buildOfferURI,
  CONFIGURATION_ID,
  CONFIGURATION_SCOPE,
  CREDENTIAL_URL,
  createStubFetch,
  credentialResponse,
  facadeDeps,
  ISSUER_METADATA_URL,
  issuerMetadataResponse,
  json,
  PAR_URL,
  parResponse,
  preAuthorizedOfferURI,
  type StubFetch,
  TOKEN_URL,
  tokenResponse,
} from '../facade-fixtures.js';

const ATTESTATION_HEADER = 'OAuth-Client-Attestation';
const POP_HEADER = 'OAuth-Client-Attestation-PoP';
/** persona 鍵（`facadeDeps` の `signer`。JWT Proof の署名鍵）。PoP には使わない。 */
const PERSONA_PUBLIC_KEY = createPrivateKeySigner(new Uint8Array(32).fill(9), 'ES256').publicKeyJwk;
const OTHER_PUBLIC_KEY = createPrivateKeySigner(new Uint8Array(32).fill(8), 'ES256').publicKeyJwk;
/** Wallet Instance 鍵（Attestation の `cnf.jwk`。PoP の署名者）。 */
const WALLET_INSTANCE_SIGNER = createPrivateKeySigner(new Uint8Array(32).fill(7), 'ES256');
const WALLET_INSTANCE_KEY = WALLET_INSTANCE_SIGNER.publicKeyJwk;
const ATTESTATION = buildClientAttestationJwt(WALLET_INSTANCE_KEY);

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
  return {
    ...deps,
    getClientAttestation,
    clientAttestationSigner: WALLET_INSTANCE_SIGNER,
    ...overrides,
  };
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
      buildClientAttestationJwt(WALLET_INSTANCE_KEY, { payload: { exp: 1 } }),
      'client_attestation_expired',
    ],
    [
      'PoP の署名鍵が cnf.jwk と不一致（10104 ではない）',
      buildClientAttestationJwt(OTHER_PUBLIC_KEY),
      'client_attestation_key_mismatch',
    ],
    [
      'x5c が無い',
      buildClientAttestationJwt(WALLET_INSTANCE_KEY, { header: { x5c: null } }),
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
      haipDeps(stub, {
        getClientAttestation: () => ATTESTATION,
        clientAttestationSigner: WALLET_INSTANCE_SIGNER,
        clientId: undefined,
      }),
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
        clientAttestationSigner: WALLET_INSTANCE_SIGNER,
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

/** PoP（コンパクト JWS）の署名が、その公開鍵で検証できるか（ES256 / P-256。実際に署名を検証する）。 */
function popSignedBy(pop: string | undefined, jwk: Record<string, unknown>): boolean {
  const [h, p, sig] = (pop ?? '').split('.');
  return verify(
    'sha256',
    new TextEncoder().encode(`${h}.${p}`),
    { key: createPublicKey({ key: jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363' },
    base64urlnopad.decode(sig ?? ''),
  );
}

describe('receiveCredential: Wallet Attestation の PoP は Wallet Instance 鍵で署名し、persona 鍵は使わない', () => {
  test('(a) Wallet Instance 鍵（cnf.jwk）を clientAttestationSigner に渡すと通り、PAR と Token の PoP はその鍵で検証できる', async () => {
    const stub = authorizationCodeStub();
    await receiveCredential(
      authorizationCodeOfferURI(),
      attestedDeps(stub, () => ATTESTATION),
    );
    for (const url of [PAR_URL, TOKEN_URL]) {
      const pop = stub.callTo(url)?.headers[POP_HEADER];
      expect(popSignedBy(pop, WALLET_INSTANCE_KEY)).toBe(true);
      expect(popSignedBy(pop, PERSONA_PUBLIC_KEY)).toBe(false);
    }
  });

  test('(b) persona 鍵を clientAttestationSigner に渡すと、通信前に 8010 client_attestation_key_mismatch（通信 0 回）', async () => {
    const stub = authorizationCodeStub();
    const persona = facadeDeps(stub).signer;
    await expect(
      receiveCredential(
        authorizationCodeOfferURI(),
        attestedDeps(stub, () => ATTESTATION, { clientAttestationSigner: persona }),
      ),
    ).rejects.toMatchObject({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      context: { reason: 'client_attestation_key_mismatch' },
    });
    expect(stub.calls.filter((c) => c.url === PAR_URL || c.url === TOKEN_URL)).toHaveLength(0);
  });

  test('clientAttestationSigner が無ければ persona 鍵へ落とさず、通信前に 8010 invalid_receive_deps', async () => {
    const stub = authorizationCodeStub();
    await expect(
      receiveCredential(
        authorizationCodeOfferURI(),
        attestedDeps(stub, () => ATTESTATION, { clientAttestationSigner: undefined }),
      ),
    ).rejects.toMatchObject({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      context: { reason: 'invalid_receive_deps' },
    });
    expect(stub.calls).toHaveLength(0);
  });

  test('(c) 別々の Issuer / AS に対して、見える PoP の公開鍵は常に Wallet Instance 鍵で、persona 鍵はどこにも見えない', async () => {
    // 2 つ目の Issuer / AS（URL もすべて別）。
    const issuerB = 'https://issuer-b.example.eu';
    const asB = 'https://as-b.example.eu';
    const parB = `${asB}/par`;
    const tokenB = `${issuerB}/token`;
    const stubB = createStubFetch({
      [`${issuerB}/.well-known/openid-credential-issuer`]: () =>
        json({
          credential_issuer: issuerB,
          credential_endpoint: `${issuerB}/credential`,
          authorization_servers: [asB],
          credential_configurations_supported: {
            [CONFIGURATION_ID]: { scope: CONFIGURATION_SCOPE },
          },
        }),
      [`${asB}/.well-known/oauth-authorization-server`]: () =>
        asMetadataResponse({
          issuer: asB,
          pushed_authorization_request_endpoint: parB,
          authorization_endpoint: `${asB}/authorize`,
          token_endpoint: tokenB,
        }),
      [parB]: parResponse,
      [tokenB]: tokenResponse(),
      [`${issuerB}/credential`]: credentialResponse,
    });
    const offerB = buildOfferURI({
      credential_issuer: issuerB,
      credential_configuration_ids: [CONFIGURATION_ID],
      grants: { authorization_code: {} },
    });
    const stubA = authorizationCodeStub();
    const audiences: string[] = [];
    // Issuer ごとに別の Attestation（別の `sub`）を返しても、PoP の署名鍵は同じ Wallet Instance 鍵。
    const provider = (ctx: { audience: string }): string => {
      audiences.push(ctx.audience);
      return buildClientAttestationJwt(WALLET_INSTANCE_KEY, {
        payload: { sub: `client-for-${ctx.audience}` },
      });
    };
    await receiveCredential(authorizationCodeOfferURI(), attestedDeps(stubA, provider));
    await receiveCredential(offerB, {
      ...attestedDeps(stubB, provider),
      authorize: () =>
        Promise.resolve({
          code: 'authz-code-value',
          state: stubB.formTo(parB)?.get('state') ?? '',
          iss: asB,
        }),
    });

    expect(audiences).toEqual([AS, asB]);
    const pops = [
      stubA.callTo(PAR_URL),
      stubA.callTo(TOKEN_URL),
      stubB.callTo(parB),
      stubB.callTo(tokenB),
    ].map((c) => c?.headers[POP_HEADER]);
    expect(pops).toHaveLength(4);
    expect(popPayload(pops[2]).aud).toBe(asB);
    for (const pop of pops) {
      expect(popSignedBy(pop, WALLET_INSTANCE_KEY)).toBe(true);
      expect(popSignedBy(pop, PERSONA_PUBLIC_KEY)).toBe(false);
    }
    // persona の公開鍵（x / y）は、どの Issuer / AS 宛てのヘッダ・本文にも現れない。
    const personaCoordinates = [PERSONA_PUBLIC_KEY.x, PERSONA_PUBLIC_KEY.y].filter(
      (v): v is string => typeof v === 'string',
    );
    expect(personaCoordinates).toHaveLength(2);
    for (const call of [...stubA.calls, ...stubB.calls]) {
      const wire = JSON.stringify(call.headers) + call.body;
      for (const coordinate of personaCoordinates) {
        expect(wire.includes(coordinate)).toBe(false);
      }
    }
  });
});
