/**
 * ファサード `receiveCredential` の Key Attestation（HAIP 1.0 §4.5.1 / OID4VCI 1.0 §8.2.1 / Appendix D）。
 *
 * Issuer Metadata の `proof_types_supported` に従い、`jwt` proof のヘッダ `key_attestation` か
 * `attestation` proof type（`proofs.attestation`。1.0 形だけ）で載せる。構造不正・供給失敗・必須なのに未指定は
 * Credential Request を 1 バイトも送らず（必須・形の違反は Token Request の前に）`8020` で拒否する。
 */

import { describe, expect, test } from 'bun:test';
import { base64urlnopad } from '@scure/base';
import { createPrivateKeySigner } from '../../../../../credential/vc/signer.js';
import { ErrorCodes } from '../../../../../errors.js';
import type { PublicKeyJwk } from '../../../../../identity/did.js';
import { HOLDER_PRIVATE_KEY } from '../../../../eudi/issuance/__tests__/issuance-fixtures.js';
import { buildKeyAttestation } from '../../../__tests__/key-attestation-fixtures.js';
import type { KeyAttestationContext } from '../../../key-attestation.js';
import { receiveCredential } from '../../receive.js';
import {
  AS,
  AS_METADATA_URL,
  asMetadataResponse,
  authorizationCodeDeps,
  authorizationCodeOfferURI,
  C_NONCE,
  CONFIGURATION_ID,
  CONFIGURATION_SCOPE,
  CREDENTIAL_URL,
  createStubFetch,
  credentialResponse,
  facadeDeps,
  HOLDER_DID,
  HOLDER_KEY_ID,
  ISSUER,
  ISSUER_METADATA_URL,
  issuerMetadataResponse,
  PAR_URL,
  parResponse,
  preAuthorizedOfferURI,
  type StubFetch,
  TOKEN_URL,
  tokenResponse,
} from '../facade-fixtures.js';

const HOLDER_PUBLIC_KEY: PublicKeyJwk = createPrivateKeySigner(
  HOLDER_PRIVATE_KEY,
  'ES256',
).publicKeyJwk;

type ProofTypes = Readonly<Record<string, Readonly<Record<string, unknown>>>>;

const KEY_ATTESTATIONS_REQUIRED = { key_storage: ['iso_18045_high'] };

/** `proof_types_supported` を告知する Issuer Metadata で、pre-authorized_code / authorization_code の両経路が通るスタブ。 */
function stubFor(proofTypes: ProofTypes | undefined): StubFetch {
  return createStubFetch({
    [ISSUER_METADATA_URL]: () =>
      issuerMetadataResponse({
        authorization_servers: [AS],
        credential_configurations_supported: {
          [CONFIGURATION_ID]: {
            scope: CONFIGURATION_SCOPE,
            ...(proofTypes === undefined ? {} : { proof_types_supported: proofTypes }),
          },
        },
      }),
    [AS_METADATA_URL]: () => asMetadataResponse(),
    [PAR_URL]: parResponse,
    [TOKEN_URL]: tokenResponse(),
    [CREDENTIAL_URL]: credentialResponse,
  });
}

function validAttestation(): string {
  return buildKeyAttestation(HOLDER_PUBLIC_KEY, C_NONCE);
}

function credentialBody(stub: StubFetch): Record<string, unknown> {
  return JSON.parse(stub.callTo(CREDENTIAL_URL)?.body ?? '{}') as Record<string, unknown>;
}

function jwtHeader(jwt: unknown): Record<string, unknown> {
  const [header] = String(jwt).split('.');
  return JSON.parse(new TextDecoder().decode(base64urlnopad.decode(header ?? ''))) as Record<
    string,
    unknown
  >;
}

/** 1.0 形（`credentialRequestVersion: '1.0'`）の依存。 */
const FINAL = { credentialRequestVersion: '1.0' } as const;

describe('receiveCredential: jwt と attestation の両方を告知する Issuer（Q14）', () => {
  test('jwt proof + key_attestation ヘッダで送る（attestation proof は使わない）', async () => {
    const stub = stubFor({ jwt: {}, attestation: {} });
    const attestation = validAttestation();
    await receiveCredential(
      preAuthorizedOfferURI(),
      facadeDeps(stub, { ...FINAL, keyAttestationProvider: () => attestation }),
    );
    const body = credentialBody(stub);
    const proofs = body.proofs as { jwt?: string[]; attestation?: string[] };
    expect(proofs.attestation).toBeUndefined();
    expect(proofs.jwt).toHaveLength(1);
    expect(jwtHeader(proofs.jwt?.[0]).key_attestation).toBe(attestation);
  });

  test('旧 Draft 形でも jwt proof + key_attestation（proof 単数）で送る', async () => {
    const stub = stubFor({ jwt: {}, attestation: {} });
    const attestation = validAttestation();
    await receiveCredential(
      preAuthorizedOfferURI(),
      facadeDeps(stub, { keyAttestationProvider: () => attestation }),
    );
    const proof = credentialBody(stub).proof as { proof_type: string; jwt: string };
    expect(proof.proof_type).toBe('jwt');
    expect(jwtHeader(proof.jwt).key_attestation).toBe(attestation);
  });

  test('authorization_code 経路でも jwt proof + key_attestation で送る', async () => {
    const stub = stubFor({ jwt: {}, attestation: {} });
    const attestation = validAttestation();
    await receiveCredential(
      authorizationCodeOfferURI(),
      authorizationCodeDeps(stub, { ...FINAL, keyAttestationProvider: () => attestation }),
    );
    const proofs = credentialBody(stub).proofs as { jwt?: string[] };
    expect(jwtHeader(proofs.jwt?.[0]).key_attestation).toBe(attestation);
  });
});

describe('receiveCredential: attestation のみを告知する Issuer（Q15 / D2）', () => {
  test('1.0 形なら proofs.attestation だけで送る（proofs.jwt も proof（単数）も無い）', async () => {
    const stub = stubFor({ attestation: {} });
    // attestation proof type は `exp` が任意。
    const attestation = buildKeyAttestation(HOLDER_PUBLIC_KEY, C_NONCE, {
      payload: { exp: null },
    });
    await receiveCredential(
      preAuthorizedOfferURI(),
      facadeDeps(stub, { ...FINAL, keyAttestationProvider: () => attestation }),
    );
    const body = credentialBody(stub);
    expect(body).toEqual({
      credential_configuration_id: CONFIGURATION_ID,
      proofs: { attestation: [attestation] },
    });
    expect(Object.hasOwn(body, 'proof')).toBe(false);
  });

  test('authorization_code 経路でも 1.0 形なら proofs.attestation で送る', async () => {
    const stub = stubFor({ attestation: {} });
    const attestation = validAttestation();
    await receiveCredential(
      authorizationCodeOfferURI(),
      authorizationCodeDeps(stub, { ...FINAL, keyAttestationProvider: () => attestation }),
    );
    expect(credentialBody(stub).proofs).toEqual({ attestation: [attestation] });
  });

  test('旧 Draft 形なら Token Request より前に 8020 attestation_proof_requires_1_0（通信は Metadata のみ）', async () => {
    const stub = stubFor({ attestation: {} });
    await expect(
      receiveCredential(
        preAuthorizedOfferURI(),
        facadeDeps(stub, { keyAttestationProvider: validAttestation }),
      ),
    ).rejects.toMatchObject({
      code: ErrorCodes.CREDENTIAL_REQUEST_FAILED,
      context: { reason: 'attestation_proof_requires_1_0' },
    });
    expect(stub.callTo(TOKEN_URL)).toBeUndefined();
    expect(stub.callTo(CREDENTIAL_URL)).toBeUndefined();
  });

  test('旧 Draft 形の authorization_code 経路は PAR より前に拒否する（旧 Draft 形で attestation proof を送る経路は無い）', async () => {
    const stub = stubFor({ attestation: {} });
    await expect(
      receiveCredential(
        authorizationCodeOfferURI(),
        authorizationCodeDeps(stub, { keyAttestationProvider: validAttestation }),
      ),
    ).rejects.toMatchObject({ context: { reason: 'attestation_proof_requires_1_0' } });
    expect(stub.callTo(PAR_URL)).toBeUndefined();
    expect(stub.callTo(CREDENTIAL_URL)).toBeUndefined();
  });

  test('provider が無ければ Token Request より前に 8020 key_attestation_required', async () => {
    const stub = stubFor({ attestation: {} });
    await expect(
      receiveCredential(preAuthorizedOfferURI(), facadeDeps(stub, FINAL)),
    ).rejects.toMatchObject({ context: { reason: 'key_attestation_required' } });
    expect(stub.callTo(TOKEN_URL)).toBeUndefined();
  });
});

describe('receiveCredential: jwt のみを告知する Issuer', () => {
  test('key_attestations_required があるのに provider が無ければ、Token / PAR より前に 8020 key_attestation_required', async () => {
    const stub = stubFor({ jwt: { key_attestations_required: KEY_ATTESTATIONS_REQUIRED } });
    await expect(
      receiveCredential(preAuthorizedOfferURI(), facadeDeps(stub)),
    ).rejects.toMatchObject({
      code: ErrorCodes.CREDENTIAL_REQUEST_FAILED,
      context: { reason: 'key_attestation_required' },
    });
    expect(stub.callTo(TOKEN_URL)).toBeUndefined();

    const authzStub = stubFor({ jwt: { key_attestations_required: KEY_ATTESTATIONS_REQUIRED } });
    await expect(
      receiveCredential(authorizationCodeOfferURI(), authorizationCodeDeps(authzStub)),
    ).rejects.toMatchObject({ context: { reason: 'key_attestation_required' } });
    expect(authzStub.callTo(PAR_URL)).toBeUndefined();
  });

  test('key_attestations_required があり provider があれば jwt proof + key_attestation で送る', async () => {
    const stub = stubFor({ jwt: { key_attestations_required: KEY_ATTESTATIONS_REQUIRED } });
    const attestation = validAttestation();
    await receiveCredential(
      preAuthorizedOfferURI(),
      facadeDeps(stub, { keyAttestationProvider: () => attestation }),
    );
    const proof = credentialBody(stub).proof as { jwt: string };
    expect(jwtHeader(proof.jwt).key_attestation).toBe(attestation);
  });

  test('required が無ければ従来どおり: provider なしで受領でき、key_attestation ヘッダは無い', async () => {
    const stub = stubFor({ jwt: {} });
    await receiveCredential(preAuthorizedOfferURI(), facadeDeps(stub));
    const proof = credentialBody(stub).proof as { jwt: string };
    expect(Object.hasOwn(jwtHeader(proof.jwt), 'key_attestation')).toBe(false);
  });

  test('required が無くても provider があれば key_attestation を付ける', async () => {
    const stub = stubFor({ jwt: {} });
    const attestation = validAttestation();
    await receiveCredential(
      preAuthorizedOfferURI(),
      facadeDeps(stub, { keyAttestationProvider: () => attestation }),
    );
    const proof = credentialBody(stub).proof as { jwt: string };
    expect(jwtHeader(proof.jwt).key_attestation).toBe(attestation);
  });
});

describe('receiveCredential: proof_types_supported を告知しない Issuer', () => {
  test('従来どおり: provider を呼ばず、key_attestation を付けない', async () => {
    const stub = stubFor(undefined);
    let called = false;
    await receiveCredential(
      preAuthorizedOfferURI(),
      facadeDeps(stub, {
        keyAttestationProvider: () => {
          called = true;
          return validAttestation();
        },
      }),
    );
    expect(called).toBe(false);
    const proof = credentialBody(stub).proof as { jwt: string };
    expect(Object.hasOwn(jwtHeader(proof.jwt), 'key_attestation')).toBe(false);
  });
});

describe('receiveCredential: provider に渡す ctx と Key Attestation の検査', () => {
  test('ctx は audience / nonce / attestedKeys だけで、Holder DID・kid を含まない', async () => {
    const stub = stubFor({ jwt: {} });
    const contexts: KeyAttestationContext[] = [];
    await receiveCredential(
      preAuthorizedOfferURI(),
      facadeDeps(stub, {
        keyAttestationProvider: (ctx) => {
          contexts.push(ctx);
          return validAttestation();
        },
      }),
    );
    expect(contexts).toEqual([
      { audience: ISSUER, nonce: C_NONCE, attestedKeys: [HOLDER_PUBLIC_KEY] },
    ]);
    const serialized = JSON.stringify(contexts);
    expect(serialized).not.toContain(HOLDER_DID);
    expect(serialized).not.toContain(HOLDER_KEY_ID);
  });

  test('受領のたびに provider を呼ぶ（SDK は Key Attestation をキャッシュしない）', async () => {
    let calls = 0;
    const provider = (): string => {
      calls += 1;
      return validAttestation();
    };
    for (let i = 0; i < 2; i += 1) {
      await receiveCredential(
        preAuthorizedOfferURI(),
        facadeDeps(stubFor({ jwt: {} }), { keyAttestationProvider: provider }),
      );
    }
    expect(calls).toBe(2);
  });

  test.each([
    ['typ が違う', { header: { typ: 'JWT' } }],
    ['x5c が無い', { header: { x5c: null } }],
    ['attested_keys に Holder 鍵が無い', { payload: { attested_keys: [{ kty: 'EC' }] } }],
    ['nonce が c_nonce と違う', { payload: { nonce: 'stale' } }],
    ['exp が無い（jwt proof 併用）', { payload: { exp: null } }],
  ])('構造不正（%s）の Key Attestation は Credential Request を送らず 8020 key_attestation_invalid', async (_l, parts) => {
    const stub = stubFor({ jwt: {}, attestation: {} });
    await expect(
      receiveCredential(
        preAuthorizedOfferURI(),
        facadeDeps(stub, {
          keyAttestationProvider: () => buildKeyAttestation(HOLDER_PUBLIC_KEY, C_NONCE, parts),
        }),
      ),
    ).rejects.toMatchObject({
      code: ErrorCodes.CREDENTIAL_REQUEST_FAILED,
      context: { reason: 'key_attestation_invalid' },
    });
    expect(stub.callTo(CREDENTIAL_URL)).toBeUndefined();
  });

  test('alg が Issuer の告知（proof_signing_alg_values_supported）に無ければ送らず拒否する', async () => {
    const stub = stubFor({ jwt: { proof_signing_alg_values_supported: ['ES384'] } });
    await expect(
      receiveCredential(
        preAuthorizedOfferURI(),
        facadeDeps(stub, { keyAttestationProvider: validAttestation }),
      ),
    ).rejects.toMatchObject({ context: { reason: 'key_attestation_invalid' } });
    expect(stub.callTo(CREDENTIAL_URL)).toBeUndefined();
  });

  test('provider の失敗は 8020 key_attestation_unavailable で、Credential Request を送らない', async () => {
    const stub = stubFor({ jwt: { key_attestations_required: KEY_ATTESTATIONS_REQUIRED } });
    await expect(
      receiveCredential(
        preAuthorizedOfferURI(),
        facadeDeps(stub, {
          keyAttestationProvider: () => Promise.reject(new Error('hsm unreachable')),
        }),
      ),
    ).rejects.toMatchObject({
      code: ErrorCodes.CREDENTIAL_REQUEST_FAILED,
      context: { reason: 'key_attestation_unavailable' },
    });
    expect(stub.callTo(CREDENTIAL_URL)).toBeUndefined();
  });
});
