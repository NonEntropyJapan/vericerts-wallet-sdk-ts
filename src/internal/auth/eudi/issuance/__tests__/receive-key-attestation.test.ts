/**
 * `receivePIDCredential` の Key Attestation（HAIP 1.0 §4.5.1）。
 *
 * ファサードと同じ規則（`oid4vci/credential-proof.ts`）が EUDI 経路にも効くこと: Issuer Metadata の `proof_types_supported`
 * に従って `jwt` proof のヘッダ `key_attestation` か `attestation` proof type（1.0 形のみ）で載せ、必須・形の違反は
 * Token Request の前に `8020` で拒否する。
 */

import { describe, expect, test } from 'bun:test';
import { base64urlnopad } from '@scure/base';
import { ErrorCodes } from '../../../../errors.js';
import { PID_VCT } from '../../../../eudi/pid/index.js';
import { buildKeyAttestation } from '../../../oid4vci/__tests__/key-attestation-fixtures.js';
import { receivePIDCredential } from '../receive.js';
import {
  AS_METADATA_URL,
  asMetadataResponse,
  buildSdJwtVc,
  CREDENTIAL_URL,
  createStubFetch,
  credentialResponse,
  defaultOfferURI,
  HOLDER_DID,
  HOLDER_KEY_ID,
  holderSigner,
  ISSUER,
  jsonResponse,
  METADATA_URL,
  receiveDeps,
  type StubFetch,
  TOKEN_URL,
  tokenResponse,
  VALID_PID_CLAIMS,
} from './issuance-fixtures.js';

const HOLDER_KEY = holderSigner().publicKeyJwk;
const NONCE = 'c-nonce-xyz';

function stubFor(proofTypes: Readonly<Record<string, unknown>>): StubFetch {
  return createStubFetch({
    [METADATA_URL]: () =>
      jsonResponse({
        credential_issuer: ISSUER,
        credential_endpoint: CREDENTIAL_URL,
        token_endpoint: TOKEN_URL,
        credential_configurations_supported: { [PID_VCT]: { proof_types_supported: proofTypes } },
      }),
    [AS_METADATA_URL]: () => asMetadataResponse(),
    [TOKEN_URL]: () => tokenResponse(),
    [CREDENTIAL_URL]: () => credentialResponse(buildSdJwtVc({ claims: VALID_PID_CLAIMS })),
  });
}

function credentialBody(stub: StubFetch): Record<string, unknown> {
  const call = stub.calls.find((c) => c.url === CREDENTIAL_URL);
  return JSON.parse(call?.body ?? '{}') as Record<string, unknown>;
}

function headerOf(jwt: string | undefined): Record<string, unknown> {
  return JSON.parse(
    new TextDecoder().decode(base64urlnopad.decode((jwt ?? '').split('.')[0] ?? '')),
  ) as Record<string, unknown>;
}

describe('receivePIDCredential: Key Attestation', () => {
  test('jwt で key_attestations_required: jwt proof + key_attestation ヘッダで送る', async () => {
    const stub = stubFor({ jwt: { key_attestations_required: {} } });
    const attestation = buildKeyAttestation(HOLDER_KEY, NONCE);
    await receivePIDCredential(defaultOfferURI(), {
      ...receiveDeps(stub.fetchImpl),
      keyAttestationProvider: () => attestation,
    });
    const proof = credentialBody(stub).proof as { jwt: string };
    expect(headerOf(proof.jwt).key_attestation).toBe(attestation);
  });

  test('key_attestations_required があるのに provider が無ければ Token Request の前に 8020 key_attestation_required', async () => {
    const stub = stubFor({ jwt: { key_attestations_required: {} } });
    await expect(
      receivePIDCredential(defaultOfferURI(), receiveDeps(stub.fetchImpl)),
    ).rejects.toMatchObject({
      code: ErrorCodes.CREDENTIAL_REQUEST_FAILED,
      context: { reason: 'key_attestation_required' },
    });
    expect(stub.calls.some((c) => c.url === TOKEN_URL)).toBe(false);
  });

  test('attestation のみ + 1.0 形: proofs.attestation で送る', async () => {
    const stub = stubFor({ attestation: {} });
    const attestation = buildKeyAttestation(HOLDER_KEY, NONCE, { payload: { exp: null } });
    await receivePIDCredential(defaultOfferURI(), {
      ...receiveDeps(stub.fetchImpl),
      credentialRequestVersion: '1.0',
      keyAttestationProvider: () => attestation,
    });
    const body = credentialBody(stub);
    expect(body.proofs).toEqual({ attestation: [attestation] });
    expect(Object.hasOwn(body, 'proof')).toBe(false);
  });

  test('attestation のみ + 旧 Draft 形: Token Request の前に 8020 attestation_proof_requires_1_0', async () => {
    const stub = stubFor({ attestation: {} });
    await expect(
      receivePIDCredential(defaultOfferURI(), {
        ...receiveDeps(stub.fetchImpl),
        keyAttestationProvider: () => buildKeyAttestation(HOLDER_KEY, NONCE),
      }),
    ).rejects.toMatchObject({ context: { reason: 'attestation_proof_requires_1_0' } });
    expect(stub.calls.some((c) => c.url === TOKEN_URL)).toBe(false);
  });

  test('構造不正の Key Attestation は Credential Request を送らず 8020 key_attestation_invalid', async () => {
    const stub = stubFor({ jwt: {} });
    await expect(
      receivePIDCredential(defaultOfferURI(), {
        ...receiveDeps(stub.fetchImpl),
        keyAttestationProvider: () =>
          buildKeyAttestation(HOLDER_KEY, NONCE, { header: { x5c: null } }),
      }),
    ).rejects.toMatchObject({ context: { reason: 'key_attestation_invalid' } });
    expect(stub.calls.some((c) => c.url === CREDENTIAL_URL)).toBe(false);
  });

  test('クラスインスタンスの provider（プロトタイプメソッド）は元のインスタンスを this に呼ばれる', async () => {
    const stub = stubFor({ jwt: {} });
    class ClassDeps {
      readonly receivers: unknown[] = [];
      readonly signer = holderSigner();
      readonly holderDid = HOLDER_DID;
      readonly keyId = HOLDER_KEY_ID;
      readonly fetchImpl = stub.fetchImpl;
      keyAttestationProvider(): string {
        this.receivers.push(this);
        return buildKeyAttestation(HOLDER_KEY, NONCE);
      }
    }
    const deps = new ClassDeps();
    await receivePIDCredential(defaultOfferURI(), deps);
    expect(deps.receivers).toEqual([deps]);
    const proof = credentialBody(stub).proof as { jwt: string };
    expect(Object.hasOwn(headerOf(proof.jwt), 'key_attestation')).toBe(true);
  });
});
