/**
 * Credential Request の `attestation` proof type（OID4VCI 1.0 §8.2.1.3）と、JWT proof の `key_attestation` ヘッダ。
 *
 * - `attestationProof` は 1.0 形でだけ `proofs: { attestation: [..] }` で送る。`proofs.jwt` / 旧 `proof`（単数）とは併用しない。
 * - 旧 Draft 形で attestation proof を送る経路は無い（8020、送信前）。
 * - proof が `proofJwt` / `attestationProof` のちょうど 1 つでなければ 8020（送信前）。
 */

import { describe, expect, test } from 'bun:test';
import { base64urlnopad } from '@scure/base';
import { createPrivateKeySigner } from '../../../../credential/vc/signer.js';
import { ErrorCodes } from '../../../../errors.js';
import type { FetchLike } from '../../../../fetch-di.js';
import {
  generateProofJWT,
  type RequestCredentialOptions,
  requestCredential,
} from '../../oid4vci.js';

const CREDENTIAL_URL = 'https://issuer.example.com/credential';
const ATTESTATION = 'att.header.sig';

function stub(): { fetchImpl: FetchLike; bodies: unknown[] } {
  const bodies: unknown[] = [];
  const fetchImpl: FetchLike = async (_url, init) => {
    bodies.push(JSON.parse(String(init.body)));
    return new Response(JSON.stringify({ credential: 'vc-1' }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };
  return { fetchImpl, bodies };
}

function options(overrides: Partial<RequestCredentialOptions>): RequestCredentialOptions {
  return {
    credentialEndpoint: CREDENTIAL_URL,
    accessToken: 'access-token-value',
    format: 'dc+sd-jwt',
    credentialDefinition: { type: ['UniversityDegree'] },
    ...overrides,
  };
}

async function expectRejectedBeforeSend(
  overrides: Partial<RequestCredentialOptions>,
  reason: string,
): Promise<void> {
  const { fetchImpl, bodies } = stub();
  await expect(requestCredential(options({ fetchImpl, ...overrides }))).rejects.toMatchObject({
    code: ErrorCodes.CREDENTIAL_REQUEST_FAILED,
    context: { reason },
  });
  expect(bodies).toHaveLength(0);
}

describe('requestCredential: attestation proof type', () => {
  test('1.0 形では proofs.attestation だけを送る（proofs.jwt も proof も無い）', async () => {
    const { fetchImpl, bodies } = stub();
    await requestCredential(
      options({ fetchImpl, credentialConfigurationId: 'cfg', attestationProof: ATTESTATION }),
    );
    expect(bodies).toEqual([
      { credential_configuration_id: 'cfg', proofs: { attestation: [ATTESTATION] } },
    ]);
  });

  test('旧 Draft 形（credentialConfigurationId なし）では送信前に 8020 attestation_proof_requires_1_0', async () => {
    await expectRejectedBeforeSend(
      { attestationProof: ATTESTATION },
      'attestation_proof_requires_1_0',
    );
  });

  test('proofJwt と attestationProof の併用は送信前に 8020 invalid_proof', async () => {
    await expectRejectedBeforeSend(
      { credentialConfigurationId: 'cfg', proofJwt: 'a.b.c', attestationProof: ATTESTATION },
      'invalid_proof',
    );
  });

  test.each([
    ['どちらも無い', {}],
    ['proofJwt が空文字', { proofJwt: '' }],
    ['attestationProof が空文字', { attestationProof: '' }],
  ])('proof が不正（%s）なら送信前に 8020 invalid_proof', async (_label, extra) => {
    await expectRejectedBeforeSend({ credentialConfigurationId: 'cfg', ...extra }, 'invalid_proof');
  });

  test('Object.prototype.attestationProof の汚染は採らない（own 限定）', async () => {
    const proto = Object.prototype as unknown as Record<string, unknown>;
    proto.attestationProof = 'polluted';
    try {
      const { fetchImpl, bodies } = stub();
      await requestCredential(options({ fetchImpl, proofJwt: 'a.b.c' }));
      expect(bodies).toEqual([
        {
          format: 'dc+sd-jwt',
          credential_definition: { type: ['UniversityDegree'] },
          proof: { proof_type: 'jwt', jwt: 'a.b.c' },
        },
      ]);
    } finally {
      delete proto.attestationProof;
    }
  });
});

describe('generateProofJWT: key_attestation ヘッダ', () => {
  const signer = createPrivateKeySigner(new Uint8Array(32).fill(9), 'ES256');
  const base = {
    audience: 'https://issuer.example.com',
    issuer: 'did:key:zH',
    keyId: 'did:key:zH#k',
  };
  const headerOf = (jwt: string): Record<string, unknown> =>
    JSON.parse(new TextDecoder().decode(base64urlnopad.decode(jwt.split('.')[0] ?? ''))) as Record<
      string,
      unknown
    >;

  test('keyAttestation を指定するとヘッダ key_attestation に載り、payload には載らない', () => {
    const jwt = generateProofJWT({ ...base, keyAttestation: 'ka.jwt.sig' }, signer);
    expect(headerOf(jwt).key_attestation).toBe('ka.jwt.sig');
    expect(JSON.stringify(jwt.split('.')[1])).not.toContain('ka.jwt.sig');
  });

  test('未指定ならヘッダに key_attestation を出さない', () => {
    expect(Object.hasOwn(headerOf(generateProofJWT(base, signer)), 'key_attestation')).toBe(false);
  });

  test('空の keyAttestation は 3081 で拒否する', () => {
    expect(() => generateProofJWT({ ...base, keyAttestation: '' }, signer)).toThrow();
  });

  test('Object.prototype.keyAttestation の汚染は採らない（own 限定）', () => {
    const proto = Object.prototype as unknown as Record<string, unknown>;
    proto.keyAttestation = 'polluted';
    try {
      expect(Object.hasOwn(headerOf(generateProofJWT(base, signer)), 'key_attestation')).toBe(
        false,
      );
    } finally {
      delete proto.keyAttestation;
    }
  });
});
