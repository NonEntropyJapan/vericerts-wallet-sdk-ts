/**
 * Credential Request の proof の決定（`planCredentialProof`）と生成（`buildCredentialProof`）。
 *
 * どの形で送るかは Issuer Metadata の `proof_types_supported` で決まる（HAIP 1.0 §4.5.1。Q14 / Q15 / D2）。
 */

import { describe, expect, test } from 'bun:test';
import { base64urlnopad } from '@scure/base';
import { createPrivateKeySigner } from '../../../credential/vc/signer.js';
import { ErrorCodes } from '../../../errors.js';
import type {
  CredentialProofTypes,
  ProofTypeSupport,
} from '../../eudi/issuance/metadata-configurations.js';
import {
  buildCredentialProof,
  type CredentialProofMaterial,
  type CredentialProofPlan,
  planCredentialProof,
} from '../credential-proof.js';
import type { KeyAttestationContext, KeyAttestationProvider } from '../key-attestation.js';
import { buildKeyAttestation } from './key-attestation-fixtures.js';

const signer = createPrivateKeySigner(new Uint8Array(32).fill(9), 'ES256');
const AUDIENCE = 'https://issuer.example.eu';
const NONCE = 'c-nonce-1';

const support = (keyAttestationsRequired = false, algs?: readonly string[]): ProofTypeSupport => ({
  algs,
  keyAttestationsRequired,
});

const provider: KeyAttestationProvider = () => 'unused';

function expectReason(run: () => unknown, reason: string): void {
  expect(run).toThrow();
  try {
    run();
  } catch (error) {
    expect(error).toMatchObject({
      code: ErrorCodes.CREDENTIAL_REQUEST_FAILED,
      context: { reason },
    });
  }
}

describe('planCredentialProof', () => {
  test.each<[string, CredentialProofTypes | undefined, boolean, 'jwt' | 'attestation']>([
    ['未告知', undefined, false, 'jwt'],
    ['proof_types_supported が SDK の扱わない型だけ', {}, false, 'jwt'],
    ['jwt と attestation の両方（Q14）', { jwt: support(), attestation: support() }, false, 'jwt'],
    [
      'jwt と attestation の両方（1.0 形でも jwt）',
      { jwt: support(), attestation: support() },
      true,
      'jwt',
    ],
    ['jwt のみ', { jwt: support() }, false, 'jwt'],
    ['attestation のみ（1.0 形・Q15）', { attestation: support() }, true, 'attestation'],
  ])('provider ありで %s → %s proof', (_label, proofTypes, finalRequest, kind) => {
    expect(planCredentialProof(proofTypes, provider, finalRequest).kind).toBe(kind);
  });

  test('未告知（従来どおり）では provider を渡されても Key Attestation を付けない', () => {
    expect(planCredentialProof(undefined, provider, false)).toMatchObject({
      kind: 'jwt',
      provider: undefined,
    });
  });

  test('jwt で key_attestations_required なし: provider があれば付け、無ければ従来どおり', () => {
    expect(planCredentialProof({ jwt: support() }, provider, false)).toMatchObject({
      kind: 'jwt',
      provider,
    });
    expect(planCredentialProof({ jwt: support() }, undefined, false)).toMatchObject({
      kind: 'jwt',
      provider: undefined,
    });
  });

  test('jwt と attestation の両方で provider が無く required も無ければ従来どおり jwt', () => {
    expect(
      planCredentialProof({ jwt: support(), attestation: support() }, undefined, false),
    ).toMatchObject({ kind: 'jwt', provider: undefined });
  });

  test('jwt で key_attestations_required があるのに provider が無ければ 8020 key_attestation_required', () => {
    expectReason(
      () => planCredentialProof({ jwt: support(true) }, undefined, false),
      'key_attestation_required',
    );
  });

  test('jwt と attestation の両方でも jwt の key_attestations_required が優先して provider を要求する', () => {
    expectReason(
      () => planCredentialProof({ jwt: support(true), attestation: support() }, undefined, true),
      'key_attestation_required',
    );
  });

  test('attestation のみで provider が無ければ 8020 key_attestation_required', () => {
    expectReason(
      () => planCredentialProof({ attestation: support() }, undefined, true),
      'key_attestation_required',
    );
  });

  test('attestation のみで旧 Draft 形なら 8020 attestation_proof_requires_1_0（D2）', () => {
    expectReason(
      () => planCredentialProof({ attestation: support() }, provider, false),
      'attestation_proof_requires_1_0',
    );
  });

  test('alg の告知は plan に引き継がれる（jwt と attestation で別々）', () => {
    expect(planCredentialProof({ jwt: support(false, ['ES256']) }, provider, false).algs).toEqual([
      'ES256',
    ]);
    expect(
      planCredentialProof({ attestation: support(false, ['ES384']) }, provider, true).algs,
    ).toEqual(['ES384']);
  });
});

/** `jwt` proof の JWT を取り出す（`attestation` proof なら失敗させる）。 */
function proofJwtOf(proof: CredentialProofMaterial): string {
  if (!('proofJwt' in proof)) {
    throw new Error('expected a jwt proof');
  }
  return proof.proofJwt;
}

/** ヘッダ・payload をデコードする（検証はしない）。 */
function decodeJwt(jwt: string): {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
} {
  const [header, payload] = jwt.split('.');
  const parse = (segment: string | undefined): Record<string, unknown> =>
    JSON.parse(new TextDecoder().decode(base64urlnopad.decode(segment ?? ''))) as Record<
      string,
      unknown
    >;
  return { header: parse(header), payload: parse(payload) };
}

const input = {
  nonce: NONCE,
  audience: AUDIENCE,
  holderDid: 'did:key:zHolder',
  keyId: 'did:key:zHolder#key-1',
  signer,
};

const jwtPlan = (p?: KeyAttestationProvider, algs?: readonly string[]): CredentialProofPlan => ({
  kind: 'jwt',
  provider: p,
  algs,
});

describe('buildCredentialProof', () => {
  test('provider が受け取る ctx は audience / nonce / attestedKeys だけ（Holder DID・kid を含まない）', async () => {
    const contexts: KeyAttestationContext[] = [];
    await buildCredentialProof(
      jwtPlan((ctx) => {
        contexts.push(ctx);
        return buildKeyAttestation(signer.publicKeyJwk, NONCE);
      }),
      input,
    );
    expect(contexts).toHaveLength(1);
    expect(Object.keys(contexts[0] ?? {}).sort()).toEqual(['attestedKeys', 'audience', 'nonce']);
    expect(contexts[0]).toEqual({
      audience: AUDIENCE,
      nonce: NONCE,
      attestedKeys: [signer.publicKeyJwk],
    });
    const serialized = JSON.stringify(contexts[0]);
    expect(serialized).not.toContain('did:key');
  });

  test('jwt plan: key_attestation ヘッダ付きの JWT proof を返す', async () => {
    const attestation = buildKeyAttestation(signer.publicKeyJwk, NONCE);
    const proof = await buildCredentialProof(
      jwtPlan(() => attestation),
      input,
    );
    expect(proof).toHaveProperty('proofJwt');
    expect(proof).not.toHaveProperty('attestationProof');
    const { header, payload } = decodeJwt(proofJwtOf(proof));
    expect(header.key_attestation).toBe(attestation);
    expect(header.typ).toBe('openid4vci-proof+jwt');
    expect(payload.nonce).toBe(NONCE);
    expect(payload.aud).toBe(AUDIENCE);
  });

  test('jwt plan で provider 無し: key_attestation ヘッダを付けず provider も呼ばない', async () => {
    const proof = await buildCredentialProof(jwtPlan(undefined), input);
    expect(decodeJwt(proofJwtOf(proof)).header).not.toHaveProperty('key_attestation');
  });

  test('attestation plan: Key Attestation だけを返し、JWT proof は作らない', async () => {
    const attestation = buildKeyAttestation(signer.publicKeyJwk, NONCE, { payload: { exp: null } });
    const proof = await buildCredentialProof(
      { kind: 'attestation', provider: () => attestation, algs: undefined },
      input,
    );
    expect(proof).toEqual({ attestationProof: attestation });
  });

  test.each([
    ['throw する', () => Promise.reject(new Error('hsm down'))],
    [
      '同期 throw する',
      () => {
        throw new Error('hsm down');
      },
    ],
    ['非文字列を返す', () => 42 as unknown as string],
    ['空文字を返す', () => ''],
  ])('provider が%sと 8020 key_attestation_unavailable（原因は載せない）', async (_l, failing) => {
    await expect(buildCredentialProof(jwtPlan(failing), input)).rejects.toMatchObject({
      code: ErrorCodes.CREDENTIAL_REQUEST_FAILED,
      context: { reason: 'key_attestation_unavailable' },
    });
  });

  test('構造不正の Key Attestation は 8020 key_attestation_invalid（JWT proof は作られない）', async () => {
    await expect(
      buildCredentialProof(
        jwtPlan(() => buildKeyAttestation(signer.publicKeyJwk, NONCE, { header: { typ: 'JWT' } })),
        input,
      ),
    ).rejects.toMatchObject({ context: { reason: 'key_attestation_invalid' } });
  });

  test('jwt plan では exp が必須、attestation plan では不要', async () => {
    const withoutExp = buildKeyAttestation(signer.publicKeyJwk, NONCE, { payload: { exp: null } });
    await expect(
      buildCredentialProof(
        jwtPlan(() => withoutExp),
        input,
      ),
    ).rejects.toMatchObject({
      context: { reason: 'key_attestation_invalid' },
    });
    await expect(
      buildCredentialProof(
        { kind: 'attestation', provider: () => withoutExp, algs: undefined },
        input,
      ),
    ).resolves.toEqual({ attestationProof: withoutExp });
  });

  test('plan の algs に無い alg の Key Attestation は拒否する', async () => {
    await expect(
      buildCredentialProof(
        jwtPlan(() => buildKeyAttestation(signer.publicKeyJwk, NONCE), ['ES384']),
        input,
      ),
    ).rejects.toMatchObject({ context: { reason: 'key_attestation_invalid' } });
  });
});
