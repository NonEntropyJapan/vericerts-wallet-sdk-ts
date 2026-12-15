/**
 * Key Attestation の構造検査（`assertKeyAttestationStructure`。署名は検証しない）。
 *
 * 不合格はすべて `8020`（`reason: key_attestation_invalid`）。合格する最小の JWT から 1 項目ずつ外して確かめる。
 */

import { describe, expect, test } from 'bun:test';
import { createPrivateKeySigner } from '../../../credential/vc/signer.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { assertKeyAttestationStructure } from '../key-attestation.js';
import {
  buildKeyAttestation,
  SELF_SIGNED_LAST_X5C,
  SELF_SIGNED_ONLY_X5C,
} from './key-attestation-fixtures.js';

const signer = createPrivateKeySigner(new Uint8Array(32).fill(9), 'ES256');
const KEY = signer.publicKeyJwk;
const OTHER_KEY = createPrivateKeySigner(new Uint8Array(32).fill(8), 'ES256').publicKeyJwk;
const NONCE = 'c-nonce-1';

function expectInvalid(jwt: unknown, overrides: Partial<Parameters<typeof check>[1]> = {}): void {
  let caught: unknown;
  try {
    check(jwt, overrides);
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(VericertsError);
  expect(caught).toMatchObject({
    code: ErrorCodes.CREDENTIAL_REQUEST_FAILED,
    context: { reason: 'key_attestation_invalid' },
  });
}

function check(
  jwt: unknown,
  overrides: {
    algs?: readonly string[];
    nonce?: string;
    requireExp?: boolean;
  } = {},
): void {
  assertKeyAttestationStructure(jwt, {
    algs: overrides.algs,
    attestedKey: KEY,
    nonce: 'nonce' in overrides ? overrides.nonce : NONCE,
    requireExp: overrides.requireExp ?? true,
  });
}

describe('assertKeyAttestationStructure: 合格', () => {
  test('typ / alg / x5c（自己署名でない）/ iat / exp / attested_keys / nonce が揃えば通る', () => {
    expect(() => check(buildKeyAttestation(KEY, NONCE))).not.toThrow();
  });

  test('attested_keys に他の鍵が混ざっていても、proof の鍵を含めば通る', () => {
    const jwt = buildKeyAttestation(KEY, NONCE, {
      payload: { attested_keys: [OTHER_KEY, KEY] },
    });
    expect(() => check(jwt)).not.toThrow();
  });

  test('exp は attestation proof type（requireExp: false）では省ける', () => {
    expect(() =>
      check(buildKeyAttestation(KEY, NONCE, { payload: { exp: null } }), { requireExp: false }),
    ).not.toThrow();
  });

  test('Issuer が c_nonce を出していなければ nonce を検査しない', () => {
    expect(() => check(buildKeyAttestation(KEY, undefined), { nonce: undefined })).not.toThrow();
  });

  test('alg が Issuer の告知に含まれていれば通る', () => {
    expect(() =>
      check(buildKeyAttestation(KEY, NONCE), { algs: ['ES384', 'ES256'] }),
    ).not.toThrow();
  });
});

describe('assertKeyAttestationStructure: 不合格（8020 key_attestation_invalid）', () => {
  test.each([
    ['非文字列', 42],
    ['空文字', ''],
    ['3 セグメントでない', 'a.b'],
    ['空のセグメントを含む', 'a..c'],
    ['ヘッダが JSON でない', 'bm90LWpzb24.e30.c2ln'],
  ])('JWT として不正（%s）', (_label, jwt) => {
    expectInvalid(jwt);
  });

  test.each([
    ['typ が違う', { header: { typ: 'JWT' } }],
    ['typ が無い', { header: { typ: null } }],
    ['alg が none', { header: { alg: 'none' } }],
    ['alg が無い', { header: { alg: null } }],
    ['x5c が無い（kid だけ）', { header: { x5c: null, kid: 'k1' } }],
    ['x5c が空配列', { header: { x5c: [] } }],
    ['x5c に base64 でない値', { header: { x5c: ['***'] } }],
    ['x5c の末尾が自己署名（Trust Anchor を含む）', { header: { x5c: SELF_SIGNED_LAST_X5C } }],
    ['x5c が自己署名の単独証明書', { header: { x5c: SELF_SIGNED_ONLY_X5C } }],
    ['iat が無い', { payload: { iat: null } }],
    ['iat が文字列', { payload: { iat: '1767000000' } }],
    ['exp が文字列', { payload: { exp: 'soon' } }],
    ['exp が無い（jwt proof 併用）', { payload: { exp: null } }],
    ['attested_keys が無い', { payload: { attested_keys: null } }],
    ['attested_keys が空', { payload: { attested_keys: [] } }],
    ['attested_keys が配列でない', { payload: { attested_keys: KEY } }],
    ['attested_keys に proof の鍵が無い', { payload: { attested_keys: [OTHER_KEY] } }],
    ['nonce が c_nonce と違う', { payload: { nonce: 'other' } }],
    ['nonce が無い（Issuer は c_nonce を出している）', { payload: { nonce: null } }],
  ])('%s', (_label, parts) => {
    expectInvalid(buildKeyAttestation(KEY, NONCE, parts));
  });

  test('alg が Issuer の告知に含まれない', () => {
    expectInvalid(buildKeyAttestation(KEY, NONCE), { algs: ['ES384'] });
  });
});
