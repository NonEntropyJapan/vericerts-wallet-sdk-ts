/**
 * Wallet Attestation（OID4VCI 1.0 Appendix E）の構造検査・PoP の組み立て・供給元の取得。
 *
 * 不合格はすべて `8010`（`TOKEN_REQUEST_FAILED`）の `reason`。期限切れ・鍵不一致に `10103` / `10104`（WUA 用）は使わない。
 */

import { describe, expect, test } from 'bun:test';
import { base64urlnopad } from '@scure/base';
import { createPrivateKeySigner } from '../../../credential/vc/signer.js';
import { ErrorCodes } from '../../../errors.js';
import {
  buildClientAttestationPop,
  CLIENT_ATTESTATION_HEADER,
  CLIENT_ATTESTATION_POP_HEADER,
  clientAttestationHeaderFactory,
  obtainClientAttestation,
  parseClientAttestation,
} from '../client-attestation.js';
import {
  buildClientAttestationJwt,
  CLIENT_ATTESTATION_SUB,
  SELF_SIGNED_LAST_X5C,
} from './key-attestation-fixtures.js';

const signer = createPrivateKeySigner(new Uint8Array(32).fill(9), 'ES256');
const OTHER = createPrivateKeySigner(new Uint8Array(32).fill(8), 'ES256');
const AS_ISSUER = 'https://as.example.eu';
const now = (): number => Math.floor(Date.now() / 1000);

function reasonOf(run: () => unknown): { code: string; reason: unknown } {
  try {
    run();
  } catch (error) {
    const e = error as { code: string; context?: { reason?: unknown } };
    return { code: e.code, reason: e.context?.reason };
  }
  throw new Error('should throw');
}

const decode = (
  jwt: string,
): { header: Record<string, unknown>; payload: Record<string, unknown> } => {
  const [h, p] = jwt.split('.');
  const read = (s: string | undefined): Record<string, unknown> =>
    JSON.parse(new TextDecoder().decode(base64urlnopad.decode(s ?? ''))) as Record<string, unknown>;
  return { header: read(h), payload: read(p) };
};

describe('parseClientAttestation', () => {
  test('合格: sub / cnf.jwk / exp を返す', () => {
    const jwt = buildClientAttestationJwt(signer.publicKeyJwk);
    const parsed = parseClientAttestation(jwt, now());
    expect(parsed.sub).toBe(CLIENT_ATTESTATION_SUB);
    expect(parsed.jwt).toBe(jwt);
    expect(parsed.cnfJwk).toEqual({ ...signer.publicKeyJwk });
  });

  test.each([
    ['typ が違う', { header: { typ: 'key-attestation+jwt' } }],
    ['typ が無い', { header: { typ: null } }],
    ['alg が none', { header: { alg: 'none' } }],
    ['x5c が無い', { header: { x5c: null } }],
    ['x5c の末尾が自己署名（Trust Anchor を含む）', { header: { x5c: SELF_SIGNED_LAST_X5C } }],
    ['sub が無い', { payload: { sub: null } }],
    ['sub が空', { payload: { sub: '' } }],
    ['cnf が無い', { payload: { cnf: null } }],
    ['cnf.jwk が無い', { payload: { cnf: {} } }],
    ['exp が無い', { payload: { exp: null } }],
    ['exp が非数値', { payload: { exp: 'soon' } }],
  ])('構造不正（%s）は 8010 invalid_client_attestation', (_label, parts) => {
    const jwt = buildClientAttestationJwt(signer.publicKeyJwk, parts);
    expect(reasonOf(() => parseClientAttestation(jwt, now()))).toEqual({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      reason: 'invalid_client_attestation',
    });
  });

  test.each([
    ['非文字列', undefined],
    ['空文字', ''],
    ['3 セグメントでない', 'a.b'],
    ['JSON でない', 'a.b.c'],
  ])('JWT として読めない（%s）は 8010 invalid_client_attestation', (_label, jwt) => {
    expect(reasonOf(() => parseClientAttestation(jwt, now())).reason).toBe(
      'invalid_client_attestation',
    );
  });

  test('期限切れは 10103 ではなく 8010 client_attestation_expired', () => {
    const jwt = buildClientAttestationJwt(signer.publicKeyJwk, { payload: { exp: now() - 1 } });
    const result = reasonOf(() => parseClientAttestation(jwt, now()));
    expect(result).toEqual({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      reason: 'client_attestation_expired',
    });
    expect(result.code).not.toBe('10103');
  });
});

describe('buildClientAttestationPop', () => {
  const attestation = parseClientAttestation(buildClientAttestationJwt(signer.publicKeyJwk), now());

  test('draft-07 §5.2 の形（typ / iss=sub / aud / jti / iat / challenge?）', () => {
    const pop = buildClientAttestationPop(
      attestation,
      { audience: AS_ISSUER, challenge: 'ch-1' },
      signer,
      1_800_000_000,
    );
    const { header, payload } = decode(pop);
    expect(header.typ).toBe('oauth-client-attestation-pop+jwt');
    expect(header.alg).toBe('ES256');
    expect(payload).toMatchObject({
      iss: CLIENT_ATTESTATION_SUB,
      aud: AS_ISSUER,
      iat: 1_800_000_000,
      challenge: 'ch-1',
    });
    expect(payload.jti).toMatch(/^[0-9a-f-]{36}$/);
  });

  test('challenge が無ければ載せない。jti は呼ぶたびに違う', () => {
    const a = decode(buildClientAttestationPop(attestation, { audience: AS_ISSUER }, signer, 1));
    const b = decode(buildClientAttestationPop(attestation, { audience: AS_ISSUER }, signer, 1));
    expect(Object.hasOwn(a.payload, 'challenge')).toBe(false);
    expect(a.payload.jti).not.toBe(b.payload.jti);
  });

  test('署名鍵が cnf.jwk と違えば 10104 ではなく 8010 client_attestation_key_mismatch', () => {
    const result = reasonOf(() =>
      buildClientAttestationPop(attestation, { audience: AS_ISSUER }, OTHER, now()),
    );
    expect(result).toEqual({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      reason: 'client_attestation_key_mismatch',
    });
    expect(result.code).not.toBe('10104');
  });

  test('audience が空なら拒否する', () => {
    expect(
      reasonOf(() => buildClientAttestationPop(attestation, { audience: '' }, signer, 1)).reason,
    ).toBe('invalid_client_attestation');
  });
});

describe('obtainClientAttestation', () => {
  const jwt = buildClientAttestationJwt(signer.publicKeyJwk);

  test('供給元へ audience だけを渡す（利用者固有の値を渡さない）', async () => {
    const received: unknown[] = [];
    const parsed = await obtainClientAttestation(
      (ctx) => {
        received.push(ctx);
        return jwt;
      },
      AS_ISSUER,
      now(),
    );
    expect(received).toEqual([{ audience: AS_ISSUER }]);
    expect(parsed.sub).toBe(CLIENT_ATTESTATION_SUB);
  });

  test('供給元の例外（非同期を含む）は 8010 client_attestation_unavailable（cause を渡さない）', async () => {
    for (const provider of [
      () => {
        throw new Error('wallet provider down: secret');
      },
      () => Promise.reject(new Error('secret')),
      () => 1 as unknown as string,
    ]) {
      const error = await obtainClientAttestation(provider, AS_ISSUER, now()).catch(
        (e: unknown) => e,
      );
      expect(error).toMatchObject({
        code: ErrorCodes.TOKEN_REQUEST_FAILED,
        context: { reason: 'client_attestation_unavailable' },
      });
      expect((error as { cause?: unknown }).cause).toBeUndefined();
    }
  });
});

describe('clientAttestationHeaderFactory', () => {
  test('呼ぶたびに同じ Attestation と新しい PoP のヘッダを返す', () => {
    const jwt = buildClientAttestationJwt(signer.publicKeyJwk);
    const factory = clientAttestationHeaderFactory(
      parseClientAttestation(jwt, now()),
      AS_ISSUER,
      signer,
    );
    const first = factory();
    const second = factory();
    expect(first[CLIENT_ATTESTATION_HEADER]).toBe(jwt);
    expect(second[CLIENT_ATTESTATION_HEADER]).toBe(jwt);
    expect(first[CLIENT_ATTESTATION_POP_HEADER]).not.toBe(second[CLIENT_ATTESTATION_POP_HEADER]);
  });

  test('署名者の公開鍵が cnf.jwk と違えば、ヘッダ生成関数を作る時点（最初の送信より前）で 8010 client_attestation_key_mismatch', () => {
    const other = createPrivateKeySigner(new Uint8Array(32).fill(5), 'ES256');
    const attestation = parseClientAttestation(
      buildClientAttestationJwt(signer.publicKeyJwk),
      now(),
    );
    expect(
      reasonOf(() => clientAttestationHeaderFactory(attestation, AS_ISSUER, other)).reason,
    ).toBe('client_attestation_key_mismatch');
  });

  test('作成後に期限が切れたら送信前に 8010 client_attestation_expired', () => {
    const jwt = buildClientAttestationJwt(signer.publicKeyJwk, { payload: { exp: now() + 1 } });
    const attestation = parseClientAttestation(jwt, now());
    const factory = clientAttestationHeaderFactory(attestation, AS_ISSUER, signer);
    // 時刻を進める代わりに、期限の過ぎた検査済み値で組む（固定時間の待ちを使わない）。
    const expired = clientAttestationHeaderFactory(
      { ...attestation, exp: now() - 1 },
      AS_ISSUER,
      signer,
    );
    expect(() => factory()).not.toThrow();
    expect(reasonOf(() => expired()).reason).toBe('client_attestation_expired');
  });
});
