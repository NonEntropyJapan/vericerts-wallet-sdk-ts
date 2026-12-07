/**
 * `issueFlatCredentialAsync`（VC 2.0 の flat 形 `vc+jwt` の発行）の envelope 組み立てと fail-closed を固定する
 * （実鍵・モック禁止）。出力は `verifyCredential` が通すこと、必須欄の欠落は署名前に 3002 で拒否すること。
 */

import { describe, expect, it } from 'bun:test';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import type { PublicKeyJwk } from '../../../identity/did.js';
import { getP256PublicKey } from '../../../keymanager/signer.js';
import { type FlatVerifiableCredential, issueFlatCredentialAsync } from '../issue.js';
import { createPrivateKeySigner } from '../signer.js';
import { verifyCredential } from '../verify.js';

const KEY = new Uint8Array(32).fill(7);
const IAT = 1_767_225_000;
const pub = getP256PublicKey(KEY, false);
const JWK: PublicKeyJwk = {
  kty: 'EC',
  crv: 'P-256',
  x: Buffer.from(pub.subarray(1, 33)).toString('base64url'),
  y: Buffer.from(pub.subarray(33, 65)).toString('base64url'),
};
const signer = createPrivateKeySigner(KEY, 'ES256');

const vc = (overrides: Partial<FlatVerifiableCredential> = {}): FlatVerifiableCredential => ({
  '@context': ['https://www.w3.org/ns/credentials/v2'],
  type: ['VerifiableCredential'],
  issuer: 'did:example:issuer',
  validFrom: '2025-12-31T23:43:20Z',
  credentialSubject: { id: 'did:example:subject' },
  ...overrides,
});

const payloadOf = (jwt: string): Record<string, unknown> =>
  JSON.parse(Buffer.from(jwt.split('.')[1] ?? '', 'base64url').toString('utf8'));

describe('issueFlatCredentialAsync', () => {
  it('envelope は本体とそろい、verifyCredential が通す（id / validUntil あり）', async () => {
    const jwt = await issueFlatCredentialAsync(
      vc({ id: 'urn:uuid:1', validUntil: '2027-01-01T00:00:00.900Z' }),
      signer,
      { nowSeconds: IAT },
    );
    const payload = payloadOf(jwt);

    expect(payload).toMatchObject({
      iss: 'did:example:issuer',
      sub: 'did:example:subject',
      jti: 'urn:uuid:1',
      id: 'urn:uuid:1',
      nbf: Math.floor(Date.parse('2025-12-31T23:43:20Z') / 1000),
      exp: Math.floor(Date.parse('2027-01-01T00:00:00Z') / 1000),
      iat: IAT,
    });
    expect(() =>
      verifyCredential(jwt, { key: { publicKeyJwk: JWK }, nowSeconds: IAT }),
    ).not.toThrow();
  });

  it('id / validUntil / subject.id が無ければ jti / exp / sub を付けない', async () => {
    const jwt = await issueFlatCredentialAsync(vc({ credentialSubject: { name: 'x' } }), signer, {
      nowSeconds: IAT,
    });
    const payload = payloadOf(jwt);

    for (const claim of ['jti', 'id', 'exp', 'validUntil', 'sub']) {
      expect(Object.hasOwn(payload, claim)).toBe(false);
    }
    expect(() =>
      verifyCredential(jwt, { key: { publicKeyJwk: JWK }, nowSeconds: IAT }),
    ).not.toThrow();
  });

  it('必須欄の欠落・型不正と不正な nowSeconds は署名前に 3002', async () => {
    const bad: [Partial<Record<keyof FlatVerifiableCredential, unknown>>, number?][] = [
      [{ issuer: undefined }],
      [{ validFrom: undefined }],
      [{ credentialSubject: undefined }],
      [{ credentialSubject: null }],
      [{ credentialSubject: [] }],
      [{ issuer: '' }],
      [{ '@context': 'https://www.w3.org/ns/credentials/v2' }],
      [{ type: undefined }],
      [{}, -1],
    ];
    for (const [overrides, nowSeconds] of bad) {
      const input = { ...vc(), ...overrides } as FlatVerifiableCredential;
      const error = await issueFlatCredentialAsync(input, signer, { nowSeconds }).catch(
        (e: unknown) => e,
      );
      expect(error).toEqual(new VericertsError(ErrorCodes.VC_SCHEMA_INVALID));
    }
  });
});
