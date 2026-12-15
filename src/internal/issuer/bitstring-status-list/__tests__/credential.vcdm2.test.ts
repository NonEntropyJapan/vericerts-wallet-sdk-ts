/**
 * `issueCredentialV2` と Bitstring Status List の結線を固定する（実鍵・モック禁止）。
 *
 * - `credentialStatus`（`BitstringStatusListEntry`）付きで発行した VC から、`resolveBitstringStatus` で
 *   ステータスを引ける。ビットが立っていれば失効。
 * - `signBitstringStatusListCredential` は `issueCredentialV2Async` を使うようになったが、出力
 *   （header・payload のメンバ順と値）は変わらない。変更前の実装が出した JWT の payload と一致させている。
 */

import { describe, expect, it } from 'bun:test';
import { issueCredentialV2 } from '../../../credential/vc/issue-v2.js';
import { createPrivateKeySigner } from '../../../credential/vc/signer.js';
import { verifyCredential } from '../../../credential/vc/verify.js';
import type { PublicKeyJwk } from '../../../identity/did.js';
import { getP256PublicKey } from '../../../keymanager/signer.js';
import {
  BitstringStatusList,
  createBitstringStatusListEntry,
  resolveBitstringStatus,
  signBitstringStatusListCredential,
} from '../index.js';

const LIST_URL = 'https://issuer.example/status/1';
const ISSUER = 'did:web:issuer.example';
const IAT = 1_767_224_600;
const NOW = IAT + 100;

const KEY = new Uint8Array(32).fill(9);
const SIGNER = createPrivateKeySigner(KEY, 'ES256');
const pub = getP256PublicKey(KEY, false);
const JWK: PublicKeyJwk = {
  kty: 'EC',
  crv: 'P-256',
  x: Buffer.from(pub.subarray(1, 33)).toString('base64url'),
  y: Buffer.from(pub.subarray(33, 65)).toString('base64url'),
};
const verifyOpts = { key: { publicKeyJwk: JWK }, nowSeconds: NOW };

const decode = (jwt: string, index: 0 | 1): Record<string, unknown> =>
  JSON.parse(Buffer.from(jwt.split('.')[index] ?? '', 'base64url').toString('utf8'));

describe('issueCredentialV2 × Bitstring Status List', () => {
  it('credentialStatus 付きで発行した VC のステータスを resolveBitstringStatus で引ける（ビットが立っていれば失効）', async () => {
    const list = BitstringStatusList.create('revocation', 1, 131_072);
    list.set(5, 1);
    const listJwt = await signBitstringStatusListCredential(list, SIGNER, {
      id: LIST_URL,
      issuer: ISSUER,
      issuanceSeconds: IAT,
    });
    const resolve = async (index: number) => {
      const credentialStatus = createBitstringStatusListEntry(list, index, LIST_URL);
      const vcJwt = issueCredentialV2(
        {
          '@context': ['https://www.w3.org/ns/credentials/v2'],
          type: ['VerifiableCredential'],
          issuer: ISSUER,
          validFrom: '2025-12-31T23:43:20Z',
          credentialSubject: { id: 'did:example:holder' },
          credentialStatus,
        },
        SIGNER,
        { nowSeconds: IAT },
      );
      verifyCredential(vcJwt, verifyOpts);
      // 発行した VC の payload に残った credentialStatus を、そのままリゾルバへ渡す。
      return resolveBitstringStatus(decode(vcJwt, 1).credentialStatus, {
        fetchCredential: async () => listJwt,
        verify: verifyOpts,
      });
    };

    expect(await resolve(6)).toEqual({ valid: true, purpose: 'revocation', value: 0 });
    expect(await resolve(5)).toEqual({ valid: false, purpose: 'revocation', value: 1 });
  });
});

describe('signBitstringStatusListCredential の出力', () => {
  const list = BitstringStatusList.create('revocation', 1, 131_072);
  list.set(5, 1);
  const base = { id: LIST_URL, issuer: ISSUER, issuanceSeconds: IAT };

  it('ttlSeconds / statusListTtlMs あり: 変更前と同じ header と payload（メンバ順・値）', async () => {
    const jwt = await signBitstringStatusListCredential(list, SIGNER, {
      ...base,
      ttlSeconds: 31_536_000,
      statusListTtlMs: 300_000,
    });
    const payload = decode(jwt, 1);

    expect(decode(jwt, 0)).toEqual({ alg: 'ES256', typ: 'vc+jwt' });
    expect(Object.keys(payload)).toEqual([
      'iss',
      'nbf',
      'iat',
      '@context',
      'type',
      'issuer',
      'validFrom',
      'credentialSubject',
      'sub',
      'validUntil',
      'exp',
      'id',
      'jti',
    ]);
    expect(payload).toMatchObject({
      iss: ISSUER,
      nbf: IAT,
      iat: IAT,
      validFrom: '2025-12-31T23:43:20Z',
      validUntil: '2026-12-31T23:43:20Z',
      exp: 1_798_760_600,
      sub: `${LIST_URL}#list`,
      id: LIST_URL,
      jti: LIST_URL,
    });
    expect(Object.keys(payload.credentialSubject as object)).toEqual([
      'id',
      'type',
      'statusPurpose',
      'encodedList',
      'ttl',
    ]);
  });

  it('ttl 指定なし: validUntil / exp / ttl を持たない', async () => {
    const payload = decode(await signBitstringStatusListCredential(list, SIGNER, base), 1);

    expect(Object.keys(payload)).toEqual([
      'iss',
      'nbf',
      'iat',
      '@context',
      'type',
      'issuer',
      'validFrom',
      'credentialSubject',
      'sub',
      'id',
      'jti',
    ]);
    expect(Object.keys(payload.credentialSubject as object)).not.toContain('ttl');
  });
});
