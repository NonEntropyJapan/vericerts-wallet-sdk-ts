/**
 * `IssuerModule.issueVC` の `vcdm2: true`（VCDM 2.0 の形）の回帰テスト（実鍵・モック禁止）。
 *
 * - 返る VC は `validFrom` / `validUntil` を持ち、`issuanceDate` / `expirationDate` を持たない。
 *   `issueCredentialV2` でそのまま `vc+jwt` に署名でき、`verifyCredential` が通す。
 * - 指定しない場合の出力は従来と同じ（`issuanceDate` / `expirationDate`）。
 * - 日付オプションの名前が形と合わない入力は、Status List のインデックスを確保する前に 3002。
 */

import { beforeEach, describe, expect, it } from 'bun:test';
import { issueCredentialV2 } from '../../../credential/vc/issue-v2.js';
import { createPrivateKeySigner } from '../../../credential/vc/signer.js';
import { verifyCredential } from '../../../credential/vc/verify.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import type { PublicKeyJwk } from '../../../identity/did.js';
import { getP256PublicKey } from '../../../keymanager/signer.js';
import { IssuerModule } from '../../module/issuer-module.js';
import { createStatusList, type StatusListManager } from '../../token-status-list.js';
import { ZERO_RANDOM } from '../fixed-random.js';

const ISSUER = 'did:key:z6MkIssuerV2';
const HOLDER = 'did:key:z6MkHolderV2';
const KEY = new Uint8Array(32).fill(61);
const SIGNER = createPrivateKeySigner(KEY, 'ES256');
const pub = getP256PublicKey(KEY, false);
const JWK: PublicKeyJwk = {
  kty: 'EC',
  crv: 'P-256',
  x: Buffer.from(pub.subarray(1, 33)).toString('base64url'),
  y: Buffer.from(pub.subarray(33, 65)).toString('base64url'),
};
const NOW = new Date('2026-08-28T00:00:00.000Z');
const NOW_SECONDS = Math.floor(NOW.getTime() / 1000);

describe('IssuerModule.issueVC の vcdm2', () => {
  let revocation: StatusListManager;
  let issuer: IssuerModule;

  beforeEach(() => {
    revocation = createStatusList({
      randomBytes: ZERO_RANDOM,
      uri: 'https://issuer.example/status/revocation',
      issuer: ISSUER,
      size: 64,
      purpose: 'revocation',
    });
    issuer = new IssuerModule({
      issuer: ISSUER,
      signer: SIGNER,
      statusLists: { revocation },
      now: () => NOW,
    });
  });

  it('validFrom / validUntil の VC を返し、issueCredentialV2 で署名して verifyCredential が通る', async () => {
    const vc = await issuer.issueVC(
      HOLDER,
      { name: 'Alice' },
      {
        vcdm2: true,
        types: ['IdentityCredential'],
        validUntil: '2027-08-28T00:00:00Z',
        credentialSchema: 'https://issuer.example/schema.json',
        credentialStatus: false,
      },
    );

    expect(vc.validFrom).toBe(NOW.toISOString());
    expect(vc.validUntil).toBe('2027-08-28T00:00:00Z');
    expect(Object.hasOwn(vc, 'issuanceDate')).toBe(false);
    expect(Object.hasOwn(vc, 'expirationDate')).toBe(false);
    expect(vc.credentialSchema).toEqual({
      id: 'https://issuer.example/schema.json',
      type: 'JsonSchema',
    });

    const jwt = issueCredentialV2(vc, SIGNER, { nowSeconds: NOW_SECONDS });
    const verified = verifyCredential(jwt, { key: { publicKeyJwk: JWK }, nowSeconds: NOW_SECONDS });
    expect(verified.header.typ).toBe('vc+jwt');
    expect(verified.payload.jti).toBe(vc.id);
    expect(Object.hasOwn(verified.payload, 'vc')).toBe(false);
  });

  it('validFrom を指定でき、Token Status List の status も確保される', async () => {
    const vc = await issuer.issueVC(
      HOLDER,
      { name: 'Alice' },
      { vcdm2: true, validFrom: '2026-09-01T00:00:00Z' },
    );

    expect(vc.validFrom).toBe('2026-09-01T00:00:00Z');
    expect(vc.status).toBeDefined();
    expect(revocation.remaining).toBe(63);
  });

  it('vcdm2 を指定しない発行は従来の形（issuanceDate / expirationDate）のまま', async () => {
    const vc = await issuer.issueVC(
      HOLDER,
      { name: 'Alice' },
      { expirationDate: '2027-08-28T00:00:00Z', credentialStatus: false },
    );

    expect(vc.issuanceDate).toBe(NOW.toISOString());
    expect(vc.expirationDate).toBe('2027-08-28T00:00:00Z');
    for (const member of ['validFrom', 'validUntil', 'vcdm2']) {
      expect(Object.hasOwn(vc, member)).toBe(false);
    }
  });

  const mismatched: [string, Record<string, unknown>][] = [
    ['vcdm2 に issuanceDate', { vcdm2: true, issuanceDate: '2026-01-01T00:00:00Z' }],
    ['vcdm2 に expirationDate', { vcdm2: true, expirationDate: '2027-01-01T00:00:00Z' }],
    ['vcdm2 なしに validFrom', { validFrom: '2026-01-01T00:00:00Z' }],
    ['vcdm2 なしに validUntil', { validUntil: '2027-01-01T00:00:00Z' }],
  ];
  for (const [label, opts] of mismatched) {
    it(`${label}を渡すと 3002 で、Status List の残容量を消費しない`, async () => {
      const remaining = revocation.remaining;

      await expect(issuer.issueVC(HOLDER, { name: 'A' }, opts)).rejects.toThrow(
        new VericertsError(ErrorCodes.VC_SCHEMA_INVALID),
      );
      expect(revocation.remaining).toBe(remaining);
    });
  }
});
