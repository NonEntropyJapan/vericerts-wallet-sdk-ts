/**
 * `Wallet.issueCredential(vc, keyID, { vcdm2: true })`（VCDM 2.0 の VC-JWT）の発行と検証の往復を固定する。
 *
 * did:key の自己発行・自己検証（実署名・ネット非依存）で、`typ: vc+jwt` / `vc` で包まない / `validFrom` の形を
 * `Wallet.verifyCredential` と `verifyCredentialStrict` が通すこと、`vcdm2` を指定しない発行は従来の形のままで
 * あること、2.0 の形に合わない入力は 3002 で止まることを確かめる。
 */

import { describe, expect, it } from 'bun:test';
import type {
  VerifiableCredential,
  VerifiableCredentialV2,
} from '../../../internal/credential/index.js';
import { ErrorCodes } from '../../../internal/errors.js';
import { ethereumPath } from '../../../internal/keymanager/hd.js';
import { MemoryStorage } from '../../../storage/storage.js';
import { createWallet } from '../../factory.js';

const TEST_MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const IAT = 1_767_225_000;

async function setupIssuer() {
  const wallet = await createWallet({ storage: new MemoryStorage() });
  await wallet.importMnemonic(TEST_MNEMONIC);
  const keyPair = await wallet.deriveKey(ethereumPath(0, 0));
  const document = await wallet.createDID('key', { keyID: keyPair.id });
  return { wallet, keyID: keyPair.id, did: document.id };
}

const part = (jwt: string, index: 0 | 1): Record<string, unknown> =>
  JSON.parse(Buffer.from(jwt.split('.')[index] ?? '', 'base64url').toString('utf8'));

describe('Wallet.issueCredential の vcdm2 オプション', () => {
  it('vcdm2: true で vc+jwt を発行し、verifyCredential / verifyCredentialStrict が通す', async () => {
    const { wallet, keyID, did } = await setupIssuer();
    const vc: VerifiableCredentialV2 = {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiableCredential'],
      issuer: did,
      credentialSubject: { id: did, name: 'Alice' },
      validFrom: '2025-12-31T23:43:20Z',
    };

    const jwt = await wallet.issueCredential(vc, keyID, { vcdm2: true, nowSeconds: IAT });

    expect(part(jwt, 0).typ).toBe('vc+jwt');
    const payload = part(jwt, 1);
    expect(Object.hasOwn(payload, 'vc')).toBe(false);
    expect(payload.validFrom).toBe('2025-12-31T23:43:20Z');
    expect(Object.hasOwn(payload, 'issuanceDate')).toBe(false);
    const options = { nowSeconds: IAT };
    expect((await wallet.verifyCredentialStrict(jwt, options)).payload.iss).toBe(did);
    expect((await wallet.verifyCredential(jwt, options)).valid).toBe(true);
  });

  it('vcdm2 を指定しない発行は従来の形（typ: JWT・vc で包む・issuanceDate）のまま', async () => {
    const { wallet, keyID, did } = await setupIssuer();
    const vc: VerifiableCredential = {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiableCredential'],
      issuer: did,
      credentialSubject: { id: did },
      issuanceDate: '2025-12-31T23:43:20Z',
    };

    for (const opts of [undefined, {}, { nowSeconds: IAT }]) {
      const jwt = await wallet.issueCredential(vc, keyID, opts);
      expect(part(jwt, 0).typ).toBe('JWT');
      expect((part(jwt, 1).vc as VerifiableCredential).issuanceDate).toBe('2025-12-31T23:43:20Z');
    }
  });

  it('vcdm2: true で 1.1 の日付名（issuanceDate）の本体は 3002', async () => {
    const { wallet, keyID, did } = await setupIssuer();
    const vc = {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiableCredential'],
      issuer: did,
      credentialSubject: { id: did },
      issuanceDate: '2025-12-31T23:43:20Z',
    } as unknown as VerifiableCredentialV2;

    await expect(wallet.issueCredential(vc, keyID, { vcdm2: true })).rejects.toMatchObject({
      code: ErrorCodes.VC_SCHEMA_INVALID,
    });
  });
});
