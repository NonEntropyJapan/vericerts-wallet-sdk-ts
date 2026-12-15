/**
 * KeyManager.discardKeyAtPath（Batch の短命鍵の破棄）の振る舞い検証。
 *
 * 破棄した鍵の秘密鍵がゼロ埋めされ、署名器が失効（1004）し、他の鍵には影響しないこと。
 */

import { describe, expect, it, setDefaultTimeout } from 'bun:test';
import { p256DidPath } from '../derivation/slip10.js';
import { KeyManager } from '../keymanager.js';
import { KDF_TIMEOUT_MS } from './kdf-policy/kdf-timeout.js';

setDefaultTimeout(KDF_TIMEOUT_MS);

const TEST_MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

describe('KeyManager.discardKeyAtPath', () => {
  it('対象の秘密鍵を消去して署名器を失効させ、他の鍵は使える。冪等で、seed が無くても動く', async () => {
    const km = new KeyManager();
    await km.importMnemonic(TEST_MNEMONIC);
    const target = await km.deriveP256Key(p256DidPath(0));
    const other = await km.deriveP256Key(p256DidPath(1));
    const targetSigner = km.getCredentialSigner(target.id);
    const privateKeyRef = target.privateKey;
    expect(privateKeyRef.some((b) => b !== 0)).toBe(true);

    km.discardKeyAtPath(target.derivationPath);
    km.discardKeyAtPath(target.derivationPath);

    expect(Array.from(privateKeyRef).every((b) => b === 0)).toBe(true);
    expect(() => km.getCredentialSigner(target.id)).toThrow(
      expect.objectContaining({ code: '1004' }),
    );
    expect(() => targetSigner.sign(new Uint8Array([1]))).toThrow(
      expect.objectContaining({ code: '1004' }),
    );
    expect(km.getCredentialSigner(other.id).sign(new Uint8Array([1])).length).toBe(64);
  });

  it('未導出のパス・seed 消去後でも投げない', async () => {
    const km = new KeyManager();
    await km.importMnemonic(TEST_MNEMONIC);
    const key = await km.deriveP256Key(p256DidPath(0));
    km.zeroize();

    expect(() => km.discardKeyAtPath(key.derivationPath)).not.toThrow();
    expect(() => km.discardKeyAtPath(p256DidPath(9))).not.toThrow();
  });
});
