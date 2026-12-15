/**
 * `KeyManager` の HD 導出による短命鍵の既定実装（D2。`createWallet({ batchKeys })` を省略したときに使う）。
 *
 * 鍵は SLIP-0010（P-256、ES256）の全 hardened パス `m/9256'/1'/<連番>'/0'` から導出する。ペルソナ鍵
 * （`p256DidPath` = `m/9256'/0'/<index>'/0'`）とは第 2 階層で分かれ、衝突しない。
 *
 * - **連番は `Storage` に永続化して進め、再利用しない。** 同じパスは同じ鍵を再導出するので、連番を戻すと
 *   別バッチ・別 RP の VC が同じ `cnf` 鍵になり、リンク可能になる（Unlinkability の破壊）。
 * - `handle` はそのパス。`resolve` / `destroy` は形を確かめてから導出する。プールの中身（呼び出し側の保管先が
 *   書き換え得る）が、ペルソナ鍵など任意のパスの鍵を `resolve` させないため。
 * - `signer.kid` は `did:key`（P-256）の検証メソッド id。提示側が VP の `holder` DID を `kid` から導くため。
 */

import { didKeyKid } from '../../internal/credential/did-signing/persona-signer.js';
import type { CredentialSigner } from '../../internal/credential/vc/signer.js';
import { ErrorCodes, VericertsError } from '../../internal/errors.js';
import { createDidKey } from '../../internal/identity/method-key.js';
import type { KeyManager } from '../../internal/keymanager/keymanager.js';
import { KeyLock } from '../../internal/primitives/key-lock.js';
import { ownProperty } from '../../internal/prototype-safety/own-property.js';
import type { Storage } from '../../internal/storage-port.js';
import type { BatchKey, BatchKeyProvider } from './batch-ports.js';

/** 連番カウンタの storage キー。値は次に使う連番（10 進文字列の UTF-8）。 */
const COUNTER_KEY = 'eudi/batch/key-counter';

/** 短命鍵のパス。 */
const HANDLE_PATTERN = /^m\/9256'\/1'\/\d+'\/0'$/;

/** 連番の上限（hardened の添字は 2^31 未満）。 */
const MAX_COUNTER = 2 ** 31;

/** `KeyManager` の HD 導出で短命鍵を供給する既定の {@link BatchKeyProvider}。 */
export class KeyManagerBatchKeys implements BatchKeyProvider {
  private readonly lock = new KeyLock();

  constructor(
    private readonly keymanager: KeyManager,
    private readonly storage: Storage,
  ) {}

  async generate(): Promise<BatchKey> {
    const handle = await this.lock.run(COUNTER_KEY, () => this.nextHandle());
    return { handle, signer: await this.signerOf(handle) };
  }

  resolve(handle: string): Promise<CredentialSigner> {
    return this.signerOf(handle);
  }

  async destroy(handle: string): Promise<void> {
    this.keymanager.discardKey((await this.keymanager.deriveP256Key(this.assertHandle(handle))).id);
  }

  /** 連番を 1 つ進めて保存し、そのパスを返す。 */
  private async nextHandle(): Promise<string> {
    const stored = await this.storage.get(COUNTER_KEY);
    const next = stored === null ? 0 : Number(new TextDecoder().decode(stored));
    if (!Number.isSafeInteger(next) || next < 0 || next >= MAX_COUNTER) {
      throw new VericertsError(ErrorCodes.STORAGE_RECORD_CORRUPTED);
    }
    await this.storage.set(COUNTER_KEY, new TextEncoder().encode(String(next + 1)));
    return `m/9256'/1'/${next}'/0'`;
  }

  private assertHandle(handle: string): string {
    if (!HANDLE_PATTERN.test(handle)) {
      throw new VericertsError(ErrorCodes.DERIVATION_PATH_INVALID);
    }
    return handle;
  }

  private async signerOf(handle: string): Promise<CredentialSigner> {
    const pair = await this.keymanager.deriveP256Key(this.assertHandle(handle));
    const base = this.keymanager.getCredentialSigner(pair.id);
    const did = ownProperty<string>(createDidKey('P-256', pair.publicKey), 'id');
    if (did === undefined) {
      throw new VericertsError(ErrorCodes.INVALID_DID);
    }
    const kid = didKeyKid(did);
    return {
      alg: base.alg,
      publicKeyJwk: base.publicKeyJwk,
      kid,
      sign: (signingInput) => base.sign(signingInput),
    } as CredentialSigner; // `publicKeyJwk` は構造的に同じ形（`CredentialSigningKey` の緩い型を `PublicKeyJwk` へ寄せる）。
  }
}
