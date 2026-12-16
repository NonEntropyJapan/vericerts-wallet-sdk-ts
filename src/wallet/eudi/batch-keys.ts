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

/** 短命鍵のパス。連番は先頭ゼロなしの 10 進（`007` と `7` は同じ鍵に導出されるので、別名を許さない）。 */
const HANDLE_PATTERN = /^m\/9256'\/1'\/(0|[1-9]\d*)'\/0'$/;

/** 連番カウンタの保存形式（先頭ゼロなしの 10 進。空・`0x10`・`1e3` などは壊れた値として拒否する）。 */
const COUNTER_PATTERN = /^(0|[1-9]\d*)$/;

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
    try {
      return { handle, signer: await this.signerOf(handle) };
    } catch (error) {
      // 導出済みで署名器を作れなかった鍵がレジストリに残らないようにする（連番は戻さない）。
      this.keymanager.discardKeyAtPath(handle);
      throw error;
    }
  }

  resolve(handle: string): Promise<CredentialSigner> {
    return this.signerOf(handle);
  }

  /**
   * メモリ上の鍵を消去する（seed は要らず、冪等）。**消去だけで、seed を持つ者は同じパスから再導出できる**。
   * 連番は戻さないので、このパスに別の VC が束縛されることはない。
   */
  destroy(handle: string): Promise<void> {
    this.keymanager.discardKeyAtPath(this.assertHandle(handle));
    return Promise.resolve();
  }

  /** 連番を 1 つ進めて保存し、そのパスを返す。 */
  private async nextHandle(): Promise<string> {
    const stored = await this.storage.get(COUNTER_KEY);
    const text = stored === null ? '0' : new TextDecoder().decode(stored);
    // `Number('')` は 0、`Number('0x10')` は 16 になり、連番が戻る / 飛ぶ。形を先に確かめる（連番の再利用は鍵の再利用）。
    const next = COUNTER_PATTERN.test(text) ? Number(text) : Number.NaN;
    if (!Number.isSafeInteger(next) || next >= MAX_COUNTER) {
      throw new VericertsError(ErrorCodes.STORAGE_RECORD_CORRUPTED);
    }
    await this.storage.set(COUNTER_KEY, new TextEncoder().encode(String(next + 1)));
    return `m/9256'/1'/${next}'/0'`;
  }

  private assertHandle(handle: string): string {
    const index = HANDLE_PATTERN.exec(handle)?.[1];
    if (index === undefined || Number(index) >= MAX_COUNTER) {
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
