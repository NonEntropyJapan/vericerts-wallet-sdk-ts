/**
 * Token Status List のビットインデックス管理と失効（revoke）/ 一時停止（suspend）運用。
 *
 * IETF draft-ietf-oauth-status-list 準拠。issuer ドメインの責務として、ビットインデックス確保
 * （`allocate` / `allocateEntry`）、状態更新（`setStatus` / `revoke` / `suspend` / `unsuspend`）、
 * VC の `status` 参照生成（`reference`）、Status List Token の発行（`issueToken`。署名は
 * `status-list-token.ts` に委譲）、永続化（`snapshot` / `restore`）を担う。
 *
 * ステータス値（bits=1）: 0 = 有効、1 = 失効（revocation）/ 一時停止（suspension）。
 * **`idx` の二重割当を避ける運用手順は `status-list-types.ts` のモジュール JSDoc を参照**。
 *
 * セキュリティ上の注意:
 * - 例外メッセージや `context` に URL・インデックス・ビット値・JWT を含めない。
 */

import type { StatusReference } from '../credential/sdjwt/sdjwt.js';
import type { AnyCredentialSigner } from '../credential/vc/signer.js';
import { ErrorCodes, VericertsError } from '../errors.js';
import { ownProperty } from '../prototype-safety/own-property.js';
import { restoreSlots } from './allocation/restore-slots.js';
import { csprngRandomBytes, type RandomBytes, SlotAllocator } from './allocation/slot-allocator.js';
import {
  compressBitstring,
  decompressBitstring,
  type StatusBits,
  StatusBitstring,
} from './bitstring.js';
import { type IssueTokenOptions, signStatusListTokenAsync } from './status-list-token.js';
import {
  type AllocatedStatusEntry,
  STATUS_VALUE_SET,
  STATUS_VALUE_VALID,
  type StatusListManagerOptions,
  type StatusListSnapshot,
  type StatusPurpose,
} from './status-list-types.js';

/**
 * 単一の Status List（特定 URI / purpose）を管理し、Status List Token を発行する。
 *
 * 1 つの `StatusListManager` は 1 本のビット列（1 つの `uri`）に対応する。インデックスは
 * `allocate` / `allocateEntry` で**未割当スロットから一様乱数で**確保し（HAIP 1.0 §6.1 の「固有で予測不能な
 * index」。`allocation/slot-allocator.ts`）、`revoke` / `suspend` / `unsuspend` で状態を更新する。
 */
export class StatusListManager {
  /** Status List Token の参照先 URI。 */
  readonly uri: string;
  /** Issuer 識別子。 */
  readonly issuer: string;
  /** このリストの用途。 */
  readonly purpose: StatusPurpose;
  /** 内部ビット列（`restore` でのみ差し替える）。 */
  private bitstring: StatusBitstring;
  /** 割当済みスロットの集合（`restore` で差し替える）。 */
  private slots: SlotAllocator;
  /** index の乱数源（既定は CSPRNG。テストは注入して決定的にする）。 */
  private readonly randomBytes: RandomBytes;

  /**
   * @param opts URI / issuer / 容量 / ビット幅 / 用途。
   * @throws size / bits が不正な場合（VericertsError、code `3002`）、
   *         uri / issuer が空文字の場合（code `3002`）。
   */
  constructor(opts: StatusListManagerOptions) {
    if (opts.uri.length === 0 || opts.issuer.length === 0) {
      throw new VericertsError(ErrorCodes.VC_SCHEMA_INVALID);
    }
    this.uri = opts.uri;
    this.issuer = opts.issuer;
    this.purpose =
      ownProperty<StatusListManagerOptions['purpose']>(opts, 'purpose') ?? 'revocation';
    // 容量の検査はビット列を確保する前に行う（bits の検証は StatusBitstring に委譲）。
    this.slots = SlotAllocator.empty(opts.size);
    this.bitstring = new StatusBitstring(opts.size, ownProperty<StatusBits>(opts, 'bits') ?? 1);
    this.randomBytes = ownProperty<RandomBytes>(opts, 'randomBytes') ?? csprngRandomBytes;
  }

  /** エントリあたりのビット数。 */
  get bits(): StatusBits {
    return this.bitstring.bits;
  }

  /** 収容可能なエントリ数（容量）。 */
  get size(): number {
    return this.bitstring.size;
  }

  /** 割当済みの件数（snapshot の `nextIndex`。index は連番で払い出さないので「次の index」ではない）。 */
  get nextIndex(): number {
    return this.slots.allocatedCount;
  }

  /** 残りの割当可能数（0 なら次の `allocate` は 3007 を投げる）。 */
  get remaining(): number {
    return this.slots.remaining;
  }

  /** `index` が割当済みスロットか（範囲外・非整数は false）。 */
  isAllocated(index: number): boolean {
    return this.slots.isAllocated(index);
  }

  /**
   * 新しいビットインデックスを 1 つ確保する（VC 発行時に呼ぶ）。未割当スロットから一様乱数
   * （既定は CSPRNG）で選ぶので連番にならない（HAIP 1.0 §6.1）。解放済みの再利用は行わない。
   *
   * @returns 確保したインデックス（0 始まり）。
   * @throws 容量を使い切った場合（VericertsError、code `3007` STATUS_LIST_INDEX_EXHAUSTED）。
   */
  allocate(): number {
    return this.slots.allocate(this.randomBytes);
  }

  /**
   * インデックスを確保し、VC へ埋め込む `status` 参照まで組み立てて返す。
   *
   * @returns 確保した `idx` と `status` 参照。
   * @throws 容量を使い切った場合（code `3007`）。
   */
  allocateEntry(): AllocatedStatusEntry {
    const idx = this.allocate();
    return { idx, status: this.reference(idx) };
  }

  /**
   * 指定インデックスのステータス値を設定する（bits > 1 の任意値を書くための低レベルな脱出口）。
   *
   * `revoke` / `suspend` / `unsuspend` の purpose ガードと不可逆性の保証は**適用されない**
   * （`revocation` リストでも 0 を書き戻せる）。用途が明確な場合はそれらのメソッドを使う。
   * @param index `allocate` で確保したインデックス。
   * @param value ステータス値（0 = 有効、bits=1 では 1 = 失効/停止）。
   * @throws index が未割当・容量外 / value が値域外の場合（VericertsError、code `3002`）。
   */
  setStatus(index: number, value: number): void {
    this.writeAllocated(index, value);
  }

  /**
   * 指定インデックスの現在のステータス値を読み取る（容量外は VericertsError、code `3002`）。
   *
   * @param index `allocate` で確保したインデックス。
   */
  getStatus(index: number): number {
    return this.bitstring.get(index);
  }

  /**
   * 指定インデックスの VC を失効させる（`revocation` リスト専用）。
   *
   * 本メソッド経由では失効は不可逆（取り消す API を持たない）。低レベルな `setStatus` はこの
   * ガードを通らないため、不可逆性は API 全体の不変条件ではない。
   * @param index `allocate` で確保したインデックス。
   * @throws purpose が `revocation` でない / index が未割当・容量外の場合（VericertsError、code `3002`）。
   */
  revoke(index: number): void {
    this.assertPurpose('revocation');
    this.writeAllocated(index, STATUS_VALUE_SET);
  }

  /**
   * 指定インデックスの VC を一時停止する（`suspension` リスト専用）。
   *
   * @param index `allocate` で確保したインデックス。
   * @throws purpose が `suspension` でない / index が未割当・容量外の場合（VericertsError、code `3002`）。
   */
  suspend(index: number): void {
    this.assertPurpose('suspension');
    this.writeAllocated(index, STATUS_VALUE_SET);
  }

  /**
   * 指定インデックスの一時停止を解除する（`suspension` リスト専用）。
   *
   * `revocation` リストの失効は取り消せないため本メソッドでは扱えない（低レベルな `setStatus`
   * はこのガードを通らない）。
   * @param index `allocate` で確保したインデックス。
   * @throws purpose が `suspension` でない / index が容量外の場合（VericertsError、code `3002`）。
   */
  unsuspend(index: number): void {
    this.assertPurpose('suspension');
    this.bitstring.set(index, STATUS_VALUE_VALID);
  }

  /**
   * 指定インデックスがステータス設定済み（失効 / 停止。ビット値が 0 以外）かを返す。
   *
   * @param index `allocate` で確保したインデックス。
   * @throws index が容量外の場合（VericertsError、code `3002`）。
   */
  isSet(index: number): boolean {
    return this.bitstring.get(index) !== STATUS_VALUE_VALID;
  }

  /**
   * 指定インデックス向けの VC `status` 参照 `{ status_list: { idx, uri } }` を生成する。
   *
   * @param index `allocate` で確保したインデックス。
   */
  reference(index: number): StatusReference {
    return { status_list: { idx: index, uri: this.uri } };
  }

  /**
   * 現在のビット列から Status List Token（コンパクト JWS / JWT）を生成する。
   *
   * 状態更新（`revoke` 等）のあとに再度呼べば**再署名した最新の Token** が得られる。
   * KMS / HSM 向けの `AsyncCredentialSigner`（`createRemoteSigner`）も受け付ける（同期 signer の出力は従来と同一）。
   *
   * @param signer Issuer の署名鍵（同期 `CredentialSigner` / 非同期 `AsyncCredentialSigner`）。
   * @param opts iat / exp / ttl。
   * @returns コンパクト JWT 文字列（`header.payload.signature`）。
   */
  async issueToken(signer: AnyCredentialSigner, opts: IssueTokenOptions = {}): Promise<string> {
    const lst = await compressBitstring(this.bitstring.toBytes());
    return signStatusListTokenAsync(
      { issuer: this.issuer, uri: this.uri, bits: this.bitstring.bits, lst },
      signer,
      opts,
    );
  }

  /**
   * 永続化用の状態（ビット列 + 割当済みスロットの集合）を書き出す。
   * `allocate` / 状態更新のたびに保存し、再起動時は `restore` で復元する（怠ると `idx` を二重に払い出す）。
   *
   * @returns JSON 直列化可能なスナップショット。
   */
  async snapshot(): Promise<StatusListSnapshot> {
    // 別リクエストの allocate / revoke と交錯して不整合にならないよう、await の前に同期で全て採取する。
    const { allocatedCount: nextIndex } = this.slots;
    const allocatedBytes = this.slots.toBytes();
    const lstBytes = this.bitstring.toBytes();
    return {
      uri: this.uri,
      issuer: this.issuer,
      size: this.bitstring.size,
      bits: this.bitstring.bits,
      purpose: this.purpose,
      nextIndex,
      allocated: await compressBitstring(allocatedBytes),
      lst: await compressBitstring(lstBytes),
    };
  }

  /**
   * `snapshot` で書き出した状態から `StatusListManager` を復元する。
   *
   * 新形式（`allocated` あり）はそのビット列を、旧形式（`nextIndex` のみ）は `nextIndex` 未満を割当済みとして
   * 復元する（`allocation/restore-slots.ts`）。
   * @param snapshot 永続化していたスナップショット。
   * @param opts 復元後の割当に使う乱数源（省略時は CSPRNG。テスト用）。
   * @returns 復元した `StatusListManager`（割当済みスロットとビット列を引き継ぐ）。
   * @throws スナップショットが不整合な場合（VericertsError、code `3002`）。
   */
  static async restore(
    snapshot: StatusListSnapshot,
    opts: { readonly randomBytes?: RandomBytes } = {},
  ): Promise<StatusListManager> {
    const randomBytes = ownProperty<RandomBytes>(opts, 'randomBytes');
    const manager = new StatusListManager({ ...snapshot, ...(randomBytes ? { randomBytes } : {}) });
    const bytes = await decompressBitstring(snapshot.lst);
    // 長さ不整合（size / bits と合わないビット列）は fromBytes が 3002 で弾く。
    const bitstring = StatusBitstring.fromBytes(bytes, snapshot.size, snapshot.bits);
    const slots = await restoreSlots(snapshot, bitstring);
    manager.bitstring = bitstring;
    manager.slots = slots;
    return manager;
  }

  /**
   * 割当済みスロットにだけ書く（未割当への bit は `restore` が 3002 で拒むため、書き込み時にも守る）。
   * 範囲外・非整数は `isAllocated` が false を返すので同じく 3002。
   */
  private writeAllocated(index: number, value: number): void {
    if (!this.slots.isAllocated(index)) {
      throw new VericertsError(ErrorCodes.VC_SCHEMA_INVALID);
    }
    this.bitstring.set(index, value);
  }

  /** このリストの用途が期待どおりかを検証する（用途分離。本検証を通るメソッドにのみ効く）。 */
  private assertPurpose(expected: StatusPurpose): void {
    if (this.purpose !== expected) {
      throw new VericertsError(ErrorCodes.VC_SCHEMA_INVALID);
    }
  }
}

/**
 * 新しい Status List を作成する（`new StatusListManager(...)` の意図が明確な別名。Issuer Service の
 * 「新規 status list を作成する」操作に対応）。
 *
 * @param opts URI / issuer / 容量 / ビット幅 / 用途。
 * @returns 全ビット 0（全て有効）の `StatusListManager`。
 * @throws オプションが不正な場合（VericertsError、code `3002`）。
 */
export function createStatusList(opts: StatusListManagerOptions): StatusListManager {
  return new StatusListManager(opts);
}
