/**
 * Status List のスロット割当（予測不能な index の払い出し）。
 *
 * HAIP 1.0 §6.1 は、同じ Status List URI を参照する Credential 間でも、各 Credential が固有で**予測不能な**
 * status list index を持つことを MUST とする（Token Status List draft-14 §13.2 / §12.5。連番だと発行順・件数が
 * 漏れ、リンク可能性と失効状態の推測を許す）。本クラスは**未割当スロットからの一様乱数**で index を選び、
 * 重複割当を防ぐために割当済みスロットの集合をビット列（`StatusBitstring` の bits=1 と同じ配置: idx の
 * 下位ビットが各バイトの LSB 側）で持つ。解放（再利用）は行わない。
 *
 * ## 一様性
 *
 * 残り `r` 個の未割当スロットから `k`（0 <= k < r）を選び、k 番目の未割当スロットを返す。`k` は
 * 必要バイト数の乱数を読み、`256^n` を `r` の倍数に切り詰めた上限以上の値を捨てて引き直す**棄却サンプリング**で
 * 決める（単純な剰余は小さい `k` が出やすい）。乱数源は `crypto.getRandomValues`（CSPRNG）で、テストは
 * `randomBytes` を注入して決定的にする（`did-ebsi.ts` の `randomBytes` と同じ流儀）。
 *
 * セキュリティ上の注意: 例外メッセージや `context` に index・割当状況を含めない。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';

/** 乱数源。指定バイト数の乱数を返す（本番は `crypto.getRandomValues`）。 */
export type RandomBytes = (length: number) => Uint8Array;

/** 既定の乱数源（CSPRNG）。 */
export const csprngRandomBytes: RandomBytes = (length) =>
  crypto.getRandomValues(new Uint8Array(length));

/** 乱数 1 値に使うバイト数の上限（`256^4` は倍数計算が安全整数に収まる）。 */
const MAX_RANDOM_BYTES = 4;

/**
 * 扱える容量の上限（`256^MAX_RANDOM_BYTES`）。これを超えると 1 値の乱数で `[0, remaining)` を覆えず、
 * 棄却サンプリングの `limit` が 0 になって止まらなくなるため、割当器の生成時に拒否する。実運用の
 * Status List（展開後 8 MiB 上限 = 約 6,700 万エントリ）より桁違いに大きい。
 */
export const MAX_SLOT_CAPACITY = 256 ** MAX_RANDOM_BYTES;

/** 棄却サンプリングの反復上限。1 回の棄却確率は 1/2 未満なので、正常な乱数源で届くことはない。 */
const MAX_DRAW_ATTEMPTS = 64;

/** 1 バイト中の立っているビット数。 */
function popcount(byte: number): number {
  let n = byte;
  let count = 0;
  while (n !== 0) {
    count += n & 1;
    n >>= 1;
  }
  return count;
}

/** `value`（0 以上）を表すのに要るバイト数（最小 1）。 */
function byteLength(value: number): number {
  let bytes = 1;
  for (let rest = Math.floor(value / 256); rest > 0; rest = Math.floor(rest / 256)) {
    bytes += 1;
  }
  return bytes;
}

/**
 * idx（0 以上 {@link MAX_SLOT_CAPACITY} 未満の整数）が属するバイトの添字と、バイト内のビット位置。
 * `idx >> 3` は int32 演算で 2^31 以上の idx が負になるため、除算と剰余で求める。
 */
export function byteIndexOf(idx: number): number {
  return Math.floor(idx / 8);
}

export function bitIndexOf(idx: number): number {
  return idx % 8;
}

/** 容量が正の整数で {@link MAX_SLOT_CAPACITY} 以下であること（違反は 3002）。 */
export function assertCapacity(size: number): void {
  if (!Number.isInteger(size) || size <= 0 || size > MAX_SLOT_CAPACITY) {
    throw new VericertsError(ErrorCodes.VC_SCHEMA_INVALID);
  }
}

function invalidRandomSource(): VericertsError {
  return new VericertsError(ErrorCodes.VC_SCHEMA_INVALID, {
    context: { reason: 'invalid_random_source' },
  });
}

/** 乱数源から `length` バイトを取る。取れない・長さが違う場合は fail-closed（フォールバックしない）。 */
function readRandom(randomBytes: RandomBytes, length: number): Uint8Array {
  let bytes: Uint8Array;
  try {
    bytes = randomBytes(length);
  } catch {
    throw invalidRandomSource();
  }
  if (!(bytes instanceof Uint8Array) || bytes.length !== length) {
    throw invalidRandomSource();
  }
  return bytes;
}

/** 割当済みスロットの集合と、未割当スロットからの一様な払い出し。 */
export class SlotAllocator {
  private count: number;

  private constructor(
    private readonly capacity: number,
    private readonly bytes: Uint8Array,
    count: number,
  ) {
    this.count = count;
  }

  /** 全スロットが未割当の状態。 @throws 容量が不正・上限超過（3002）。 */
  static empty(size: number): SlotAllocator {
    assertCapacity(size);
    return new SlotAllocator(size, new Uint8Array(Math.ceil(size / 8)), 0);
  }

  /** 先頭 `count` 個（idx 0 〜 count-1）が割当済みの状態（旧形式 snapshot の復元）。 @throws 容量が不正・上限超過（3002）。 */
  static prefix(size: number, count: number): SlotAllocator {
    const allocator = SlotAllocator.empty(size);
    for (let idx = 0; idx < count; idx++) {
      allocator.mark(idx);
    }
    return allocator;
  }

  /**
   * `toBytes` の出力から復元する。
   *
   * @throws 容量が不正（正の整数でない・{@link MAX_SLOT_CAPACITY} 超）、長さが `ceil(size / 8)` と合わない、
   *         または容量を超える位置のビットが立っている場合
   *         （VericertsError、code `3002`）。
   */
  static fromBytes(bytes: Uint8Array, size: number): SlotAllocator {
    assertCapacity(size);
    const length = Math.ceil(size / 8);
    if (bytes.length !== length) {
      throw new VericertsError(ErrorCodes.VC_SCHEMA_INVALID);
    }
    const tail = size % 8;
    if (tail !== 0 && ((bytes[length - 1] as number) & (0xff << tail) & 0xff) !== 0) {
      throw new VericertsError(ErrorCodes.VC_SCHEMA_INVALID);
    }
    const copy = Uint8Array.from(bytes);
    return new SlotAllocator(
      size,
      copy,
      copy.reduce((sum, byte) => sum + popcount(byte), 0),
    );
  }

  /** 割当済みの件数。 */
  get allocatedCount(): number {
    return this.count;
  }

  /** 未割当の件数。 */
  get remaining(): number {
    return this.capacity - this.count;
  }

  /** `idx` が割当済みか（範囲外・非整数は false）。 */
  isAllocated(idx: number): boolean {
    if (!Number.isInteger(idx) || idx < 0 || idx >= this.capacity) {
      return false;
    }
    return (((this.bytes[byteIndexOf(idx)] as number) >> bitIndexOf(idx)) & 1) === 1;
  }

  /** 割当済みビット列（`StatusBitstring` bits=1 と同じ配置）の複製。 */
  toBytes(): Uint8Array {
    return Uint8Array.from(this.bytes);
  }

  /**
   * 未割当スロットから一様に 1 つ選んで割当済みにし、その idx を返す。
   *
   * @param randomBytes 乱数源（既定は CSPRNG）。
   * @throws 未割当スロットが無い場合（VericertsError、code `3007`）、乱数源が不正な場合（code `3002`、
   *         `context.reason: "invalid_random_source"`）。
   */
  allocate(randomBytes: RandomBytes = csprngRandomBytes): number {
    const remaining = this.remaining;
    if (remaining <= 0) {
      throw new VericertsError(ErrorCodes.STATUS_LIST_INDEX_EXHAUSTED);
    }
    const idx = this.nthFree(this.drawBelow(remaining, randomBytes));
    this.mark(idx);
    return idx;
  }

  /** `[0, bound)` の一様な整数（棄却サンプリング）。 */
  private drawBelow(bound: number, randomBytes: RandomBytes): number {
    const length = Math.min(byteLength(bound - 1), MAX_RANDOM_BYTES);
    const range = 256 ** length;
    // `range` 以下で `bound` の最大の倍数。これ以上の値は剰余に偏りが出るので捨てる。
    const limit = Math.floor(range / bound) * bound;
    for (let attempt = 0; attempt < MAX_DRAW_ATTEMPTS; attempt++) {
      let value = 0;
      for (const byte of readRandom(randomBytes, length)) {
        value = value * 256 + byte;
      }
      if (value < limit) {
        return value % bound;
      }
    }
    // 常に `limit` 以上を返す乱数源（定数など）では止まらないので、fail-closed にする。
    throw invalidRandomSource();
  }

  /** k 番目（0 始まり）の未割当スロットの idx。 */
  private nthFree(k: number): number {
    let skip = k;
    for (let byteIndex = 0; byteIndex < this.bytes.length; byteIndex++) {
      const base = byteIndex * 8;
      const inByte = Math.min(8, this.capacity - base);
      const used = (this.bytes[byteIndex] as number) & (2 ** inByte - 1);
      const free = inByte - popcount(used);
      if (skip >= free) {
        skip -= free;
        continue;
      }
      for (let bit = 0; bit < inByte; bit++) {
        if (((used >> bit) & 1) === 0) {
          if (skip === 0) {
            return base + bit;
          }
          skip -= 1;
        }
      }
    }
    // 呼び出し側が `k < remaining` を保証する。到達しない。
    throw new VericertsError(ErrorCodes.STATUS_LIST_INDEX_EXHAUSTED);
  }

  private mark(idx: number): void {
    this.bytes[byteIndexOf(idx)] =
      (this.bytes[byteIndexOf(idx)] as number) | (1 << bitIndexOf(idx));
    this.count += 1;
  }
}
