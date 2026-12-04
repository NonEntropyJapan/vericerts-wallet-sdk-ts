/**
 * `SlotAllocator`（Status index の予測不能な割当）の単体テスト（HAIP 1.0 §6.1 / #4087）。
 *
 * 検証内容:
 * - 未割当スロットから一様に選ぶ（k 番目の未割当スロットを選ぶ。注入した乱数で決定的）。
 * - 棄却サンプリング: 乱数の上限（剰余バイアスが出る範囲）の値は捨てて引き直す。
 * - 全スロットを使い切れる。使い切った後の割当は `3007`。
 * - 割当済みビット列の符号化は `StatusBitstring`（bits=1）と同じビット配置で、検査は `3002`。
 */

import { describe, expect, it } from 'bun:test';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { bitIndexOf, byteIndexOf, SlotAllocator } from '../../allocation/slot-allocator.js';
import { sequenceRandom, ZERO_RANDOM } from '../fixed-random.js';

function code(run: () => unknown): string | undefined {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    return (error as VericertsError).code;
  }
  return undefined;
}

describe('SlotAllocator.allocate', () => {
  it('k 番目の未割当スロットを選ぶ（固定乱数列で連番にならない）', () => {
    const slots = SlotAllocator.empty(16);
    const random = sequenceRandom([10, 0, 5, 2]);
    expect([0, 1, 2, 3].map(() => slots.allocate(random))).toEqual([10, 0, 6, 3]);
    expect(slots.allocatedCount).toBe(4);
    expect(slots.remaining).toBe(12);
  });

  it('値が剰余バイアスの出る範囲なら捨てて引き直す', () => {
    // 15 スロットは 1 バイトで足りる。256 % 15 = 1 なので 255 は偏りを生むため棄却され、次の 4 が採られる。
    const slots = SlotAllocator.empty(15);
    expect(slots.allocate(sequenceRandom([255, 4]))).toBe(4);
  });

  it('一様性: 各スロットが等確率で選ばれる（全値を 1 度ずつ与えると全スロットを 1 度ずつ選ぶ）', () => {
    const picked = new Set<number>();
    for (let value = 0; value < 8; value++) {
      picked.add(SlotAllocator.empty(8).allocate(sequenceRandom([value])));
    }
    expect([...picked].sort()).toEqual([0, 1, 2, 3, 4, 5, 6, 7]);
  });

  it('全スロットを重複なく使い切り、その後は 3007', () => {
    const size = 37;
    const slots = SlotAllocator.empty(size);
    const seen = new Set<number>();
    for (let i = 0; i < size; i++) {
      const idx = slots.allocate(ZERO_RANDOM);
      expect(seen.has(idx)).toBe(false);
      seen.add(idx);
    }
    expect(seen.size).toBe(size);
    expect(slots.remaining).toBe(0);
    expect(code(() => slots.allocate(ZERO_RANDOM))).toBe(ErrorCodes.STATUS_LIST_INDEX_EXHAUSTED);
    // 枯渇しても状態は壊れない（再度呼んでも 3007 のまま）。
    expect(code(() => slots.allocate(ZERO_RANDOM))).toBe(ErrorCodes.STATUS_LIST_INDEX_EXHAUSTED);
  });

  it('容量 1 のリストは idx 0 だけを払い出して枯渇する', () => {
    const slots = SlotAllocator.empty(1);
    expect(slots.allocate(ZERO_RANDOM)).toBe(0);
    expect(code(() => slots.allocate(ZERO_RANDOM))).toBe(ErrorCodes.STATUS_LIST_INDEX_EXHAUSTED);
  });

  it('枯渇時は乱数源を呼ばない', () => {
    const slots = SlotAllocator.empty(1);
    slots.allocate(ZERO_RANDOM);
    let called = false;
    code(() =>
      slots.allocate((length) => {
        called = true;
        return new Uint8Array(length);
      }),
    );
    expect(called).toBe(false);
  });

  it('乱数源が要求と違う長さを返したら拒否する', () => {
    expect(() => SlotAllocator.empty(8).allocate(() => new Uint8Array(0))).toThrow();
  });

  it('常に棄却域の値を返す乱数源は無限ループせず 3002（invalid_random_source）で拒否する', () => {
    // 15 スロット: 256 % 15 = 1 なので 255 は常に棄却される。
    const slots = SlotAllocator.empty(15);
    let calls = 0;
    try {
      slots.allocate((length) => {
        calls += 1;
        return new Uint8Array(length).fill(255);
      });
    } catch (error) {
      expect((error as VericertsError).code).toBe(ErrorCodes.VC_SCHEMA_INVALID);
      expect((error as VericertsError).context).toEqual({ reason: 'invalid_random_source' });
      expect(calls).toBe(64);
      expect(slots.allocatedCount).toBe(0);
      return;
    }
    throw new Error('expected throw');
  });
});

describe('idx からのバイト添字・ビット位置', () => {
  it('2^31 以上の idx でも負にならない（int32 の `>> 3` を使わない）', () => {
    expect(byteIndexOf(2 ** 31)).toBe(2 ** 28);
    expect(bitIndexOf(2 ** 31)).toBe(0);
    expect(byteIndexOf(2 ** 32 - 1)).toBe(2 ** 29 - 1);
    expect(bitIndexOf(2 ** 32 - 1)).toBe(7);
  });

  it('小さい idx では従来の `>> 3` / `& 7` と一致する', () => {
    for (const idx of [0, 1, 7, 8, 9, 1023, 1024]) {
      expect(byteIndexOf(idx)).toBe(idx >> 3);
      expect(bitIndexOf(idx)).toBe(idx & 7);
    }
  });
});

describe('SlotAllocator の符号化', () => {
  it('toBytes は StatusBitstring（bits=1）と同じビット配置（idx の LSB 先頭）', () => {
    const slots = SlotAllocator.empty(16);
    slots.allocate(sequenceRandom([10])); // idx 10
    slots.allocate(sequenceRandom([0])); // idx 0
    expect([...slots.toBytes()]).toEqual([0b0000_0001, 0b0000_0100]);
    expect(slots.isAllocated(10)).toBe(true);
    expect(slots.isAllocated(0)).toBe(true);
    expect(slots.isAllocated(1)).toBe(false);
  });

  it('prefix は先頭 count 個を割当済みにする（旧形式の復元）', () => {
    const slots = SlotAllocator.prefix(10, 9);
    expect(slots.allocatedCount).toBe(9);
    expect(slots.isAllocated(8)).toBe(true);
    expect(slots.isAllocated(9)).toBe(false);
    expect(slots.remaining).toBe(1);
    expect(slots.allocate(ZERO_RANDOM)).toBe(9);
  });

  it('fromBytes は toBytes の往復で同じ状態を復元する', () => {
    const slots = SlotAllocator.empty(21);
    for (let i = 0; i < 9; i++) {
      slots.allocate(ZERO_RANDOM);
    }
    const restored = SlotAllocator.fromBytes(slots.toBytes(), 21);
    expect(restored.allocatedCount).toBe(9);
    expect([...restored.toBytes()]).toEqual([...slots.toBytes()]);
  });

  it('toBytes は内部状態の複製（書き換えても割当に影響しない）', () => {
    const slots = SlotAllocator.empty(8);
    slots.toBytes().fill(0xff);
    expect(slots.allocatedCount).toBe(0);
    expect(slots.isAllocated(0)).toBe(false);
  });

  it('fromBytes は長さ不一致を 3002 で拒否する', () => {
    expect(code(() => SlotAllocator.fromBytes(new Uint8Array(1), 9))).toBe(
      ErrorCodes.VC_SCHEMA_INVALID,
    );
    expect(code(() => SlotAllocator.fromBytes(new Uint8Array(3), 9))).toBe(
      ErrorCodes.VC_SCHEMA_INVALID,
    );
  });

  it('fromBytes は容量を超える位置（末尾バイトの余りビット）が立っていたら 3002 で拒否する', () => {
    // size 10 → 2 バイト。idx 10〜15 は存在しないスロット。
    expect(code(() => SlotAllocator.fromBytes(Uint8Array.of(0, 0b0000_0100), 10))).toBe(
      ErrorCodes.VC_SCHEMA_INVALID,
    );
    expect(code(() => SlotAllocator.fromBytes(Uint8Array.of(0, 0b0000_0010), 10))).toBeUndefined();
  });

  it('isAllocated は範囲外・非整数を false にする', () => {
    const slots = SlotAllocator.empty(8);
    expect(slots.isAllocated(-1)).toBe(false);
    expect(slots.isAllocated(8)).toBe(false);
    expect(slots.isAllocated(1.5)).toBe(false);
  });
});
