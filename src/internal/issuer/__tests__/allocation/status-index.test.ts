/**
 * Status index の予測不能な割当（HAIP 1.0 §6.1 / Token Status List draft-14 §13.2・§12.5 / #4087）。
 *
 * `StatusListManager.allocate` は未割当スロットから一様乱数で選ぶ。検証内容:
 * (a) 重複しない / (b) 全スロットを使い切れて `3007` で止まる / (c) 連番にならない（固定乱数列で割当順と
 * index 順が一致しない）。あわせてリスト満杯の挙動と既定の乱数源が CSPRNG であることを固定する。
 * 乱数は注入して決定的にする。snapshot / restore は `snapshot-restore.test.ts`。
 */

import { describe, expect, it, spyOn } from 'bun:test';
import { ErrorCodes } from '../../../errors.js';
import { StatusListManager } from '../../token-status-list.js';
import { seededRandom, sequenceRandom } from '../fixed-random.js';
import { codeOf, ISSUER, make, URI } from './status-index-helpers.js';

describe('StatusListManager.allocate（予測不能な割当）', () => {
  it('(c) 固定乱数列で割当順と index 順が一致しない（連番にならない）', () => {
    const m = make(16, sequenceRandom([10, 0, 5, 2]));
    const indices = [m.allocate(), m.allocate(), m.allocate(), m.allocate()];
    expect(indices).toEqual([10, 0, 6, 3]);
    expect(indices).not.toEqual([...indices].sort((a, b) => a - b));
  });

  it('(a)(b) 重複せず全スロットを使い切り、その後は 3007', () => {
    const m = make(64, seededRandom(12345));
    const seen = new Set<number>();
    for (let i = 0; i < 64; i++) {
      const idx = m.allocate();
      expect(idx).toBeGreaterThanOrEqual(0);
      expect(idx).toBeLessThan(64);
      expect(seen.has(idx)).toBe(false);
      seen.add(idx);
      expect(m.nextIndex).toBe(i + 1);
      expect(m.remaining).toBe(63 - i);
    }
    expect(seen.size).toBe(64);
    expect(codeOf(() => m.allocate())).toBe(ErrorCodes.STATUS_LIST_INDEX_EXHAUSTED);
    expect(m.nextIndex).toBe(64);
    expect(m.remaining).toBe(0);
  });

  it('リスト満杯でも allocateEntry は 3007 で、割当状態を変えない', () => {
    const m = make(2);
    m.allocateEntry();
    m.allocateEntry();
    expect(codeOf(() => m.allocateEntry())).toBe(ErrorCodes.STATUS_LIST_INDEX_EXHAUSTED);
    expect(m.nextIndex).toBe(2);
    expect(m.isAllocated(0) && m.isAllocated(1)).toBe(true);
  });

  it('allocateEntry が払い出した idx から status 参照を組み立てる', () => {
    const m = make(16, sequenceRandom([9]));
    expect(m.allocateEntry()).toEqual({
      idx: 9,
      status: { status_list: { idx: 9, uri: URI } },
    });
  });

  it('割当だけではビット列（失効状態）を変えない', () => {
    const m = make(16, sequenceRandom([4]));
    const idx = m.allocate();
    expect(m.getStatus(idx)).toBe(0);
    expect(m.isSet(idx)).toBe(false);
  });

  it('isAllocated は割当済みスロットだけ true', () => {
    const m = make(16, sequenceRandom([4]));
    m.allocate();
    expect(m.isAllocated(4)).toBe(true);
    expect(m.isAllocated(3)).toBe(false);
    expect(m.isAllocated(16)).toBe(false);
    expect(m.isAllocated(-1)).toBe(false);
  });

  it('既定の乱数源は crypto.getRandomValues（CSPRNG）', () => {
    const spy = spyOn(crypto, 'getRandomValues');
    try {
      const m = new StatusListManager({ uri: URI, issuer: ISSUER, size: 256, bits: 1 });
      const indices = Array.from({ length: 256 }, () => m.allocate());
      expect(spy).toHaveBeenCalled();
      expect(new Set(indices).size).toBe(256);
      // 256 個すべてを昇順で引く確率は 1/256!（実質 0）。連番になる実装を退ける。
      expect(indices).not.toEqual(indices.map((_, i) => i));
    } finally {
      spy.mockRestore();
    }
  });
});
