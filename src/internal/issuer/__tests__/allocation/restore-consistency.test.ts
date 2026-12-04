/**
 * 新形式 snapshot の `allocated` と status list（`lst`）の整合（#4087 のレビュー指摘）と、
 * 割当容量の上限。
 *
 * - 未割当スロットに status bit が立った新形式 snapshot は `3002`（`lst` を手編集・破損した snapshot が、
 *   未割当 idx の VC の失効状態を最初から立てた状態で払い出すのを防ぐ）。割当済みスロットのビットは立ててよい（失効済み）。
 *   旧形式（`allocated` なし）は従来どおり復元できる（未割当に bit があっても検査しない）。
 * - 容量が 2^32 を超えるリストは `3002`（乱数の棄却サンプリングが成立しなくなるため。無限ループさせない）。
 */

import { describe, expect, it } from 'bun:test';
import { ErrorCodes } from '../../../errors.js';
import { SlotAllocator } from '../../allocation/slot-allocator.js';
import { compressBitstring, StatusBitstring } from '../../bitstring.js';
import type { StatusListSnapshot } from '../../status-list-types.js';
import { StatusListManager } from '../../token-status-list.js';
import { sequenceRandom } from '../fixed-random.js';
import { codeOf, ISSUER, legacySnapshot, rejectionCode, URI } from './status-index-helpers.js';

/** idx 2 だけが割当済みの新形式 snapshot（`bits` 指定可）。 */
async function snapshotWithAllocated2(bits: 1 | 2 | 4 | 8): Promise<StatusListSnapshot> {
  const m = new StatusListManager({
    uri: URI,
    issuer: ISSUER,
    size: 16,
    bits,
    randomBytes: sequenceRandom([2]),
  });
  m.allocate();
  return m.snapshot();
}

async function withStatus(
  snapshot: StatusListSnapshot,
  entries: ReadonlyArray<readonly [number, number]>,
): Promise<StatusListSnapshot> {
  const bitstring = new StatusBitstring(snapshot.size, snapshot.bits);
  for (const [idx, value] of entries) {
    bitstring.set(idx, value);
  }
  return { ...snapshot, lst: await compressBitstring(bitstring.toBytes()) };
}

describe('restore: allocated と lst の整合', () => {
  for (const bits of [1, 2, 4, 8] as const) {
    it(`bits=${bits}: 未割当 idx に status bit が立っていたら 3002`, async () => {
      const snapshot = await withStatus(await snapshotWithAllocated2(bits), [[5, 1]]);
      expect(await rejectionCode(StatusListManager.restore(snapshot))).toBe(
        ErrorCodes.VC_SCHEMA_INVALID,
      );
    });

    it(`bits=${bits}: 割当済み idx の status bit（失効済み）は復元できる`, async () => {
      const snapshot = await withStatus(await snapshotWithAllocated2(bits), [[2, 1]]);
      const restored = await StatusListManager.restore(snapshot);
      expect(restored.isSet(2)).toBe(true);
    });
  }

  it('旧形式（allocated なし）は未割当に bit があっても従来どおり復元できる', async () => {
    const legacy = await withStatus(await legacySnapshot(16, 3), [[9, 1]]);
    const restored = await StatusListManager.restore(legacy);
    expect(restored.isSet(9)).toBe(true);
  });
});

describe('割当容量の上限', () => {
  it('SlotAllocator は容量が 2^32 を超えたら 3002（確保しない）', () => {
    expect(codeOf(() => SlotAllocator.empty(2 ** 32 + 1))).toBe(ErrorCodes.VC_SCHEMA_INVALID);
    expect(codeOf(() => SlotAllocator.prefix(2 ** 32 + 1, 0))).toBe(ErrorCodes.VC_SCHEMA_INVALID);
    expect(codeOf(() => SlotAllocator.fromBytes(new Uint8Array(1), 2 ** 32 + 1))).toBe(
      ErrorCodes.VC_SCHEMA_INVALID,
    );
  });

  it('StatusListManager は容量が 2^32 を超えたら 3002（ビット列も確保しない）', () => {
    expect(
      codeOf(() => new StatusListManager({ uri: URI, issuer: ISSUER, size: 2 ** 32 + 1 })),
    ).toBe(ErrorCodes.VC_SCHEMA_INVALID);
  });

  it('容量が非整数・0 以下でも SlotAllocator は 3002', () => {
    for (const size of [0, -1, 1.5, Number.NaN]) {
      expect(codeOf(() => SlotAllocator.empty(size))).toBe(ErrorCodes.VC_SCHEMA_INVALID);
    }
  });
});
