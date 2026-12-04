/**
 * `StatusListManager` の snapshot / restore（#4087。snapshot 形式の変更）。
 *
 * (d) snapshot → restore → 続きの割当が重複しない / (e) 旧形式（`nextIndex` のみ）の復元は互換。
 * 不正な snapshot は `3002`。`Object.prototype` 汚染で形式の判別・乱数源が差し替わらない。
 */

import { describe, expect, it } from 'bun:test';
import {
  withPollutedPrototype,
  withPollutedPrototypeAsync,
} from '../../../__tests__/prototype-pollution.fixtures.js';
import { ErrorCodes } from '../../../errors.js';
import { compressBitstring, decompressBitstring, StatusBitstring } from '../../bitstring.js';
import type { StatusListSnapshot } from '../../status-list-types.js';
import { StatusListManager } from '../../token-status-list.js';
import { sequenceRandom, ZERO_RANDOM } from '../fixed-random.js';
import {
  allocatedOf,
  codeOf,
  ISSUER,
  legacySnapshot,
  make,
  rejectionCode,
  URI,
} from './status-index-helpers.js';

describe('snapshot / restore', () => {
  it('(d) 新形式 snapshot は割当済み件数と割当ビット列を持ち、復元後の割当が重複しない', async () => {
    const m = make(16, sequenceRandom([10, 0, 5, 2, 7, 7, 7, 7, 7, 7]));
    const first = Array.from({ length: 10 }, () => m.allocate());
    const snapshot = await m.snapshot();
    expect(snapshot.nextIndex).toBe(10);
    expect(typeof snapshot.allocated).toBe('string');
    const bytes = await decompressBitstring(snapshot.allocated as string);
    expect(bytes.length).toBe(2);
    for (let idx = 0; idx < 16; idx++) {
      const bit = ((bytes[idx >> 3] as number) >> (idx & 7)) & 1;
      expect(bit === 1).toBe(first.includes(idx));
    }

    const restored = await StatusListManager.restore(JSON.parse(JSON.stringify(snapshot)), {
      randomBytes: ZERO_RANDOM,
    });
    expect(restored.nextIndex).toBe(10);
    expect(restored.remaining).toBe(6);
    const rest = Array.from({ length: 6 }, () => restored.allocate());
    expect(new Set([...first, ...rest]).size).toBe(16);
    expect(codeOf(() => restored.allocate())).toBe(ErrorCodes.STATUS_LIST_INDEX_EXHAUSTED);
  });

  it('復元した割当済みスロットを isAllocated が反映し、満杯の snapshot も 3007 のまま', async () => {
    const m = make(4);
    for (let i = 0; i < 4; i++) {
      m.allocate();
    }
    const restored = await StatusListManager.restore(await m.snapshot());
    expect([0, 1, 2, 3].every((idx) => restored.isAllocated(idx))).toBe(true);
    expect(codeOf(() => restored.allocate())).toBe(ErrorCodes.STATUS_LIST_INDEX_EXHAUSTED);
  });

  it('(e) 旧形式（nextIndex のみ）は nextIndex 未満を割当済みとして復元する', async () => {
    const restored = await StatusListManager.restore(await legacySnapshot(8, 3), {
      randomBytes: ZERO_RANDOM,
    });
    expect([0, 1, 2].every((idx) => restored.isAllocated(idx))).toBe(true);
    expect([3, 4, 5, 6, 7].some((idx) => restored.isAllocated(idx))).toBe(false);
    expect(restored.nextIndex).toBe(3);
    expect(restored.remaining).toBe(5);
    const rest = Array.from({ length: 5 }, () => restored.allocate());
    expect([...rest].sort()).toEqual([3, 4, 5, 6, 7]);
    expect(codeOf(() => restored.allocate())).toBe(ErrorCodes.STATUS_LIST_INDEX_EXHAUSTED);
  });

  it('旧形式から復元した後の snapshot は新形式になる', async () => {
    const restored = await StatusListManager.restore(await legacySnapshot(8, 3));
    const snapshot = await restored.snapshot();
    expect(snapshot.nextIndex).toBe(3);
    const bytes = await decompressBitstring(snapshot.allocated as string);
    expect([...bytes]).toEqual([0b0000_0111]);
  });

  it('旧形式の nextIndex === size（満杯）は復元でき、割当は 3007', async () => {
    const restored = await StatusListManager.restore(await legacySnapshot(8, 8));
    expect(restored.remaining).toBe(0);
    expect(codeOf(() => restored.allocate())).toBe(ErrorCodes.STATUS_LIST_INDEX_EXHAUSTED);
  });

  it('旧形式でも失効ビットは引き継ぐ', async () => {
    const legacy = new StatusListManager({ uri: URI, issuer: ISSUER, size: 8, bits: 1 });
    const bitstring = new StatusBitstring(8, 1);
    bitstring.set(1, 1);
    const snapshot: StatusListSnapshot = {
      ...(await legacySnapshot(8, 3)),
      lst: await compressBitstring(bitstring.toBytes()),
    };
    const restored = await StatusListManager.restore(snapshot);
    expect(restored.isSet(1)).toBe(true);
    expect(legacy.nextIndex).toBe(0);
  });

  describe('不正な snapshot は 3002', () => {
    async function base(): Promise<StatusListSnapshot> {
      const m = make(16, sequenceRandom([10, 0, 5]));
      m.allocate();
      m.allocate();
      m.allocate();
      return m.snapshot();
    }

    it('nextIndex と割当ビット列の件数が一致しない', async () => {
      const snapshot = { ...(await base()), nextIndex: 2 };
      expect(await rejectionCode(StatusListManager.restore(snapshot))).toBe(
        ErrorCodes.VC_SCHEMA_INVALID,
      );
    });

    it('割当ビット列の長さが容量と合わない', async () => {
      const short = await compressBitstring(Uint8Array.of(0b0000_0111));
      const snapshot = { ...(await base()), allocated: short };
      expect(await rejectionCode(StatusListManager.restore(snapshot))).toBe(
        ErrorCodes.VC_SCHEMA_INVALID,
      );
    });

    it('容量を超える位置のビットが立っている', async () => {
      const m = make(10, sequenceRandom([0]));
      m.allocate();
      const bad = await compressBitstring(Uint8Array.of(0b0000_0001, 0b0000_0100));
      const snapshot = { ...(await m.snapshot()), allocated: bad };
      expect(await rejectionCode(StatusListManager.restore(snapshot))).toBe(
        ErrorCodes.VC_SCHEMA_INVALID,
      );
    });

    it('割当ビット列が文字列でない・展開できない', async () => {
      const snapshot = await base();
      for (const allocated of [123, null, '', '!!!not-base64!!!']) {
        expect(
          await rejectionCode(
            StatusListManager.restore({ ...snapshot, allocated } as unknown as StatusListSnapshot),
          ),
        ).toBe(ErrorCodes.VC_SCHEMA_INVALID);
      }
    });

    it('nextIndex が範囲外・非整数（新旧どちらの形式でも）', async () => {
      const fresh = await base();
      const legacy = await legacySnapshot(16, 0);
      for (const nextIndex of [-1, 17, 1.5, Number.NaN, '3']) {
        for (const snapshot of [fresh, legacy]) {
          expect(
            await rejectionCode(
              StatusListManager.restore({
                ...snapshot,
                nextIndex,
              } as unknown as StatusListSnapshot),
            ),
          ).toBe(ErrorCodes.VC_SCHEMA_INVALID);
        }
      }
    });

    it('lst の長さが容量と合わない（従来どおり）', async () => {
      const snapshot = { ...(await base()), size: 32 };
      expect(await rejectionCode(StatusListManager.restore(snapshot))).toBe(
        ErrorCodes.VC_SCHEMA_INVALID,
      );
    });
  });
});

describe('Object.prototype 汚染', () => {
  it('汚染された allocated は snapshot の割当ビット列として採用されない（旧形式のまま復元）', async () => {
    const legacy = await legacySnapshot(8, 3);
    const polluted = await allocatedOf(8, [5, 6, 7]);
    const restored = await withPollutedPrototypeAsync({ allocated: polluted }, () =>
      StatusListManager.restore(legacy),
    );
    expect([0, 1, 2].every((idx) => restored.isAllocated(idx))).toBe(true);
    expect([5, 6, 7].some((idx) => restored.isAllocated(idx))).toBe(false);
  });

  it('汚染された randomBytes は乱数源として採用されない', () => {
    let called = false;
    const poisoned = (length: number): Uint8Array => {
      called = true;
      return new Uint8Array(length);
    };
    const m = withPollutedPrototype(
      { randomBytes: poisoned },
      () => new StatusListManager({ uri: URI, issuer: ISSUER, size: 8, bits: 1 }),
    );
    m.allocate();
    expect(called).toBe(false);
  });

  it('汚染された randomBytes は restore のオプションとしても採用されない', async () => {
    let called = false;
    const poisoned = (length: number): Uint8Array => {
      called = true;
      return new Uint8Array(length);
    };
    const legacy = await legacySnapshot(8, 0);
    const restored = await withPollutedPrototypeAsync({ randomBytes: poisoned }, () =>
      StatusListManager.restore(legacy, {}),
    );
    restored.allocate();
    expect(called).toBe(false);
  });
});
