/**
 * `StatusListManager.restore` の割当済みスロット復元（snapshot の形式判別と検査）。
 *
 * - **新形式**（`allocated` あり）: `allocated` は割当済みスロットのビット列（`base64url(zlib(bitstring))`、
 *   `lst` と同じ符号化・`StatusBitstring` bits=1 と同じ配置）。`nextIndex` は**割当済み件数**で、ビット列の
 *   件数と一致しなければならない。
 * - **旧形式**（`allocated` なし。単調増加カーソルの時代）: `nextIndex` 未満（idx 0 〜 nextIndex-1）を
 *   割当済みとして復元する（互換）。新形式の snapshot を旧版 SDK で復元することはできない（`nextIndex` の
 *   意味が違うため。#4087 で受け入れ済み）。
 *
 * 新形式は `allocated` と status list（`lst`）の整合も検査する: 未割当スロットに status bit（0 以外）が立って
 * いたら `3002`（手編集・破損した snapshot が、未割当 idx の VC の失効状態を立てたまま払い出すのを防ぐ）。
 * 旧形式は検査しない（従来どおり復元できる）。
 *
 * 不正は `3002`。形式の判別は own のプロパティだけを見る（`Object.prototype.allocated` の汚染で旧形式の
 * snapshot が新形式に化け、攻撃者が選んだビット列で割当済み集合が決まるのを防ぐ）。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import type { StatusBitstring } from '../bitstring.js';
import { decompressBitstring } from '../bitstring.js';
import type { StatusListSnapshot } from '../status-list-types.js';
import { SlotAllocator } from './slot-allocator.js';

function invalid(): VericertsError {
  return new VericertsError(ErrorCodes.VC_SCHEMA_INVALID);
}

/**
 * snapshot から割当済みスロットの集合を復元する。
 *
 * @param snapshot 永続化していたスナップショット（`size` / `nextIndex` / `allocated?`）。
 * @param bitstring `snapshot.lst` を復元したビット列（新形式の整合検査に使う）。
 * @throws `nextIndex` が 0 以上 `size` 以下の整数でない / `allocated` が不正（文字列でない・展開できない・
 *         長さ不一致・容量外のビット）/ 件数が `nextIndex` と一致しない場合（VericertsError、code `3002`）。
 */
export async function restoreSlots(
  snapshot: StatusListSnapshot,
  bitstring: StatusBitstring,
): Promise<SlotAllocator> {
  const { size, nextIndex } = snapshot;
  if (!Number.isInteger(nextIndex) || nextIndex < 0 || nextIndex > size) {
    throw invalid();
  }
  const allocated = ownProperty<unknown>(snapshot, 'allocated');
  if (allocated === undefined) {
    return SlotAllocator.prefix(size, nextIndex);
  }
  if (typeof allocated !== 'string') {
    throw invalid();
  }
  const slots = SlotAllocator.fromBytes(await decompressBitstring(allocated), size);
  if (slots.allocatedCount !== nextIndex || hasStatusOnUnallocated(slots, bitstring)) {
    throw invalid();
  }
  return slots;
}

/** 未割当スロットに status bit が立っているか（0 のバイトは読み飛ばす）。 */
function hasStatusOnUnallocated(slots: SlotAllocator, bitstring: StatusBitstring): boolean {
  const entriesPerByte = 8 / bitstring.bits;
  const bytes = bitstring.toBytes();
  for (let byteIndex = 0; byteIndex < bytes.length; byteIndex++) {
    if (bytes[byteIndex] === 0) {
      continue;
    }
    const first = byteIndex * entriesPerByte;
    const last = Math.min(first + entriesPerByte, bitstring.size);
    for (let idx = first; idx < last; idx++) {
      if (!slots.isAllocated(idx) && bitstring.get(idx) !== 0) {
        return true;
      }
    }
  }
  return false;
}
