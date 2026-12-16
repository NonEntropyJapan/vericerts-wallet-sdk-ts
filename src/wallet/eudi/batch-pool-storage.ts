/**
 * `Storage` ベースの Batch プール既定実装（D1。`createWallet({ batchPool })` を省略したときに使う）。
 *
 * 1 件 = 1 レコード（`eudi/batch/entry/<id>`、UTF-8 JSON）。`add` は途中で失敗したら書いた分を消してから投げる
 * （全か無か。{@link BatchPoolStore.add}。**消す操作まで失敗した場合は、書けた分が孤児として残り得る**。その VC の鍵は
 * 呼び出し側が破棄済みなので既定の HD 導出では再導出できてしまうが、連番は戻らず別の VC に束縛されることはない）。
 *
 * 復号できないレコードは `list` が**読み飛ばす**。壊れた 1 件が `consume` / `status` / `purge` の全てを止め続けない
 * ようにするため（読めない VC は提示にも使えない。残量には数えないので、枯渇として補充へ進める）。そのレコードの
 * 短命鍵のハンドルは分からないので、鍵は破棄されない（メモリ上の鍵はプロセス終了で消える）。
 *
 * VC は `Storage` にそのまま書く。保存時の暗号化・端末保護は `Storage` 実装の責務で、他の SDK の永続データと同じ扱い。
 */

import { ErrorCodes, VericertsError } from '../../internal/errors.js';
import { ownProperty } from '../../internal/prototype-safety/own-property.js';
import { parseJsonWithoutPrototype } from '../../internal/prototype-safety/parse-json.js';
import type { Storage } from '../../internal/storage-port.js';
import type { BatchPoolEntry, BatchPoolStore } from './batch-ports.js';

/** レコードの storage キー prefix。 */
const ENTRY_KEY_PREFIX = 'eudi/batch/entry/';

function corrupted(): VericertsError {
  return new VericertsError(ErrorCodes.STORAGE_RECORD_CORRUPTED);
}

function isOptionalNumber(value: unknown): boolean {
  return value === undefined || (typeof value === 'number' && Number.isFinite(value));
}

/** 復号した値が `BatchPoolEntry` の形かを確かめる型ガード。 */
function isBatchPoolEntry(value: unknown): value is BatchPoolEntry {
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  const v = value as Record<string, unknown>; // 直後に各メンバを `typeof` で確かめる。
  return (
    typeof v.id === 'string' &&
    typeof v.vct === 'string' &&
    typeof v.vc === 'string' &&
    typeof v.keyHandle === 'string' &&
    typeof v.used === 'boolean' &&
    typeof v.expiresAt === 'number' &&
    Number.isFinite(v.expiresAt) &&
    isOptionalNumber(v.consumedAt) &&
    (v.consumedRp === undefined || typeof v.consumedRp === 'string')
  );
}

function decodeEntry(bytes: Uint8Array): BatchPoolEntry {
  let parsed: unknown;
  try {
    parsed = parseJsonWithoutPrototype(new TextDecoder().decode(bytes));
  } catch {
    throw corrupted();
  }
  if (!isBatchPoolEntry(parsed)) {
    throw corrupted();
  }
  return parsed;
}

/** `Storage` に Batch プールを保存する既定の {@link BatchPoolStore}。 */
export class StorageBatchPool implements BatchPoolStore {
  constructor(private readonly storage: Storage) {}

  async list(vct?: string): Promise<readonly BatchPoolEntry[]> {
    const entries: BatchPoolEntry[] = [];
    for (const key of await this.storage.list(ENTRY_KEY_PREFIX)) {
      const stored = await this.storage.get(key);
      if (stored === null) {
        continue;
      }
      try {
        entries.push(decodeEntry(stored));
      } catch (error) {
        if (
          !(error instanceof VericertsError) ||
          error.code !== ErrorCodes.STORAGE_RECORD_CORRUPTED
        ) {
          throw error;
        }
      }
    }
    return vct === undefined
      ? entries
      : entries.filter((entry) => ownProperty<string>(entry, 'vct') === vct);
  }

  async add(entries: readonly BatchPoolEntry[]): Promise<void> {
    const written: string[] = [];
    try {
      for (const entry of entries) {
        await this.put(entry);
        written.push(ownProperty<string>(entry, 'id') as string);
      }
    } catch (error) {
      // 書いた分を戻す。戻せなかった分は元の失敗を隠さないよう、戻し側の失敗は捨てる（元の例外が主）。
      await Promise.allSettled(written.map((id) => this.storage.delete(this.keyOf(id))));
      throw error;
    }
  }

  update(entry: BatchPoolEntry): Promise<void> {
    return this.put(entry);
  }

  async remove(ids: readonly string[]): Promise<void> {
    for (const id of ids) {
      await this.storage.delete(this.keyOf(id));
    }
  }

  private put(entry: BatchPoolEntry): Promise<void> {
    return this.storage.set(
      this.keyOf(ownProperty<string>(entry, 'id') as string),
      new TextEncoder().encode(JSON.stringify(entry)),
    );
  }

  private keyOf(id: string): string {
    return `${ENTRY_KEY_PREFIX}${id}`;
  }
}
