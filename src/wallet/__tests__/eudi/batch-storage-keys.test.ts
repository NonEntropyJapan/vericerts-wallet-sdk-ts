/**
 * Batch の既定実装（`StorageBatchPool` / `KeyManagerBatchKeys`）と、Metadata の `batch_size` の単体テスト。
 */

import { describe, expect, it } from 'bun:test';
import { issuerEndpointsFromDocument } from '../../../internal/auth/eudi/issuance/metadata.js';
import { ErrorCodes } from '../../../internal/errors.js';
import { KeyManager } from '../../../internal/keymanager/keymanager.js';
import { MemoryStorage } from '../../../storage/storage.js';
import { KeyManagerBatchKeys } from '../../eudi/batch-keys.js';
import { StorageBatchPool } from '../../eudi/batch-pool-storage.js';
import type { BatchPoolEntry } from '../../eudi/batch-ports.js';
import { failureOf } from '../failure.fixtures.js';
import { ISSUER, TEST_MNEMONIC } from './eudi-fixtures.js';

const ENTRY: BatchPoolEntry = {
  id: 'e1',
  vct: 'urn:eudi:pid:1',
  vc: 'vc-1',
  keyHandle: "m/9256'/1'/0'/0'",
  used: false,
  expiresAt: 1_900_000_000_000,
};

describe('StorageBatchPool', () => {
  it('add / list / update / remove と vct での絞り込み', async () => {
    const pool = new StorageBatchPool(new MemoryStorage());
    await pool.add([ENTRY, { ...ENTRY, id: 'e2', vct: 'urn:other' }]);

    expect((await pool.list()).map((entry) => entry.id).sort()).toEqual(['e1', 'e2']);
    expect((await pool.list('urn:other')).map((entry) => entry.id)).toEqual(['e2']);

    await pool.update({ ...ENTRY, used: true, consumedAt: 5, consumedRp: 'rp' });
    expect((await pool.list('urn:eudi:pid:1'))[0]).toMatchObject({ used: true, consumedRp: 'rp' });

    await pool.remove(['e1', 'missing']);
    expect((await pool.list()).map((entry) => entry.id)).toEqual(['e2']);
  });

  it('add が途中で失敗したら、書いた分を戻す（全か無か）', async () => {
    const storage = new MemoryStorage();
    let writes = 0;
    const failing = {
      get: (key: string) => storage.get(key),
      delete: (key: string) => storage.delete(key),
      list: (prefix: string) => storage.list(prefix),
      set: (key: string, value: Uint8Array) => {
        writes += 1;
        return writes === 3 ? Promise.reject(new Error('disk full')) : storage.set(key, value);
      },
    };
    const pool = new StorageBatchPool(failing);

    await expect(pool.add([ENTRY, { ...ENTRY, id: 'e2' }, { ...ENTRY, id: 'e3' }])).rejects.toThrow(
      'disk full',
    );

    expect(await pool.list()).toEqual([]);
  });

  it('破損レコードは読み飛ばし、他のレコードは読める（壊れた 1 件が全体を止めない）', async () => {
    const storage = new MemoryStorage();
    const pool = new StorageBatchPool(storage);
    await pool.add([ENTRY]);
    await storage.set('eudi/batch/entry/bad', new TextEncoder().encode('{"id":1}'));
    await storage.set('eudi/batch/entry/bad2', new TextEncoder().encode('not json'));

    expect((await pool.list()).map((entry) => entry.id)).toEqual(['e1']);
  });

  it('storage の読み出し自体の失敗は握りつぶさない', async () => {
    const storage = new MemoryStorage();
    await storage.set('eudi/batch/entry/e1', new TextEncoder().encode(JSON.stringify(ENTRY)));
    const failing = {
      get: () => Promise.reject(new Error('io error')),
      set: (key: string, value: Uint8Array) => storage.set(key, value),
      delete: (key: string) => storage.delete(key),
      list: (prefix: string) => storage.list(prefix),
    };

    await expect(new StorageBatchPool(failing).list()).rejects.toThrow('io error');
  });
});

describe('KeyManagerBatchKeys', () => {
  async function setup(storage = new MemoryStorage()): Promise<KeyManagerBatchKeys> {
    const keymanager = new KeyManager();
    await keymanager.importMnemonic(TEST_MNEMONIC);
    return new KeyManagerBatchKeys(keymanager, storage);
  }

  it('毎回別の鍵を作り、signer.kid は did:key。resolve は同じ鍵を返す', async () => {
    const keys = await setup();
    const a = await keys.generate();
    const b = await keys.generate();

    expect(a.handle).not.toBe(b.handle);
    expect(a.signer.publicKeyJwk).not.toEqual(b.signer.publicKeyJwk);
    expect(a.signer.kid?.startsWith('did:key:z')).toBe(true);
    expect((await keys.resolve(a.handle)).publicKeyJwk).toEqual(a.signer.publicKeyJwk);
  });

  it('連番は永続化され、再起動（別インスタンス）や破棄の後も同じパスを再利用しない', async () => {
    const storage = new MemoryStorage();
    const first = await (await setup(storage)).generate();
    const keys = await setup(storage);
    const second = await keys.generate();
    await keys.destroy(second.handle);
    const third = await keys.generate();

    expect(new Set([first.handle, second.handle, third.handle]).size).toBe(3);
    expect(third.signer.publicKeyJwk).not.toEqual(second.signer.publicKeyJwk);
  });

  it('連番カウンタが壊れていれば（空・0x10・1e3・負）鍵を作らず 6005。連番を戻さない', async () => {
    for (const broken of ['', '0x10', '1e3', '-1', '007', 'abc']) {
      const storage = new MemoryStorage();
      await storage.set('eudi/batch/key-counter', new TextEncoder().encode(broken));
      const keys = await setup(storage);

      expect((await failureOf(() => keys.generate())).code).toBe(
        ErrorCodes.STORAGE_RECORD_CORRUPTED,
      );
    }
  });

  it('破棄は seed が無くても・何度でも動く（冪等）', async () => {
    const keymanager = new KeyManager();
    await keymanager.importMnemonic(TEST_MNEMONIC);
    const keys = new KeyManagerBatchKeys(keymanager, new MemoryStorage());
    const key = await keys.generate();
    keymanager.zeroize();

    await keys.destroy(key.handle);
    await keys.destroy(key.handle);
  });

  it('破棄した鍵の signer は署名できなくなる（1004）', async () => {
    const keys = await setup();
    const key = await keys.generate();
    expect(key.signer.sign(new Uint8Array([1])).length).toBe(64);

    await keys.destroy(key.handle);

    expect(() => key.signer.sign(new Uint8Array([1]))).toThrow(
      expect.objectContaining({ code: '1004' }),
    );
  });

  it('短命鍵のパス以外（ペルソナ鍵のパス・先頭ゼロの別名・範囲外など）の handle は resolve / destroy しない', async () => {
    const keys = await setup();

    for (const handle of [
      "m/9256'/0'/0'/0'",
      "m/9256'/1'/0'/0'/1",
      "m/9256'/1'/x'/0'",
      "m/9256'/1'/007'/0'",
      "m/9256'/1'/2147483648'/0'",
      '',
    ]) {
      expect((await failureOf(() => keys.resolve(handle))).code).toBe(
        ErrorCodes.DERIVATION_PATH_INVALID,
      );
      expect((await failureOf(() => keys.destroy(handle))).code).toBe(
        ErrorCodes.DERIVATION_PATH_INVALID,
      );
    }
  });
});

describe('Issuer Metadata の batch_credential_issuance.batch_size', () => {
  const base = {
    credential_issuer: ISSUER,
    credential_endpoint: `${ISSUER}/credential`,
  };
  const sizeOf = (extra: object): number | undefined =>
    issuerEndpointsFromDocument({ ...base, ...extra }, ISSUER).batchSize;

  it('2 以上の整数だけを採用し、それ以外は未告知（undefined）として扱う', () => {
    expect(sizeOf({ batch_credential_issuance: { batch_size: 10 } })).toBe(10);
    expect(sizeOf({ batch_credential_issuance: { batch_size: 2 } })).toBe(2);
    expect(sizeOf({})).toBeUndefined();
    for (const bad of [1, 0, -3, 2.5, '10', null, Number.POSITIVE_INFINITY]) {
      expect(sizeOf({ batch_credential_issuance: { batch_size: bad } })).toBeUndefined();
    }
    expect(sizeOf({ batch_credential_issuance: 10 })).toBeUndefined();
    expect(sizeOf({ batch_credential_issuance: [{ batch_size: 10 }] })).toBeUndefined();
  });
});
