/**
 * did:plc の新規作成が使う `PersonaManager` 側の振る舞い:
 * - `registerImportedPersona`（`method: 'plc'`）は、同じ DID に加えて同じ導出パス（= 同じ鍵）のペルソナも `2008` で拒否する。
 *   他の DID メソッドの取り込みは従来どおり DID の重複だけを見る。
 * - `withExclusiveCreation` は進行中なら待たずに拒否し、確保中の index を `createPersona` の採番が避ける。
 */

import { describe, expect, it } from 'bun:test';
import { MemoryStorage } from '../../../storage/storage.js';
import { ErrorCodes, VericertsError } from '../../errors.js';
import { createDidKey } from '../../identity/method-key.js';
import { KeyManager } from '../../keymanager/keymanager.js';
import { PersonaManager } from '../persona.js';
import { clearSeedBoundPersonaState } from '../reset.js';
import type { ImportPersonaInput } from '../types.js';

const TEST_MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

async function newManager(): Promise<PersonaManager> {
  const km = new KeyManager();
  await km.importMnemonic(TEST_MNEMONIC);
  return new PersonaManager(km, new MemoryStorage(), createDidKey);
}

const plcDid = (suffix: string): string => `did:plc:${suffix.padEnd(24, 'a')}`;

function plcInput(did: string, index: number): ImportPersonaInput {
  return {
    did,
    method: 'plc',
    keyType: 'P-256',
    kid: `${did}#vericerts`,
    relationships: ['authentication', 'assertionMethod'],
    publicKeyJwk: { kty: 'EC', crv: 'P-256' },
    keySource: 'seed',
    index,
  };
}

describe('registerImportedPersona（did:plc）の導出パス重複', () => {
  it('同じ導出パスのペルソナがあれば、別の DID でも 2008 で拒否し、保存しない', async () => {
    const manager = await newManager();
    await manager.registerImportedPersona(plcInput(plcDid('a'), 0));
    await expect(manager.registerImportedPersona(plcInput(plcDid('b'), 0))).rejects.toMatchObject({
      code: ErrorCodes.PERSONA_ALREADY_EXISTS,
    });
    expect(await manager.listPersonas()).toHaveLength(1);
  });

  it('既定の createPersona（did:key）と同じ導出パスでも 2008', async () => {
    const manager = await newManager();
    await manager.createPersona();
    await expect(manager.registerImportedPersona(plcInput(plcDid('a'), 0))).rejects.toMatchObject({
      code: ErrorCodes.PERSONA_ALREADY_EXISTS,
    });
  });

  it('別の導出パスなら保存できる', async () => {
    const manager = await newManager();
    await manager.registerImportedPersona(plcInput(plcDid('a'), 0));
    const second = await manager.registerImportedPersona(plcInput(plcDid('b'), 1));
    expect(second.index).toBe(1);
  });

  it('did:plc 以外の取り込みは従来どおり DID の重複だけを見る（同じ鍵で別 DID を取り込める）', async () => {
    const manager = await newManager();
    await manager.createPersona();
    const imported = await manager.registerImportedPersona({
      ...plcInput('did:web:example.com', 0),
      method: 'web',
      kid: 'did:web:example.com#key-1',
    });
    expect(imported.method).toBe('web');
  });
});

describe('PersonaManager.withExclusiveCreation', () => {
  it('進行中なら、待たずに 2008（plc_creation_in_progress）で拒否する', async () => {
    const manager = await newManager();
    const gate = Promise.withResolvers<void>();
    const entered = Promise.withResolvers<void>();
    const first = manager.withExclusiveCreation(async (index) => {
      entered.resolve();
      await gate.promise;
      return index;
    });
    await entered.promise;
    let ran = false;
    const second = manager
      .withExclusiveCreation(async () => {
        ran = true;
      })
      .then(
        () => undefined,
        (error: unknown) => error,
      );
    const error = await second;
    expect(error).toBeInstanceOf(VericertsError);
    expect((error as VericertsError).code).toBe(ErrorCodes.PERSONA_ALREADY_EXISTS);
    expect((error as VericertsError).context?.reason).toBe('plc_creation_in_progress');
    expect(ran).toBe(false);
    gate.resolve();
    expect(await first).toBe(0);
  });

  it('fn が失敗しても解放され、確保した index も戻る', async () => {
    const manager = await newManager();
    await expect(
      manager.withExclusiveCreation(async () => {
        throw new Error('boom');
      }),
    ).rejects.toThrow('boom');
    expect(await manager.withExclusiveCreation(async (index) => index)).toBe(0);
    expect((await manager.createPersona()).index).toBe(0);
  });

  it('確保中の index を createPersona の採番が避ける', async () => {
    const manager = await newManager();
    const gate = Promise.withResolvers<void>();
    const entered = Promise.withResolvers<number>();
    const pending = manager.withExclusiveCreation(async (index) => {
      entered.resolve(index);
      await gate.promise;
    });
    const reserved = await entered.promise;
    const other = await manager.createPersona();
    expect(reserved).toBe(0);
    expect(other.index).toBe(1);
    gate.resolve();
    await pending;
  });
});

describe('PersonaManager.withExclusiveCreation の使用済み index', () => {
  it('markIndexUsed した index は、fn が失敗しても戻らず、以後の採番（createPersona を含む）が避ける', async () => {
    const manager = await newManager();
    await expect(
      manager.withExclusiveCreation(async (_index, markIndexUsed) => {
        await markIndexUsed();
        throw new Error('boom');
      }),
    ).rejects.toThrow('boom');
    expect(await manager.listPersonas()).toEqual([]);
    expect(await manager.withExclusiveCreation(async (index) => index)).toBe(1);
    expect((await manager.createPersona()).index).toBe(1);
  });

  it('使用済みの記録は保存済みペルソナの最大 index とは別で、大きい方の次へ進む（永続化され、新しいインスタンスでも有効）', async () => {
    const km = new KeyManager();
    await km.importMnemonic(TEST_MNEMONIC);
    const storage = new MemoryStorage();
    const first = new PersonaManager(km, storage, createDidKey);
    await first.createPersona();
    await first.createPersona();
    await expect(
      first.withExclusiveCreation(async (index, markIndexUsed) => {
        expect(index).toBe(2);
        await markIndexUsed();
        throw new Error('boom');
      }),
    ).rejects.toThrow('boom');
    const second = new PersonaManager(km, storage, createDidKey);
    expect(await second.withExclusiveCreation(async (index) => index)).toBe(3);
  });

  it('seed 由来の状態の掃除でも使用済みの記録は残り、同じ mnemonic の再 import でも採番は戻らない', async () => {
    const km = new KeyManager();
    await km.importMnemonic(TEST_MNEMONIC);
    const storage = new MemoryStorage();
    const manager = new PersonaManager(km, storage, createDidKey);
    await manager.withExclusiveCreation(async (_index, markIndexUsed) => markIndexUsed());
    expect(await manager.withExclusiveCreation(async (index) => index)).toBe(1);
    await clearSeedBoundPersonaState(storage);
    expect(await manager.withExclusiveCreation(async (index) => index)).toBe(1);
  });

  it('使用済みの記録が壊れていたら、採番せず 2005 で止まる', async () => {
    const km = new KeyManager();
    await km.importMnemonic(TEST_MNEMONIC);
    const storage = new MemoryStorage();
    await storage.set('persona-used-index', new TextEncoder().encode('x'));
    const manager = new PersonaManager(km, storage, createDidKey);
    await expect(manager.createPersona()).rejects.toMatchObject({
      code: ErrorCodes.PERSONA_NOT_FOUND,
    });
  });
});
