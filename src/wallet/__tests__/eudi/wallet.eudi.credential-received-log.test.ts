/**
 * `receivePID` / `receiveEAA` / `receiveCredential` の `credentialReceived` Dashboard ログ記録。
 *
 * `createWallet` 経由（実 storage / 実鍵 / アクティブペルソナ）で、受領に成功した VC が署名付きの
 * `credentialReceived` を 1 件記録すること、payload に VC 本体・クレーム値を含まないこと、
 * 受領に失敗した VC は記録されないこと、記録に失敗しても受領は成功しログがロガーへ出ることを固定する。
 */

import { describe, expect, it } from 'bun:test';
import { createRecordCatalogueSource, PID_VCT } from '../../../internal/eudi/pid/index.js';
import type { LogAttributes } from '../../../internal/observability/logger.js';
import { MemoryStorage } from '../../../storage/storage.js';
import { createWallet } from '../../factory.js';
import type { Wallet } from '../../types.js';
import { entriesAfterRecording, exportedEntries, pollUntil } from '../received-log-fixtures.js';
import {
  buildSdJwtVc,
  buildSdJwtVcWith,
  CATALOGUE_ENTRY,
  createStub,
  EAA_CLAIMS,
  EAA_VCT,
  FORGED_ISSUER_PRIVATE_KEY,
  ISSUER_DID,
  offerURI,
  TEST_MNEMONIC,
  VALID_PID_CLAIMS,
} from './eudi-fixtures.js';

/** 失敗を注入できる storage。`failWrites` が真の間、`set` が失敗する。 */
class FlakyStorage extends MemoryStorage {
  failWrites = false;
  /** 設定すると、Dashboard ログへの書き込みはこの Promise が解決するまで終わらない。 */
  holdLogWrites: Promise<void> | undefined;
  override async set(key: string, value: Uint8Array): Promise<void> {
    if (this.holdLogWrites !== undefined && key.startsWith('dashboard-log/')) {
      await this.holdLogWrites;
    }
    if (this.failWrites) {
      throw new Error('storage quota exceeded: secret-detail');
    }
    return super.set(key, value);
  }
}

interface LoggedError {
  readonly message: string;
  readonly attrs: LogAttributes | undefined;
}

async function setup(sdJwt: string): Promise<{
  wallet: Wallet;
  storage: FlakyStorage;
  errors: LoggedError[];
}> {
  const storage = new FlakyStorage();
  const errors: LoggedError[] = [];
  const logger = {
    debug: () => {},
    info: () => {},
    warn: () => {},
    error: (message: string, attrs?: LogAttributes) => {
      errors.push({ message, attrs });
    },
    child: () => logger,
  };
  const wallet = await createWallet({
    storage,
    logger,
    eudiFetchImpl: createStub(sdJwt).fetchImpl,
    eudiCatalogue: createRecordCatalogueSource({ [EAA_VCT]: CATALOGUE_ENTRY }),
  });
  await wallet.importMnemonic(TEST_MNEMONIC);
  const persona = await wallet.createPersona();
  await wallet.setActivePersona(persona.id);
  return { wallet, storage, errors };
}

describe('credentialReceived の記録（EUDI 受領経路）', () => {
  it('receivePID: 署名付きで 1 件記録し、payload に Issuer と vct のみを持つ（クレーム値・VC 本体なし）', async () => {
    const sdJwt = buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS);
    const { wallet } = await setup(sdJwt);
    await wallet.receivePID(offerURI());

    const entries = await entriesAfterRecording(wallet, 1);
    expect(entries.map((entry) => entry.type)).toEqual(['credentialReceived']);
    const entry = entries[0] as Record<string, unknown>;
    expect(typeof entry.signature).toBe('string');
    expect(entry.payload).toEqual({ issuer: ISSUER_DID, vct: PID_VCT });
    const serialized = JSON.stringify(entry);
    expect(serialized).not.toContain(sdJwt.split('~')[0] as string);
    for (const value of Object.values(VALID_PID_CLAIMS)) {
      expect(serialized).not.toContain(JSON.stringify(value));
    }
  });

  it('receiveEAA: vct を記録する', async () => {
    const { wallet } = await setup(buildSdJwtVc(EAA_VCT, EAA_CLAIMS));
    await wallet.receiveEAA(offerURI());

    const entries = await entriesAfterRecording(wallet, 1);
    expect(entries.map((entry) => entry.type)).toEqual(['credentialReceived']);
    expect((entries[0] as Record<string, unknown>).payload).toEqual({
      issuer: ISSUER_DID,
      vct: EAA_VCT,
    });
  });

  it('受領（署名検証）に失敗した VC は記録しない', async () => {
    const forged = buildSdJwtVcWith({
      vct: PID_VCT,
      claims: VALID_PID_CLAIMS,
      signingKey: FORGED_ISSUER_PRIVATE_KEY,
    });
    const { wallet } = await setup(forged);

    await expect(wallet.receivePID(offerURI())).rejects.toMatchObject({ code: '3010' });
    expect(await exportedEntries(wallet)).toEqual([]);
  });

  it('記録に失敗しても受領は成功し、失敗はロガーへ出る（クレーム値・内部詳細は載らない）', async () => {
    const { wallet, storage, errors } = await setup(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
    storage.failWrites = true;

    const pid = await wallet.receivePID(offerURI());

    expect(pid.vct).toBe(PID_VCT);
    // 記録はバックグラウンドで走るため、失敗がロガーへ出るのを待つ。
    await pollUntil(
      async () => errors.length,
      (count) => count >= 1,
    );
    expect(errors).toHaveLength(1);
    expect(errors[0]?.message).toContain('credentialReceived');
    expect(JSON.stringify(errors[0])).not.toContain('Bianchi');
    storage.failWrites = false;
    expect(await exportedEntries(wallet)).toEqual([]);
  });

  it('記録の完了を待たずに受領結果を返し、記録は後から追記される', async () => {
    const { wallet, storage } = await setup(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
    let release: () => void = () => {};
    storage.holdLogWrites = new Promise<void>((resolve) => {
      release = resolve;
    });

    // 記録が止まっていても受領は解決する（記録を待っていれば、ここで終わらない）。
    const pid = await wallet.receivePID(offerURI());
    expect(pid.vct).toBe(PID_VCT);
    expect(await exportedEntries(wallet)).toEqual([]);

    release();
    const entries = await entriesAfterRecording(wallet, 1);
    expect(entries.map((entry) => entry.type)).toEqual(['credentialReceived']);
  });
});
