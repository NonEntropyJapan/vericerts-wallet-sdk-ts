/**
 * `Wallet.receiveCredential` の `credentialReceived` Dashboard ログ記録。
 *
 * 受領に成功した VC が署名付きの `credentialReceived`（`issuer` / `vct`。クレーム値なし）を記録すること、
 * 受領に失敗した VC は記録されないことを固定する。
 */

import { describe, expect, it } from 'bun:test';
import { withPollutedPrototypeAsync } from '../../../internal/__tests__/prototype-pollution.fixtures.js';
import {
  CONFIGURATION_ID,
  CREDENTIAL_URL,
  createStubFetch,
  credentialResponse,
  ISSUER,
  ISSUER_METADATA_URL,
  issuerMetadataResponse,
  preAuthorizedOfferURI,
  TOKEN_URL,
  tokenResponse,
} from '../../../internal/auth/oid4vci/facade/__tests__/facade-fixtures.js';
import { MemoryStorage } from '../../../storage/storage.js';
import { createWallet } from '../../factory.js';
import { entriesAfterRecording, exportedEntries, pollUntil } from '../received-log-fixtures.js';
import { setupWallet, TEST_MNEMONIC } from './receive-credential-fixtures.js';

describe('Wallet.receiveCredential: credentialReceived の記録', () => {
  it('受領に成功したら署名付きで 1 件記録し、クレーム値は含めない', async () => {
    const stub = createStubFetch({
      [ISSUER_METADATA_URL]: () => issuerMetadataResponse(),
      [TOKEN_URL]: tokenResponse(),
      [CREDENTIAL_URL]: credentialResponse,
    });
    const wallet = await setupWallet();

    await wallet.receiveCredential(preAuthorizedOfferURI(), {
      fetchImpl: stub.fetchImpl,
      verifyReceived: () => {},
    });

    const entries = await entriesAfterRecording(wallet, 1);
    expect(entries.map((entry) => entry.type)).toEqual(['credentialReceived']);
    const entry = entries[0] as Record<string, unknown>;
    expect(typeof entry.signature).toBe('string');
    expect(entry.payload).toEqual({ issuer: ISSUER, vct: CONFIGURATION_ID });
    expect(JSON.stringify(entry)).not.toContain('Laurea');
  });

  it('受領に失敗したら記録しない', async () => {
    const stub = createStubFetch({
      [ISSUER_METADATA_URL]: () => issuerMetadataResponse(),
      [TOKEN_URL]: tokenResponse(),
      [CREDENTIAL_URL]: credentialResponse,
    });
    const wallet = await setupWallet();

    // 既定の署名検証は `iss`（素の HTTPS URL）の鍵を解決できず失敗する。
    await expect(
      wallet.receiveCredential(preAuthorizedOfferURI(), { fetchImpl: stub.fetchImpl }),
    ).rejects.toMatchObject({ code: '3010' });
    expect(await exportedEntries(wallet)).toEqual([]);
  });

  it('verifyReceived で既定検証を差し替えても、差し替えた検証を通った VC が記録される', async () => {
    const stub = createStubFetch({
      [ISSUER_METADATA_URL]: () => issuerMetadataResponse(),
      [TOKEN_URL]: tokenResponse(),
      [CREDENTIAL_URL]: credentialResponse,
    });
    const wallet = await setupWallet();
    let verified = 0;

    await wallet.receiveCredential(preAuthorizedOfferURI(), {
      fetchImpl: stub.fetchImpl,
      verifyReceived: () => {
        verified += 1;
      },
    });

    expect(verified).toBe(1);
    const entries = await entriesAfterRecording(wallet, 1);
    expect(entries.map((entry) => entry.type)).toEqual(['credentialReceived']);
  });

  it('アクティブペルソナの解決に失敗しても受領は成功し、記録されない', async () => {
    const stub = createStubFetch({
      [ISSUER_METADATA_URL]: () => issuerMetadataResponse(),
      [TOKEN_URL]: tokenResponse(),
      [CREDENTIAL_URL]: credentialResponse,
    });
    const storage = new MemoryStorage();
    const errors: string[] = [];
    const logger = {
      debug: () => {},
      info: () => {},
      warn: () => {},
      error: (message: string) => {
        errors.push(message);
      },
      child: () => logger,
    };
    const wallet = await createWallet({ storage, logger });
    await wallet.importMnemonic(TEST_MNEMONIC);
    await wallet.setActivePersona((await wallet.createPersona()).id);

    const received = await wallet.receiveCredential(preAuthorizedOfferURI(), {
      fetchImpl: stub.fetchImpl,
      // 受領の途中（Holder の解決の後）でアクティブペルソナの指定が消える。
      verifyReceived: async () => {
        await storage.delete('persona/active');
      },
    });

    expect(received.issuer).toBe(ISSUER);
    await pollUntil(
      async () => errors.length,
      (count) => count >= 1,
    );
    expect(errors).toHaveLength(1);
    expect(errors[0]).toContain('credentialReceived');
    expect(await exportedEntries(wallet)).toEqual([]);
  });

  it('Object.prototype の id が汚染されていても、id の無い受領の credentialIds に載らない', async () => {
    const stub = createStubFetch({
      [ISSUER_METADATA_URL]: () => issuerMetadataResponse(),
      [TOKEN_URL]: tokenResponse(),
      [CREDENTIAL_URL]: credentialResponse,
    });
    const wallet = await setupWallet();

    const entries = await withPollutedPrototypeAsync({ id: 'attacker-chosen-id' }, async () => {
      await wallet.receiveCredential(preAuthorizedOfferURI(), {
        fetchImpl: stub.fetchImpl,
        verifyReceived: () => {},
      });
      return entriesAfterRecording(wallet, 1);
    });

    expect(entries.map((entry) => entry.type)).toEqual(['credentialReceived']);
    expect(entries[0]?.payload).toEqual({ issuer: ISSUER, vct: CONFIGURATION_ID });
    expect(JSON.stringify(entries)).not.toContain('attacker-chosen-id');
  });
});
