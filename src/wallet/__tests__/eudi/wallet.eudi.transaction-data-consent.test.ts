/**
 * `Wallet.presentPID` の `opts.consentedTransactionData`（Transaction Data の同意記録）。
 *
 * `createWallet` 経由（実 storage / 実鍵 / アクティブペルソナ）で、同意済み `transaction_data` を持つ
 * 提示が Dashboard ログへ署名付きの `transactionDataConsent` を 1 件記録してから送られること、
 * 記録に失敗した提示が `10403` で拒否されて何も送られないこと、`transaction_data` を持たない提示は
 * 記録しないことを確かめる。
 */

import { describe, expect, it } from 'bun:test';
import { base64urlnopad } from '@scure/base';
import { VericertsError } from '../../../internal/errors.js';
import { PID_VCT } from '../../../internal/eudi/pid/index.js';
import { MemoryStorage } from '../../../storage/storage.js';
import { createWallet } from '../../factory.js';
import type { Wallet } from '../../types.js';
import {
  buildSdJwtVc,
  createStub,
  offerURI,
  RESPONSE_URI,
  requestURI,
  type StubFetch,
  submittedVpToken,
  TEST_MNEMONIC,
  VALID_PID_CLAIMS,
  VERIFIER_CLIENT_ID,
} from './eudi-fixtures.js';

const NONCE = 'n-0S6_WzA2Mj-0123456789';
const PAYMENT = base64urlnopad.encode(
  new TextEncoder().encode(
    JSON.stringify({ type: 'payment', credential_ids: ['pid'], amount: '9999.00', payee: 'x' }),
  ),
);

/** `transaction_data` + `dcql_query` を持つ提示要求。 */
function transactionDataRequestURI(): string {
  const params = new URLSearchParams(requestURI().slice('openid4vp://?'.length));
  params.set('dcql_query', JSON.stringify({ credentials: [{ id: 'pid', format: 'dc+sd-jwt' }] }));
  params.set('transaction_data', JSON.stringify([PAYMENT]));
  return `openid4vp://?${params.toString()}`;
}

/** 失敗を注入できる storage。`failWrites` が真の間、`set` が失敗する。 */
class FlakyStorage extends MemoryStorage {
  failWrites = false;
  override async set(key: string, value: Uint8Array): Promise<void> {
    if (this.failWrites) {
      throw new Error('storage quota exceeded: secret-detail');
    }
    return super.set(key, value);
  }
}

async function setup(): Promise<{
  wallet: Wallet;
  storage: FlakyStorage;
  calls: StubFetch['calls'];
}> {
  const storage = new FlakyStorage();
  const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
  const wallet = await createWallet({ storage, eudiFetchImpl: stub.fetchImpl });
  await wallet.importMnemonic(TEST_MNEMONIC);
  const persona = await wallet.createPersona();
  await wallet.setActivePersona(persona.id);
  await wallet.receivePID(offerURI());
  return { wallet, storage, calls: stub.calls };
}

/**
 * エクスポートした Dashboard ログのエントリ（末尾の Merkle ルート行を除く）。
 *
 * `setup` の `receivePID` が記録する `credentialReceived` は本テストの対象外なので除く。
 */
async function exportedEntries(wallet: Wallet): Promise<Record<string, unknown>[]> {
  const text = await (await wallet.exportDashboardLog()).text();
  const lines = text.split('\n').map((line) => JSON.parse(line) as Record<string, unknown>);
  return lines.slice(0, -1).filter((entry) => entry.type !== 'credentialReceived');
}

describe('Wallet.presentPID: opts.consentedTransactionData', () => {
  it('同意を署名付きで 1 件記録してから送り、payload に本文は含まれず hash は KB-JWT と一致する', async () => {
    const { wallet, calls } = await setup();
    const before = calls.length;
    await wallet.presentPID(transactionDataRequestURI(), ['family_name'], {
      consentedTransactionData: [PAYMENT],
    });

    const submitted = calls.slice(before).filter((call) => call.url === RESPONSE_URI);
    expect(submitted).toHaveLength(1);
    const entries = await exportedEntries(wallet);
    expect(entries.map((entry) => entry.type)).toEqual(['transactionDataConsent']);
    const entry = entries[0] as Record<string, unknown>;
    const payload = entry.payload as Record<string, unknown>;
    expect(payload.clientId).toBe(VERIFIER_CLIENT_ID);
    expect(payload.nonce).toBe(NONCE);
    expect(payload.transactionDataTypes).toEqual(['payment']);
    expect(JSON.stringify(payload)).not.toContain('9999.00');
    const vpToken = submittedVpToken(submitted[0]);
    const kb = (vpToken.match(/~([^~]*)$/)?.[1] ?? '').split('.')[1] as string;
    const kbPayload = JSON.parse(new TextDecoder().decode(base64urlnopad.decode(kb)));
    expect(payload.transactionDataHashes).toEqual(kbPayload.transaction_data_hashes);
  });

  it('記録に失敗したら 10403 で拒否し、vp_token を送らず、原因の本文を載せない', async () => {
    const { wallet, storage, calls } = await setup();
    const before = calls.length;
    storage.failWrites = true;
    let thrown: unknown;
    try {
      await wallet.presentPID(transactionDataRequestURI(), ['family_name'], {
        consentedTransactionData: [PAYMENT],
      });
    } catch (error) {
      thrown = error;
    }
    storage.failWrites = false;
    expect(thrown).toBeInstanceOf(VericertsError);
    expect((thrown as VericertsError).code).toBe('10403');
    expect((thrown as VericertsError).context).toEqual({ reason: 'consent_log_append_failed' });
    expect(JSON.stringify((thrown as VericertsError).context)).not.toContain('secret-detail');
    expect(calls.slice(before).filter((call) => call.url === RESPONSE_URI)).toHaveLength(0);
    expect(await exportedEntries(wallet)).toEqual([]);
  });

  it('transaction_data を持たない提示は記録せず従来どおり送る', async () => {
    const { wallet, calls } = await setup();
    const before = calls.length;
    await wallet.presentPID(requestURI(), ['family_name']);
    expect(calls.slice(before).filter((call) => call.url === RESPONSE_URI)).toHaveLength(1);
    expect(await exportedEntries(wallet)).toEqual([]);
  });

  it('consentedTransactionData を渡さない従来の呼び出しは 10402 のまま（記録しない）', async () => {
    const { wallet } = await setup();
    let thrown: unknown;
    try {
      await wallet.presentPID(transactionDataRequestURI(), ['family_name']);
    } catch (error) {
      thrown = error;
    }
    expect((thrown as VericertsError).code).toBe('10402');
    expect(await exportedEntries(wallet)).toEqual([]);
  });
});
