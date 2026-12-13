/**
 * `Wallet.receiveCredential` の `credentialReceived` Dashboard ログ記録。
 *
 * 受領に成功した VC が署名付きの `credentialReceived`（`issuer` / `vct`。クレーム値なし）を記録すること、
 * 受領に失敗した VC は記録されないことを固定する。
 */

import { describe, expect, it } from 'bun:test';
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
import type { Wallet } from '../../types.js';
import { setupWallet } from './receive-credential-fixtures.js';

async function exportedEntries(wallet: Wallet): Promise<Record<string, unknown>[]> {
  const text = await (await wallet.exportDashboardLog()).text();
  const lines = text.split('\n').map((line) => JSON.parse(line) as Record<string, unknown>);
  return lines.slice(0, -1);
}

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

    const entries = await exportedEntries(wallet);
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
});
