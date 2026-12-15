/**
 * `Wallet.receiveCredential` の呼び出し単位プロファイル `profile: 'haip'`（HAIP 1.0 §4）。
 *
 * `profile` と `createDpopProof` は `opts` から own 限定 / プロトタイプメソッド可で読み、ファサードへ渡る。
 * 拒否（`8010` `dpop_proof_required` / `3002` `unknown_profile`）は Offer の取得・Metadata 取得を含む通信の前。
 */

import { describe, expect, it } from 'bun:test';
import {
  CREDENTIAL_URL,
  createStubFetch,
  credentialResponse,
  ISSUER_METADATA_URL,
  issuerMetadataResponse,
  preAuthorizedOfferURI,
  type StubFetch,
  TOKEN_URL,
  tokenResponse,
} from '../../../../internal/auth/oid4vci/facade/__tests__/facade-fixtures.js';
import { ErrorCodes } from '../../../../internal/errors.js';
import { setupWallet } from '../receive-credential-fixtures.js';

function stub(): StubFetch {
  return createStubFetch({
    [ISSUER_METADATA_URL]: () => issuerMetadataResponse(),
    [TOKEN_URL]: tokenResponse('DPoP'),
    [CREDENTIAL_URL]: credentialResponse,
  });
}

/** プロトタイプメソッドの `createDpopProof` と own の `profile` を持つクラス。 */
class HaipOpts {
  readonly profile = 'haip' as const;
  readonly verifyReceived = (): void => {};
  constructor(readonly fetchImpl: StubFetch['fetchImpl']) {}
  createDpopProof(htu: string): string {
    return `proof(${htu})`;
  }
}

describe("Wallet.receiveCredential: profile: 'haip'", () => {
  it('createDpopProof が無ければ通信前に 8010 dpop_proof_required（SDK は既定の鍵を作らない）', async () => {
    const s = stub();
    const wallet = await setupWallet();
    await expect(
      wallet.receiveCredential(preAuthorizedOfferURI(), {
        profile: 'haip',
        fetchImpl: s.fetchImpl,
      }),
    ).rejects.toMatchObject({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      context: { reason: 'dpop_proof_required' },
    });
    expect(s.calls).toHaveLength(0);
  });

  it('クラスインスタンスの createDpopProof（プロトタイプメソッド）を渡せば受領でき、Token / Credential に proof が付く', async () => {
    const s = stub();
    const wallet = await setupWallet();
    await wallet.receiveCredential(preAuthorizedOfferURI(), new HaipOpts(s.fetchImpl));
    expect(s.callTo(TOKEN_URL)?.headers.DPoP).toBe(`proof(${TOKEN_URL})`);
    expect(s.callTo(CREDENTIAL_URL)?.headers.DPoP).toBe(`proof(${CREDENTIAL_URL})`);
  });

  it.each([
    ['HAIP', 'HAIP'],
    ['foo', 'foo'],
  ])('未知の profile=%s は通信前に 3002 unknown_profile', async (_l, profile) => {
    const s = stub();
    const wallet = await setupWallet();
    await expect(
      wallet.receiveCredential(preAuthorizedOfferURI(), {
        profile,
        createDpopProof: () => 'p',
        fetchImpl: s.fetchImpl,
      } as never),
    ).rejects.toMatchObject({
      code: ErrorCodes.VC_SCHEMA_INVALID,
      context: { reason: 'unknown_profile' },
    });
    expect(s.calls).toHaveLength(0);
  });
});
