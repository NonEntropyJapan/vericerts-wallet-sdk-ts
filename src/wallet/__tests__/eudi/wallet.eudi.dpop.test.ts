/**
 * `Wallet.receivePID` / `receiveEAA` の DPoP（HAIP 1.0 §4）。
 *
 * - `opts.createDpopProof`（クラスインスタンスのプロトタイプメソッドを含む）が Token / Credential に配線される
 *   （元の `opts` が `this`）。
 * - `opts.profile: 'haip'` で `createDpopProof` が無ければ、通信前に `8010`（`dpop_proof_required`）。
 *   未知の値は `3002`（`unknown_profile`）。
 * - `Object.prototype` 由来の `createDpopProof` / `profile` は、`profile` の有無によらず `8010`
 *   （`invalid_receive_deps`）で通信前に拒否する。
 */

import { afterEach, describe, expect, it } from 'bun:test';
import { ErrorCodes } from '../../../internal/errors.js';
import { createRecordCatalogueSource, PID_VCT } from '../../../internal/eudi/pid/index.js';
import {
  buildSdJwtVc,
  CATALOGUE_ENTRY,
  CREDENTIAL_URL,
  createStub,
  EAA_CLAIMS,
  EAA_VCT,
  NONCE_URL,
  offerURI,
  setupWallet,
  TOKEN_URL,
  VALID_PID_CLAIMS,
} from './eudi-fixtures.js';

/** プロトタイプメソッドで DPoP proof を作るクラス（`this` を記録する）。 */
class DpopOpts {
  readonly receivers: unknown[] = [];
  createDpopProof(htu: string): string {
    this.receivers.push(this);
    return `proof(${htu})`;
  }
}

const proto = Object.prototype as unknown as Record<string, unknown>;

describe('Wallet.receivePID: DPoP', () => {
  afterEach(() => {
    delete proto.createDpopProof;
    delete proto.profile;
  });

  it('クラスインスタンスの createDpopProof が Token / Credential に付き、this は元のインスタンス', async () => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS), {}, 'DPoP');
    const wallet = await setupWallet({ eudiFetchImpl: stub.fetchImpl });
    const opts = new DpopOpts();

    await wallet.receivePID(offerURI(), opts);

    const header = (url: string): string | undefined =>
      stub.calls.find((c) => c.url === url)?.headers.DPoP;
    expect(header(TOKEN_URL)).toBe(`proof(${TOKEN_URL})`);
    expect(header(CREDENTIAL_URL)).toBe(`proof(${CREDENTIAL_URL})`);
    expect(header(NONCE_URL)).toBeUndefined();
    expect(opts.receivers.length).toBeGreaterThan(0);
    for (const receiver of opts.receivers) {
      expect(receiver).toBe(opts);
    }
  });

  it("profile: 'haip' で createDpopProof を渡さなければ通信前に 8010 dpop_proof_required", async () => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
    const wallet = await setupWallet({ eudiFetchImpl: stub.fetchImpl });
    await expect(wallet.receivePID(offerURI(), { profile: 'haip' })).rejects.toMatchObject({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      context: { reason: 'dpop_proof_required' },
    });
    expect(stub.calls).toHaveLength(0);
  });

  it("profile: 'haip' で createDpopProof を渡せば受領できる", async () => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS), {}, 'DPoP');
    const wallet = await setupWallet({ eudiFetchImpl: stub.fetchImpl });
    const pid = await wallet.receivePID(offerURI(), {
      profile: 'haip',
      createDpopProof: (htu) => `proof(${htu})`,
    });
    expect(pid.vct).toBe(PID_VCT);
    expect(stub.calls.find((c) => c.url === CREDENTIAL_URL)?.headers.DPoP).toBe(
      `proof(${CREDENTIAL_URL})`,
    );
  });

  it.each([
    ['HAIP', 'HAIP'],
    ['foo', 'foo'],
  ])('未知の profile=%s は通信前に 3002 unknown_profile', async (_l, profile) => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
    const wallet = await setupWallet({ eudiFetchImpl: stub.fetchImpl });
    await expect(
      wallet.receivePID(offerURI(), { profile, createDpopProof: () => 'p' } as never),
    ).rejects.toMatchObject({
      code: ErrorCodes.VC_SCHEMA_INVALID,
      context: { reason: 'unknown_profile' },
    });
    expect(stub.calls).toHaveLength(0);
  });

  it('profile 未指定で createDpopProof も無ければ従来どおり Bearer で受領できる', async () => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
    const wallet = await setupWallet({ eudiFetchImpl: stub.fetchImpl });
    await wallet.receivePID(offerURI());
    expect(stub.calls.find((c) => c.url === TOKEN_URL)?.headers.DPoP).toBeUndefined();
    expect(stub.calls.find((c) => c.url === CREDENTIAL_URL)?.headers.DPoP).toBeUndefined();
  });

  it.each([
    ['profile あり', { profile: 'haip' as const }],
    ['profile なし', {}],
  ])('汚染された Object.prototype.createDpopProof は %s でも 8010 invalid_receive_deps（通信前）', async (_l, own) => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS), {}, 'DPoP');
    const wallet = await setupWallet({ eudiFetchImpl: stub.fetchImpl });
    proto.createDpopProof = () => 'polluted';
    await expect(wallet.receivePID(offerURI(), own)).rejects.toMatchObject({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      context: { reason: 'invalid_receive_deps' },
    });
    expect(stub.calls).toHaveLength(0);
  });

  it('汚染された Object.prototype.profile は指定していない呼び出しを HAIP 扱いにせず 8010 invalid_receive_deps', async () => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
    const wallet = await setupWallet({ eudiFetchImpl: stub.fetchImpl });
    proto.profile = 'haip';
    await expect(wallet.receivePID(offerURI())).rejects.toMatchObject({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      context: { reason: 'invalid_receive_deps' },
    });
    expect(stub.calls).toHaveLength(0);
  });
});

describe('Wallet.receiveEAA: DPoP', () => {
  afterEach(() => {
    delete proto.createDpopProof;
  });

  it('createDpopProof を渡せば Token / Credential に proof が付く', async () => {
    const stub = createStub(buildSdJwtVc(EAA_VCT, EAA_CLAIMS), {}, 'DPoP');
    const wallet = await setupWallet({
      eudiFetchImpl: stub.fetchImpl,
      eudiCatalogue: createRecordCatalogueSource({ [EAA_VCT]: CATALOGUE_ENTRY }),
    });
    await wallet.receiveEAA(offerURI(EAA_VCT), { createDpopProof: (htu) => `proof(${htu})` });
    expect(stub.calls.find((c) => c.url === TOKEN_URL)?.headers.DPoP).toBe(`proof(${TOKEN_URL})`);
    expect(stub.calls.find((c) => c.url === CREDENTIAL_URL)?.headers.DPoP).toBe(
      `proof(${CREDENTIAL_URL})`,
    );
  });

  it("profile: 'haip' で createDpopProof が無ければ通信前に 8010 dpop_proof_required", async () => {
    const stub = createStub(buildSdJwtVc(EAA_VCT, EAA_CLAIMS));
    const wallet = await setupWallet({
      eudiFetchImpl: stub.fetchImpl,
      eudiCatalogue: createRecordCatalogueSource({ [EAA_VCT]: CATALOGUE_ENTRY }),
    });
    await expect(wallet.receiveEAA(offerURI(EAA_VCT), { profile: 'haip' })).rejects.toMatchObject({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      context: { reason: 'dpop_proof_required' },
    });
    expect(stub.calls).toHaveLength(0);
  });

  it('汚染された Object.prototype.createDpopProof は 8010 invalid_receive_deps', async () => {
    const stub = createStub(buildSdJwtVc(EAA_VCT, EAA_CLAIMS));
    const wallet = await setupWallet({
      eudiFetchImpl: stub.fetchImpl,
      eudiCatalogue: createRecordCatalogueSource({ [EAA_VCT]: CATALOGUE_ENTRY }),
    });
    proto.createDpopProof = () => 'polluted';
    await expect(wallet.receiveEAA(offerURI(EAA_VCT))).rejects.toMatchObject({
      context: { reason: 'invalid_receive_deps' },
    });
    expect(stub.calls).toHaveLength(0);
  });
});
