/**
 * `Wallet.receivePID` / `receiveEAA` の Key Attestation（HAIP 1.0 §4.5.1）。
 *
 * `opts.keyAttestationProvider`（クラスインスタンスのプロトタイプメソッドを含む。元の `opts` が `this`）が受領フローへ
 * 渡る。`Object.prototype` 由来の値は `8010`（`invalid_receive_deps`）で通信前に拒否する。
 */

import { afterEach, describe, expect, it } from 'bun:test';
import { base64urlnopad } from '@scure/base';
import { buildKeyAttestation } from '../../../internal/auth/oid4vci/__tests__/key-attestation-fixtures.js';
import { ErrorCodes } from '../../../internal/errors.js';
import { PID_VCT } from '../../../internal/eudi/pid/index.js';
import {
  buildSdJwtVc,
  CREDENTIAL_URL,
  createStub,
  offerURI,
  setupWallet,
  TOKEN_URL,
  VALID_PID_CLAIMS,
} from './eudi-fixtures.js';

const proto = Object.prototype as unknown as Record<string, unknown>;

function credentialJwtHeader(stub: ReturnType<typeof createStub>): Record<string, unknown> {
  const body = JSON.parse(stub.calls.find((c) => c.url === CREDENTIAL_URL)?.body ?? '{}') as {
    proof: { jwt: string };
  };
  return JSON.parse(
    new TextDecoder().decode(base64urlnopad.decode(body.proof.jwt.split('.')[0] ?? '')),
  ) as Record<string, unknown>;
}

describe('Wallet.receivePID: Key Attestation', () => {
  afterEach(() => {
    delete proto.keyAttestationProvider;
  });

  it('クラスインスタンスの keyAttestationProvider が呼ばれ、jwt proof のヘッダ key_attestation に載る', async () => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS), {}, 'Bearer', {
      jwt: { key_attestations_required: {} },
    });
    const wallet = await setupWallet({ eudiFetchImpl: stub.fetchImpl });
    class Opts {
      readonly receivers: unknown[] = [];
      keyAttestationProvider(ctx: {
        attestedKeys: readonly Record<string, unknown>[];
        nonce?: string;
      }): string {
        this.receivers.push(this);
        return buildKeyAttestation(ctx.attestedKeys[0] as never, ctx.nonce);
      }
    }
    const opts = new Opts();
    await wallet.receivePID(offerURI(), opts);
    expect(opts.receivers).toEqual([opts]);
    expect(typeof credentialJwtHeader(stub).key_attestation).toBe('string');
  });

  it('key_attestations_required なのに provider が無ければ Token Request の前に 8020 key_attestation_required', async () => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS), {}, 'Bearer', {
      jwt: { key_attestations_required: {} },
    });
    const wallet = await setupWallet({ eudiFetchImpl: stub.fetchImpl });
    await expect(wallet.receivePID(offerURI())).rejects.toMatchObject({
      code: ErrorCodes.CREDENTIAL_REQUEST_FAILED,
      context: { reason: 'key_attestation_required' },
    });
    expect(stub.calls.some((c) => c.url === TOKEN_URL)).toBe(false);
  });

  it('汚染された Object.prototype.keyAttestationProvider は 8010 invalid_receive_deps（通信前）', async () => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
    const wallet = await setupWallet({ eudiFetchImpl: stub.fetchImpl });
    proto.keyAttestationProvider = () => 'polluted';
    await expect(wallet.receivePID(offerURI())).rejects.toMatchObject({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      context: { reason: 'invalid_receive_deps' },
    });
    expect(stub.calls).toHaveLength(0);
  });
});
