/**
 * `presentPIDCredential` / `presentEAACredential` の、入力・設定の不足による失敗の `retriable`。
 *
 * どれも同じ入力・同じ依存でやり直しても通らないので `retriable: false`。呼び出し側が無駄に再試行しない。
 * 通信の失敗など、やり直しで直り得る失敗（`8035` の送信失敗、`10403` の記録失敗）は `true` のまま。
 */

import { describe, expect, test } from 'bun:test';
import { ErrorCodes, VericertsError } from '../../../../errors.js';
import type { PIDCredential } from '../../../../eudi/pid/index.js';
import { presentEAACredential, presentPIDCredential } from '../present.js';
import type { PresentDeps } from '../types.js';
import {
  buildRequestURI,
  createSubmitStub,
  EAA_VCT,
  eaaCredential,
  holderSigner,
  pidCredential,
  presentDeps,
} from './presentation-fixtures.js';

async function rejection(promise: Promise<unknown>): Promise<VericertsError> {
  const error = await promise.then(
    () => undefined,
    (caught: unknown) => caught,
  );
  if (!(error instanceof VericertsError)) {
    throw new Error('should reject with a VericertsError');
  }
  return error;
}

describe('入力・設定の不足による提示の失敗は retriable: false', () => {
  test('raw の無い Credential は 8035（missing_raw_credential）', async () => {
    const stub = createSubmitStub();
    const { raw: _omitted, ...withoutRaw } = pidCredential();
    const error = await rejection(
      presentPIDCredential(
        buildRequestURI(),
        ['family_name'],
        withoutRaw as PIDCredential,
        presentDeps(stub.fetchImpl),
      ),
    );
    expect(error.code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect(error.context).toEqual({ reason: 'missing_raw_credential' });
    expect(error.retriable).toBe(false);
    expect(stub.calls).toHaveLength(0);
  });

  test('kid の無い signer は 8035（missing_holder_key_id）', async () => {
    const stub = createSubmitStub();
    const { kid: _omitted, ...withoutKid } = holderSigner();
    const error = await rejection(
      presentEAACredential(buildRequestURI(), EAA_VCT, [eaaCredential()], {
        ...presentDeps(stub.fetchImpl),
        signer: withoutKid as PresentDeps['signer'],
      }),
    );
    expect(error.code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect(error.context).toEqual({ reason: 'missing_holder_key_id' });
    expect(error.retriable).toBe(false);
    expect(stub.calls).toHaveLength(0);
  });

  test('signer の無い依存は 8035（missing_signer）', async () => {
    const stub = createSubmitStub();
    const { signer: _omitted, ...withoutSigner } = presentDeps(stub.fetchImpl);
    const error = await rejection(
      presentPIDCredential(
        buildRequestURI(),
        ['family_name'],
        pidCredential(),
        withoutSigner as PresentDeps,
      ),
    );
    expect(error.code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect(error.context).toEqual({ reason: 'missing_signer' });
    expect(error.retriable).toBe(false);
    expect(stub.calls).toHaveLength(0);
  });

  test('WUA の組み立て関数が無い依存は 10101（wallet_attestation_unavailable）', async () => {
    const stub = createSubmitStub();
    const { buildWalletAttestation: _omitted, ...withoutBuilder } = presentDeps(stub.fetchImpl);
    const error = await rejection(
      presentPIDCredential(
        buildRequestURI(),
        ['family_name'],
        pidCredential(),
        withoutBuilder as PresentDeps,
      ),
    );
    expect(error.code).toBe(ErrorCodes.WUA_FETCH_FAILED);
    expect(error.context).toEqual({ reason: 'wallet_attestation_unavailable' });
    expect(error.retriable).toBe(false);
    expect(stub.calls).toHaveLength(0);
  });
});
