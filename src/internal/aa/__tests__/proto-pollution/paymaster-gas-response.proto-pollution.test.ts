/**
 * Paymaster / Bundler 応答の任意ガス値の `Object.prototype` 汚染耐性テスト。
 *
 * `normalizePaymasterFields` と `estimateUserOperationGas` は seam 応答の任意フィールド
 * （`paymasterVerificationGasLimit` / `paymasterPostOpGasLimit`）を読む。これをプロトタイプ鎖で読むと、
 * それらを**返さない**正当な応答でも汚染値が結果へ生え、署名対象のガス上限に入る。
 *
 * 汚染値は上限以下の hex 文字列にしてある。`assertGasWithinLimits` が継承値まで読む実装
 * でも上限検査の 1021 で落ちず、結果にキーが生えるかどうかだけを確かめられるようにするため。
 */

import { describe, expect, it } from 'bun:test';
import {
  withPollutedPrototype,
  withPollutedPrototypeAsync,
} from '../../../__tests__/prototype-pollution.fixtures.js';
import { type BundlerRpc, estimateUserOperationGas } from '../../bundler.js';
import { normalizePaymasterFields } from '../../paymaster.js';
import type { Hex } from '../../types.js';
import { buildUserOperation } from '../../user-operation.js';

const PAYMASTER = '0x2222222222222222222222222222222222222222' as Hex;

const POLLUTION = {
  paymasterVerificationGasLimit: '0x3039',
  paymasterPostOpGasLimit: '0x1a85',
};

const GAS_KEYS = ['paymasterVerificationGasLimit', 'paymasterPostOpGasLimit'];

const userOp = buildUserOperation({
  sender: '0x1111111111111111111111111111111111111111' as Hex,
  nonce: 0n,
  callData: '0xdeadbeef',
  callGasLimit: 100n,
  verificationGasLimit: 200n,
  preVerificationGas: 300n,
  maxFeePerGas: 2n,
});

function fakeRpc(response: Record<string, unknown>): BundlerRpc {
  return { request: async () => response } as BundlerRpc;
}

/** 汚染中に読むと継承値が見えるため、汚染解除後に own キーだけで判定する。 */
function ownGasKeys(result: object): string[] {
  return GAS_KEYS.filter((key) => Object.hasOwn(result, key));
}

describe('Paymaster / Bundler 応答の任意ガス値の Object.prototype 汚染耐性', () => {
  it('normalizePaymasterFields: 継承したガス値を結果へ載せない', () => {
    const result = withPollutedPrototype(POLLUTION, () =>
      normalizePaymasterFields({ paymaster: PAYMASTER, paymasterData: '0x' }),
    );
    expect(ownGasKeys(result)).toEqual([]);
  });

  it('estimateUserOperationGas: 継承したガス値を結果へ載せない', async () => {
    const rpc = fakeRpc({
      preVerificationGas: '0x1',
      verificationGasLimit: '0x1',
      callGasLimit: '0x1',
    });
    const result = await withPollutedPrototypeAsync(POLLUTION, () =>
      estimateUserOperationGas(rpc, userOp),
    );
    expect(ownGasKeys(result)).toEqual([]);
  });

  it('自身に持つガス値は従来どおり bigint に変換する（正常系）', async () => {
    const fields = normalizePaymasterFields({
      paymaster: PAYMASTER,
      paymasterData: '0x',
      paymasterVerificationGasLimit: '0xa',
      paymasterPostOpGasLimit: '0x14',
    });
    expect(fields.paymasterVerificationGasLimit).toBe(10n);
    expect(fields.paymasterPostOpGasLimit).toBe(20n);

    const estimate = await estimateUserOperationGas(
      fakeRpc({
        preVerificationGas: '0x1',
        verificationGasLimit: '0x1',
        callGasLimit: '0x1',
        paymasterVerificationGasLimit: '0xa',
        paymasterPostOpGasLimit: '0x14',
      }),
      userOp,
    );
    expect(estimate.paymasterVerificationGasLimit).toBe(10n);
    expect(estimate.paymasterPostOpGasLimit).toBe(20n);
  });
});
