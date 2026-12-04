/**
 * Bundler 応答の**必須**フィールドの `Object.prototype` 汚染耐性テスト。
 *
 * 既定の fetch アダプタは `parseJsonWithoutPrototype` で応答を組み立てるが、独自の `BundlerRpc` seam は
 * 通常のオブジェクトを返せる。必須フィールドをプロトタイプ鎖で読むと、それを own に持たない応答でも
 * 汚染値がガス推定値・transactionHash・userOpHash・success として採用される。own に無い必須フィールドは
 * 継承値を使わず `1021` で拒否する（`success` は own に `true` が無ければ失敗扱い）。
 */

import { describe, expect, it } from 'bun:test';
import { withPollutedPrototypeAsync } from '../../../__tests__/prototype-pollution.fixtures.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import {
  type BundlerRpc,
  estimateUserOperationGas,
  getUserOperationReceipt,
} from '../../bundler.js';
import type { Hex } from '../../types.js';
import { buildUserOperation } from '../../user-operation.js';

const USER_OP_HASH = `0x${'ab'.repeat(32)}` as Hex;
const TX_HASH = `0x${'cc'.repeat(32)}` as Hex;
const ATTACKER_TX_HASH = `0x${'ee'.repeat(32)}` as Hex;

const userOp = buildUserOperation({
  sender: '0x1111111111111111111111111111111111111111',
  nonce: 0n,
  callData: '0xdeadbeef',
});

/** 常に同じ応答を返す独自の BundlerRpc。 */
function rpcReturning(result: unknown): BundlerRpc {
  return {
    async request() {
      return result;
    },
  };
}

/** Promise が VericertsError（code 1021）で reject されることを検証する。 */
async function expectChainSubmitFailed(promise: Promise<unknown>): Promise<void> {
  const error = await promise.then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(VericertsError);
  expect((error as VericertsError).code).toBe(ErrorCodes.CHAIN_SUBMIT_FAILED);
}

/** `key` だけを除いた応答を返す。 */
function without(source: Readonly<Record<string, unknown>>, key: string): Record<string, unknown> {
  const copy = { ...source };
  delete copy[key];
  return copy;
}

describe('estimateUserOperationGas の必須フィールドの Object.prototype 汚染耐性', () => {
  const ESTIMATE = { preVerificationGas: '0x1', verificationGasLimit: '0x2', callGasLimit: '0x3' };

  it.each(
    Object.keys(ESTIMATE),
  )('own に %s を持たない応答は継承値を使わず 1021 で拒否する', async (key) => {
    await expectChainSubmitFailed(
      withPollutedPrototypeAsync({ [key]: '0x1' }, () =>
        estimateUserOperationGas(rpcReturning(without(ESTIMATE, key)), userOp),
      ),
    );
  });

  it('own に持つ推定値は汚染下でも従来どおり使う（正常系）', async () => {
    const estimate = await withPollutedPrototypeAsync({ callGasLimit: '0x9999' }, () =>
      estimateUserOperationGas(rpcReturning(ESTIMATE), userOp),
    );
    expect(estimate).toMatchObject({
      preVerificationGas: 1n,
      verificationGasLimit: 2n,
      callGasLimit: 3n,
    });
  });
});

describe('getUserOperationReceipt の必須フィールドの Object.prototype 汚染耐性', () => {
  const RECEIPT = {
    userOpHash: USER_OP_HASH,
    success: true,
    actualGasUsed: '0x1',
    actualGasCost: '0x2',
    transactionHash: TX_HASH,
  };

  it.each([
    ['userOpHash', USER_OP_HASH],
    ['transactionHash', ATTACKER_TX_HASH],
    ['actualGasUsed', '0x1'],
    ['actualGasCost', '0x2'],
  ])('own に %s を持たない応答は継承値を使わず 1021 で拒否する', async (key, polluted) => {
    await expectChainSubmitFailed(
      withPollutedPrototypeAsync({ [key]: polluted }, () =>
        getUserOperationReceipt(rpcReturning(without(RECEIPT, key)), USER_OP_HASH),
      ),
    );
  });

  it('own の receipt が transactionHash を持たなければ継承値を使わず 1021 で拒否する', async () => {
    await expectChainSubmitFailed(
      withPollutedPrototypeAsync({ transactionHash: ATTACKER_TX_HASH }, () =>
        getUserOperationReceipt(
          rpcReturning({ ...without(RECEIPT, 'transactionHash'), receipt: {} }),
          USER_OP_HASH,
        ),
      ),
    );
  });

  it('継承した receipt で own の transactionHash を上書きしない', async () => {
    const receipt = await withPollutedPrototypeAsync(
      { receipt: { transactionHash: ATTACKER_TX_HASH } },
      () => getUserOperationReceipt(rpcReturning(RECEIPT), USER_OP_HASH),
    );
    expect(receipt?.transactionHash).toBe(TX_HASH);
  });

  it('継承した success: true で失敗した UserOperation を成功扱いにしない', async () => {
    const receipt = await withPollutedPrototypeAsync({ success: true }, () =>
      getUserOperationReceipt(rpcReturning(without(RECEIPT, 'success')), USER_OP_HASH),
    );
    expect(receipt?.success).toBe(false);
  });

  it.each([
    ['文字列', 'not-an-object'],
    ['null', null],
  ])('own の receipt が%sのとき、top-level の transactionHash を使う', async (_label, receipt) => {
    const result = await getUserOperationReceipt(
      rpcReturning({ ...RECEIPT, receipt }),
      USER_OP_HASH,
    );
    expect(result?.transactionHash).toBe(TX_HASH);
  });

  it('汚染なしの標準形の応答（receipt.transactionHash と top-level の success / ガス）が通る', async () => {
    const { transactionHash: _unused, ...topLevel } = RECEIPT;
    const result = await getUserOperationReceipt(
      rpcReturning({ ...topLevel, receipt: { transactionHash: TX_HASH } }),
      USER_OP_HASH,
    );
    expect(result).toEqual({
      userOpHash: USER_OP_HASH,
      success: true,
      actualGasUsed: 1n,
      actualGasCost: 2n,
      transactionHash: TX_HASH,
    });
  });

  it('own に持つフィールドは汚染下でも従来どおり使う（正常系）', async () => {
    const receipt = await withPollutedPrototypeAsync({ transactionHash: ATTACKER_TX_HASH }, () =>
      getUserOperationReceipt(
        rpcReturning({
          ...without(RECEIPT, 'transactionHash'),
          receipt: { transactionHash: TX_HASH },
        }),
        USER_OP_HASH,
      ),
    );
    expect(receipt).toEqual({
      userOpHash: USER_OP_HASH,
      success: true,
      actualGasUsed: 1n,
      actualGasCost: 2n,
      transactionHash: TX_HASH,
    });
  });
});
