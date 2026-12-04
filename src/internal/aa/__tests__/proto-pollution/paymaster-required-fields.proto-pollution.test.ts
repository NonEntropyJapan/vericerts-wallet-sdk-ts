/**
 * Paymaster の**必須**フィールド（`paymaster` / `paymasterData`）の `Object.prototype` 汚染耐性テスト。
 *
 * 独自の `PaymasterClient` seam は `normalizePaymasterFields` を通さずに通常のオブジェクトを返せる。
 * 必須フィールドをプロトタイプ鎖で読むと、それを own に持たない応答でも攻撃者の paymaster アドレスが
 * UserOperation に入り、署名対象になる。own に無い必須フィールドは継承値を使わず `1021` で拒否する。
 */

import { describe, expect, it } from 'bun:test';
import {
  withPollutedPrototype,
  withPollutedPrototypeAsync,
} from '../../../__tests__/prototype-pollution.fixtures.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import {
  normalizePaymasterFields,
  type PaymasterClient,
  type PaymasterFields,
  sponsorUserOperation,
} from '../../paymaster.js';
import type { Hex } from '../../types.js';
import { buildUserOperation } from '../../user-operation.js';

const SENDER = '0x1111111111111111111111111111111111111111' as Hex;
const PAYMASTER = '0x2222222222222222222222222222222222222222' as Hex;
const ATTACKER = '0x3333333333333333333333333333333333333333' as Hex;

const userOp = buildUserOperation({ sender: SENDER, nonce: 0n, callData: '0xdeadbeef' });

/** どちらの段階でも同じ fields を返す独自の PaymasterClient。 */
function clientReturning(fields: object): PaymasterClient {
  return {
    async getPaymasterStubData() {
      return fields as PaymasterFields;
    },
    async getPaymasterData() {
      return fields as PaymasterFields;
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

describe('applyPaymasterFields の必須フィールドの Object.prototype 汚染耐性', () => {
  it.each([
    ['paymaster', { paymasterData: '0x' }, { paymaster: ATTACKER }],
    ['paymasterData', { paymaster: PAYMASTER }, { paymasterData: '0xbad0' }],
  ])('own に %s を持たない fields は継承値を使わず 1021 で拒否する', async (_key, fields, pollution) => {
    for (const stub of [true, false]) {
      await expectChainSubmitFailed(
        withPollutedPrototypeAsync(pollution, () =>
          sponsorUserOperation(clientReturning(fields), userOp, 1, { stub }),
        ),
      );
    }
  });

  it('own の必須フィールドが文字列でなければ 1021 で拒否する', async () => {
    await expectChainSubmitFailed(
      sponsorUserOperation(clientReturning({ paymaster: null, paymasterData: '0x' }), userOp, 1),
    );
  });

  it('汚染が無くても必須フィールドの欠落は 1021 で拒否する', async () => {
    await expectChainSubmitFailed(
      sponsorUserOperation(clientReturning({ paymasterData: '0x' }), userOp, 1),
    );
  });

  it('own に持つ必須フィールドは汚染下でも従来どおり使う（正常系）', async () => {
    const sponsored = await withPollutedPrototypeAsync(
      { paymaster: ATTACKER, paymasterData: '0xbad0' },
      () =>
        sponsorUserOperation(
          clientReturning({ paymaster: PAYMASTER, paymasterData: '0x' }),
          userOp,
          1,
        ),
    );
    expect(sponsored.paymaster).toBe(PAYMASTER);
    expect(sponsored.paymasterData).toBe('0x');
  });
});

describe('normalizePaymasterFields の必須フィールドの Object.prototype 汚染耐性', () => {
  /** 同期処理が VericertsError（code 1021）を投げることを検証する。 */
  function expectThrowsChainSubmitFailed(fn: () => unknown): void {
    let error: unknown;
    try {
      fn();
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(VericertsError);
    expect((error as VericertsError).code).toBe(ErrorCodes.CHAIN_SUBMIT_FAILED);
  }

  it.each([
    ['paymaster', { paymasterData: '0x' }, { paymaster: ATTACKER }],
    ['paymasterData', { paymaster: PAYMASTER }, { paymasterData: '0xbad0' }],
  ])('own に %s を持たない応答は継承値を使わず 1021 で拒否する', (_key, response, pollution) => {
    expectThrowsChainSubmitFailed(() =>
      withPollutedPrototype(pollution, () => normalizePaymasterFields(response)),
    );
  });

  it('own に持つ必須フィールドは汚染下でも従来どおり使う（正常系）', () => {
    const fields = withPollutedPrototype({ paymaster: ATTACKER, paymasterData: '0xbad0' }, () =>
      normalizePaymasterFields({ paymaster: PAYMASTER, paymasterData: '0x' }),
    );
    expect(fields).toEqual({ paymaster: PAYMASTER, paymasterData: '0x' });
  });
});
