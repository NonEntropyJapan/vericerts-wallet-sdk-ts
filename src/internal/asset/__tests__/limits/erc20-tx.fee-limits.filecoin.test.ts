/**
 * EOA 送金の `gasLimit` 上限のチェーン別設定（Filecoin FEVM = chainId 314 だけ 100M）。
 *
 * 他のチェーンは従来どおり 10M。`chainId` が不正（数値でない・安全な整数でない・`tx` に own で無い）ときは
 * 上限を広げる方向へ倒さず 10M を使う。総手数料上限（`gasLimit × gasPrice`）と `gasPrice` の上限は 314 でも効く。
 */

import { describe, expect, test } from 'bun:test';
import { withPollutedPrototypeAsync } from '../../../__tests__/prototype-pollution.fixtures.js';
import { MAX_CALL_GAS_LIMIT } from '../../../aa/gas-limits.js';
import type { Signer } from '../../../keymanager/keymanager.js';
import {
  buildTransferTx,
  signAndSendTransaction,
  type TransactionRequest,
  type TxSerializer,
} from '../../erc20-tx.js';
import { MAX_GAS_PRICE_WEI, MAX_TX_GAS_LIMIT } from '../../tx-fee-limits.js';
import { fakeCallSource, fakeCodec } from '../erc20/erc20-tx.fakes.js';

const TOKEN = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
const TO = '0x70997970C51812dc3A010C7d01b50e0d17dc79C8';
const FROM = '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266';
const GWEI = 1_000_000_000n;
const FILECOIN_LIMIT = 100_000_000n;

function build(
  chainId: unknown,
  params: { gasLimit: bigint; gasPrice: bigint },
  maxTotalCostWei?: bigint,
) {
  const { codec } = fakeCodec();
  const { callSource } = fakeCallSource({ nonce: 1, ...params });
  return buildTransferTx(chainId as number, FROM, TO, 1n, TOKEN, {
    codec,
    callSource,
    maxTotalCostWei,
  });
}

function signDeps(maxTotalCostWei?: bigint) {
  let signCalls = 0;
  const signer: Signer = {
    async sign() {
      signCalls += 1;
      return new Uint8Array(65);
    },
    publicKey: () => new Uint8Array(33),
    address: () => FROM,
  };
  const serializer: TxSerializer = {
    serializeUnsigned: () => new Uint8Array([1]),
    assembleSigned: () => '0xRAW',
  };
  const { callSource, sent } = fakeCallSource(undefined, '0xHASH');
  return {
    deps: { signer, callSource, serializer, maxTotalCostWei },
    signCalls: () => signCalls,
    sent,
  };
}

function txOf(chainId: unknown, gasLimit: bigint, gasPrice: bigint = GWEI): TransactionRequest {
  return {
    to: TOKEN,
    value: 0n,
    data: '0xa9059cbb',
    gasLimit,
    gasPrice,
    nonce: 7,
    chainId: chainId as number,
  };
}

const GAS_LIMIT_EXCEEDED = { code: '1021', context: { phase: 'gas_limit_exceeded' } };

describe('chainId 314（Filecoin）: gasLimit 上限は 100M', () => {
  test.each([
    ['10M + 1', MAX_TX_GAS_LIMIT + 1n],
    ['Calibration 実測級（ERC-20 transfer 約 4.5M）の 3 倍', 13_500_000n],
    ['100M ちょうど', FILECOIN_LIMIT],
  ])('buildTransferTx: gasLimit %s は受理する', async (_label, gasLimit) => {
    const tx = await build(314, { gasLimit, gasPrice: GWEI });
    expect(tx.gasLimit).toBe(gasLimit);
    expect(tx.chainId).toBe(314);
  });

  test.each([
    ['10M + 1', MAX_TX_GAS_LIMIT + 1n],
    ['100M ちょうど', FILECOIN_LIMIT],
  ])('signAndSendTransaction: gasLimit %s は署名・送信される', async (_label, gasLimit) => {
    const d = signDeps();
    await expect(signAndSendTransaction(txOf(314, gasLimit), d.deps)).resolves.toBe('0xHASH');
    expect(d.signCalls()).toBe(1);
    expect(d.sent).toHaveLength(1);
  });

  test('buildTransferTx: gasLimit 100M + 1 は 1021 gas_limit_exceeded で拒否する', async () => {
    await expect(build(314, { gasLimit: FILECOIN_LIMIT + 1n, gasPrice: 1n })).rejects.toMatchObject(
      GAS_LIMIT_EXCEEDED,
    );
  });

  test('signAndSendTransaction: gasLimit 100M + 1 は署名も送信もせず 1021 で拒否する', async () => {
    const d = signDeps();
    await expect(
      signAndSendTransaction(txOf(314, FILECOIN_LIMIT + 1n, 1n), d.deps),
    ).rejects.toMatchObject(GAS_LIMIT_EXCEEDED);
    expect(d.signCalls()).toBe(0);
    expect(d.sent).toHaveLength(0);
  });

  test('総手数料上限（gasLimit × gasPrice ≤ 1 ネイティブトークン）は 314 でも効く', async () => {
    // 100M gas × 10 gwei = 1 トークンちょうどは受理、100M gas × 10 gwei + 1 wei 超は拒否。
    await expect(
      build(314, { gasLimit: FILECOIN_LIMIT, gasPrice: 10n * GWEI }),
    ).resolves.toBeDefined();
    await expect(
      build(314, { gasLimit: FILECOIN_LIMIT, gasPrice: 10n * GWEI + 1n }),
    ).rejects.toMatchObject({ code: '1021', context: { phase: 'gas_cost_exceeded' } });
    const d = signDeps();
    await expect(
      signAndSendTransaction(txOf(314, FILECOIN_LIMIT, 11n * GWEI), d.deps),
    ).rejects.toMatchObject({ code: '1021', context: { phase: 'gas_cost_exceeded' } });
    expect(d.signCalls()).toBe(0);
  });

  test('呼び出し側の maxTotalCostWei による上書きも 314 で効く', async () => {
    const gasLimit = 20_000_000n;
    const cost = gasLimit * GWEI;
    await expect(build(314, { gasLimit, gasPrice: GWEI }, cost)).resolves.toBeDefined();
    await expect(build(314, { gasLimit, gasPrice: GWEI }, cost - 1n)).rejects.toMatchObject({
      code: '1021',
      context: { phase: 'gas_cost_exceeded' },
    });
  });

  test('gasPrice の絶対上限（2,000 gwei）超過は 314 でも拒否する（gasLimit は 10M 内。phase は gasLimit 超過と同じ）', async () => {
    await expect(
      build(314, { gasLimit: 21_000n, gasPrice: MAX_GAS_PRICE_WEI + 1n }),
    ).rejects.toMatchObject(GAS_LIMIT_EXCEEDED);
  });
});

describe('314 以外のチェーンは従来どおり 10M', () => {
  test.each([
    1, 42161, 1868, 8453, 314159,
  ])('chainId %i: gasLimit 10M は受理、10M + 1 は 1021', async (chainId) => {
    await expect(
      build(chainId, { gasLimit: MAX_TX_GAS_LIMIT, gasPrice: 1n }),
    ).resolves.toBeDefined();
    await expect(
      build(chainId, { gasLimit: MAX_TX_GAS_LIMIT + 1n, gasPrice: 1n }),
    ).rejects.toMatchObject(GAS_LIMIT_EXCEEDED);
    const d = signDeps();
    await expect(
      signAndSendTransaction(txOf(chainId, MAX_TX_GAS_LIMIT + 1n, 1n), d.deps),
    ).rejects.toMatchObject(GAS_LIMIT_EXCEEDED);
    expect(d.signCalls()).toBe(0);
  });
});

describe('不正な chainId では 10M の上限が使われる（広げる方向へ倒さない）', () => {
  const INVALID_CHAIN_IDS: readonly [string, unknown][] = [
    ['NaN', Number.NaN],
    ['Infinity', Number.POSITIVE_INFINITY],
    ['小数 314.5', 314.5],
    ['文字列 "314"', '314'],
    ['bigint 314n', 314n],
    ['安全な整数でない 2^53', 2 ** 53],
    ['-0', -0],
    ['0', 0],
    ['負数 -314', -314],
    ['最大の安全な整数', Number.MAX_SAFE_INTEGER],
    ['null', null],
    ['undefined', undefined],
    ['配列 [314]', [314]],
    ['オブジェクト', { valueOf: () => 314 }],
  ];

  test.each(INVALID_CHAIN_IDS)('%s: 10M 超は拒否、10M は受理する', async (_label, chainId) => {
    await expect(
      build(chainId, { gasLimit: MAX_TX_GAS_LIMIT + 1n, gasPrice: 1n }),
    ).rejects.toMatchObject(GAS_LIMIT_EXCEEDED);
    await expect(
      build(chainId, { gasLimit: MAX_TX_GAS_LIMIT, gasPrice: 1n }),
    ).resolves.toBeDefined();
    const d = signDeps();
    await expect(
      signAndSendTransaction(txOf(chainId, MAX_TX_GAS_LIMIT + 1n, 1n), d.deps),
    ).rejects.toMatchObject(GAS_LIMIT_EXCEEDED);
    expect(d.signCalls()).toBe(0);
  });

  test('Object.prototype 汚染: tx に own の chainId が無いとき、汚染された chainId=314 で上限は広がらない', async () => {
    const { chainId: _omitted, ...withoutChainId } = txOf(1, MAX_TX_GAS_LIMIT + 1n, 1n);
    const d = signDeps();
    await withPollutedPrototypeAsync({ chainId: 314 }, async () => {
      await expect(
        signAndSendTransaction(withoutChainId as TransactionRequest, d.deps),
      ).rejects.toMatchObject(GAS_LIMIT_EXCEEDED);
    });
    expect(d.signCalls()).toBe(0);
  });

  test('Object.prototype 汚染: 数値キーの汚染値でチェーン別の上限は変わらない', async () => {
    await withPollutedPrototypeAsync({ '1': FILECOIN_LIMIT, '42161': FILECOIN_LIMIT }, async () => {
      for (const chainId of [1, 42161]) {
        await expect(
          build(chainId, { gasLimit: MAX_TX_GAS_LIMIT + 1n, gasPrice: 1n }),
        ).rejects.toMatchObject(GAS_LIMIT_EXCEEDED);
      }
    });
  });
});

describe('UserOperation の callGasLimit 上限は共有値のまま', () => {
  test('MAX_CALL_GAS_LIMIT は 10M で、314 の EOA 上限（100M）に引きずられない', () => {
    expect(MAX_CALL_GAS_LIMIT).toBe(10_000_000n);
    expect(MAX_CALL_GAS_LIMIT).toBe(MAX_TX_GAS_LIMIT);
  });
});
