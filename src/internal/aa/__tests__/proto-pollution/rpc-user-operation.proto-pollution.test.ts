/**
 * `toRpcUserOperation`（permissionless の `deepHexlify` → viem の `toHex`）の `Object.prototype` 汚染耐性テスト。
 *
 * `deepHexlify` は `obj._isBigNumber` を、viem の `numberToHex` は内部で作るオプションの `size` / `signed` を
 * プロトタイプ鎖ごと読む。いずれも SDK の外で読まれるため own 限定にできず、汚染されると Bundler / Paymaster へ
 * 送る値が壊れる（`size: 32` で 0 埋め、`_isBigNumber` で UserOperation 全体が `"0x"`、`size: 1` で内部例外）。
 * 汚染を検知したら `deepHexlify` を呼ばずに `1021` で拒否する（`getUserOpHash` と同じ方針）。
 */

import { describe, expect, it } from 'bun:test';
import {
  withPollutedPrototype,
  withPollutedPrototypeAccessor,
} from '../../../__tests__/prototype-pollution.fixtures.js';

import { ErrorCodes } from '../../../errors.js';
import { toRpcUserOperation } from '../../bundler.js';
import type { Hex } from '../../types.js';
import { buildUserOperation } from '../../user-operation.js';

/** 任意の記述子で `Object.prototype` を汚染して同期処理を実行し、必ず元へ戻す。 */
function withPollutedPrototypeDescriptors<T>(
  descriptors: Readonly<Record<string, PropertyDescriptor>>,
  fn: () => T,
): T {
  try {
    // 定義の途中で例外が出ても、定義済みのキーを finally で戻す。
    for (const [key, descriptor] of Object.entries(descriptors)) {
      Object.defineProperty(Object.prototype, key, descriptor);
    }
    return fn();
  } finally {
    for (const key of Object.keys(descriptors)) {
      delete (Object.prototype as Record<string, unknown>)[key];
    }
  }
}

const userOp = buildUserOperation({
  sender: '0x1111111111111111111111111111111111111111',
  nonce: 100_000n,
  callData: '0xdeadbeef',
  callGasLimit: 100n,
});
const sponsoredOp = { ...userOp, paymaster: '0x2222222222222222222222222222222222222222' as Hex };

/** 同期処理が投げた例外を受け取る（投げなければ undefined）。 */
function captureError(fn: () => unknown): unknown {
  try {
    fn();
  } catch (error) {
    return error;
  }
  return undefined;
}

const pollutedRejection = (key: string) => ({
  code: ErrorCodes.CHAIN_SUBMIT_FAILED,
  context: { phase: 'object_prototype_polluted', key },
});

describe('toRpcUserOperation の Object.prototype 汚染耐性', () => {
  it.each([
    ['size', 32],
    ['size', 1],
    ['_isBigNumber', true],
    ['signed', true],
  ] as const)('継承読みされるキー %s=%p の汚染で壊れた送信値を返さず 1021 で拒否する', (key, value) => {
    for (const op of [userOp, sponsoredOp]) {
      const error = captureError(() =>
        withPollutedPrototype({ [key]: value }, () => toRpcUserOperation(op)),
      );
      expect(error).toMatchObject(pollutedRejection(key));
    }
  });

  it('アクセサ（getter）での汚染も getter を起動せずに拒否する', () => {
    let invoked = false;
    const error = captureError(() =>
      withPollutedPrototypeAccessor(
        {
          size: () => {
            invoked = true;
            return 32;
          },
        },
        () => toRpcUserOperation(userOp),
      ),
    );
    expect(error).toMatchObject(pollutedRejection('size'));
    expect(invoked).toBe(false);
  });

  // deepHexlify は結果へ `set[key] = …` で代入するため、送るフィールド名の setter / 書き込み不可の汚染で
  // フィールドが黙って消えるか、内部の TypeError がそのまま出る。
  it('送るフィールド名の setter 汚染で callData を落とした送信値を返さず 1021 で拒否する', () => {
    const error = captureError(() =>
      withPollutedPrototypeDescriptors(
        { callData: { set() {}, get: () => undefined, configurable: true } },
        () => toRpcUserOperation(userOp),
      ),
    );
    expect(error).toMatchObject(pollutedRejection('callData'));
  });

  // アクセサの記述子は own に `writable` を持たないため、`Object.prototype.writable = true` の汚染が
  // 継承されると「書き込み可能なデータ」と誤判定して検知をすり抜け、callData が送信値から消える。
  it('アクセサ汚染に Object.prototype.writable=true の汚染を重ねても 1021 で拒否する', () => {
    const error = captureError(() =>
      withPollutedPrototypeDescriptors(
        {
          callData: { set() {}, get: () => undefined, configurable: true },
          writable: { value: true, writable: true, configurable: true },
        },
        () => toRpcUserOperation(userOp),
      ),
    );
    expect(error).toMatchObject(pollutedRejection('callData'));
    expect(Object.hasOwn(Object.prototype, 'callData')).toBe(false);
    expect(Object.hasOwn(Object.prototype, 'writable')).toBe(false);
  });

  it('送るフィールド名の書き込み不可の汚染で内部例外を出さず 1021 で拒否する', () => {
    const error = captureError(() =>
      withPollutedPrototypeDescriptors(
        { nonce: { value: '0x0', writable: false, configurable: true } },
        () => toRpcUserOperation(userOp),
      ),
    );
    expect(error).toMatchObject(pollutedRejection('nonce'));
  });

  it('paymaster を持たない op の getter が写しの途中で足した汚染も拒否する', () => {
    const op = { ...userOp };
    Object.defineProperty(op, 'signature', {
      enumerable: true,
      get() {
        Object.defineProperty(Object.prototype, 'size', {
          value: 32,
          writable: true,
          configurable: true,
        });
        return userOp.signature;
      },
    });
    try {
      const error = captureError(() => toRpcUserOperation(op));
      expect(error).toMatchObject(pollutedRejection('size'));
    } finally {
      delete (Object.prototype as Record<string, unknown>).size;
    }
  });

  it('値が undefined の汚染も拒否する', () => {
    const error = captureError(() =>
      withPollutedPrototype({ _isBigNumber: undefined }, () => toRpcUserOperation(userOp)),
    );
    expect(error).toMatchObject(pollutedRejection('_isBigNumber'));
  });

  it('送るフィールド名の書き込み可能なデータ汚染は代入で上書きされるため拒否しない（正常系）', () => {
    const clean = toRpcUserOperation(sponsoredOp);
    const polluted = withPollutedPrototype({ nonce: '0x0', paymasterData: '0xbad0' }, () =>
      toRpcUserOperation(sponsoredOp),
    );
    expect(polluted).toEqual(clean);
  });

  it('無関係なキーの汚染では従来どおり hex 化する（正常系）', () => {
    const clean = toRpcUserOperation(sponsoredOp);
    expect(clean).toMatchObject({ nonce: '0x186a0', callGasLimit: '0x64', paymasterData: '0x' });
    const polluted = withPollutedPrototype({ unrelated: 1 }, () => toRpcUserOperation(sponsoredOp));
    expect(polluted).toEqual(clean);
  });
});
