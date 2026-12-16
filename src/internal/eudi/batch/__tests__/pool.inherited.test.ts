/**
 * プールの要素は注入された `BatchPoolStore`（呼び出し側の実装）が返す値なので、`Object.prototype` 汚染下でも
 * 省略したフィールドを継承値で埋めないこと（fail-closed: 読めない `used` は使用済み、読めない `expiresAt` は期限切れ）。
 */

import { describe, expect, test } from 'bun:test';
import { withPollutedPrototype } from '../../../__tests__/prototype-pollution.fixtures.js';
import { consumeCredential, countAvailable, purgeExpired } from '../pool.js';
import type { BatchPoolItem } from '../types.js';

const NOW = 1_000_000;

/** `used` / `expiresAt` を欠く、型に反する要素（注入されたプールの不備や改ざんを模す）。 */
function broken(): BatchPoolItem {
  return { id: 'broken', vc: 'vc', keyHandle: 'kp' } as unknown as BatchPoolItem;
}

describe('pool: Object.prototype 汚染下の fail-closed', () => {
  test('汚染された used / expiresAt を拾って「有効な未使用 VC」にしない', () => {
    withPollutedPrototype({ used: false, expiresAt: NOW + 60_000 }, () => {
      expect(countAvailable([broken()], NOW)).toBe(0);
      expect(consumeCredential([broken()], NOW, 'rp').consumed).toBe(false);
    });
  });

  test('欠落した expiresAt は期限切れとして扱い、パージ対象にする（keyHandle があればそのハンドルを返す）', () => {
    const { pool, removedKeyHandles } = withPollutedPrototype(
      { expiresAt: NOW + 60_000, keyHandle: 'polluted' },
      () => purgeExpired([broken()], NOW),
    );
    expect(pool).toEqual([]);
    expect(removedKeyHandles).toEqual(['kp']);
  });

  test('keyHandle も欠く要素は、汚染値を返さずハンドル無しでパージする', () => {
    const item = { id: 'x', vc: 'vc' } as unknown as BatchPoolItem;
    const { removedKeyHandles } = withPollutedPrototype({ keyHandle: 'polluted' }, () =>
      purgeExpired([item], NOW),
    );
    expect(removedKeyHandles).toEqual([]);
  });

  test('消費は own の id が一致する要素だけを置き換える（汚染された id で全件を置換しない）', () => {
    const items: BatchPoolItem[] = [
      { id: 'a', vc: 'va', keyHandle: 'ka', used: false, expiresAt: NOW + 10 },
      { id: 'b', vc: 'vb', keyHandle: 'kb', used: false, expiresAt: NOW + 20 },
    ];
    const result = withPollutedPrototype({ id: 'a' }, () => consumeCredential(items, NOW, 'rp'));
    expect(result.item?.id).toBe('a');
    expect(result.pool.map((entry) => entry.used)).toEqual([true, false]);
  });
});
