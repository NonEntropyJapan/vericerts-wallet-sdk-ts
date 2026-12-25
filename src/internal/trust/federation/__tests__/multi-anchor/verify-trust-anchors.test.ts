/**
 * `verifyTrustAnchors`（複数 Trust Anchor の信頼アンカー検証）のテスト。
 */

import { describe, expect, it } from 'bun:test';
import { withPollutedPrototypeAsync } from '../../../../__tests__/prototype-pollution.fixtures.js';
import { ErrorCodes } from '../../../../errors.js';
import type { TrustAnchorConfig } from '../../multi-anchor.js';
import { verifyTrustAnchors } from '../../trust-anchor-verify.js';
import {
  ANCHOR_A,
  ANCHOR_A_KEY,
  ANCHOR_B,
  ANCHOR_B_KEY,
  dualAnchorFederation,
} from '../dual-anchor-fixtures.js';
import { toJwk } from '../federation-fixtures.js';

const A: TrustAnchorConfig = { entityId: ANCHOR_A };
const B: TrustAnchorConfig = { entityId: ANCHOR_B };
const pin = (key: Uint8Array) => ({ keys: [toJwk(key)] });

describe('verifyTrustAnchors', () => {
  it('2 つ目の Trust Anchor で成立すれば true', async () => {
    const { leafId, deps } = dualAnchorFederation({ missing: [ANCHOR_A] });
    expect(await verifyTrustAnchors(leafId, [A, B], deps)).toBe(true);
  });

  it('どの Trust Anchor へも成立しなければ false', async () => {
    const { leafId, deps } = dualAnchorFederation();
    expect(await verifyTrustAnchors(leafId, [{ entityId: 'https://other.example.eu' }], deps)).toBe(
      false,
    );
  });

  it('各 Trust Anchor のピン留め鍵で検証する', async () => {
    const { leafId, deps } = dualAnchorFederation();
    const wrongA = { ...A, trustAnchorJwks: pin(ANCHOR_B_KEY) };
    expect(
      await verifyTrustAnchors(
        leafId,
        [wrongA, { ...B, trustAnchorJwks: pin(ANCHOR_B_KEY) }],
        deps,
      ),
    ).toBe(true);
    expect(
      await verifyTrustAnchors(
        leafId,
        [wrongA, { ...B, trustAnchorJwks: pin(ANCHOR_A_KEY) }],
        deps,
      ),
    ).toBe(false);
  });

  it('先の Trust Anchor の鍵無効化宣言は false で、後ろの Trust Anchor へ迂回しない', async () => {
    const { leafId, deps } = dualAnchorFederation({ revokedBy: [ANCHOR_A] });
    expect(await verifyTrustAnchors(leafId, [A, B], deps)).toBe(false);
    expect(await verifyTrustAnchors(leafId, [B, A], deps)).toBe(true);
  });

  it('取得失敗は FEDERATION_FETCH_FAILED を送出する', async () => {
    const { leafId, deps } = dualAnchorFederation({ missing: [ANCHOR_A, ANCHOR_B] });
    await expect(verifyTrustAnchors(leafId, [A, B], deps)).rejects.toMatchObject({
      code: ErrorCodes.FEDERATION_FETCH_FAILED,
    });
  });

  it('配列の穴を汚染値の Trust Anchor で埋めない', async () => {
    const { leafId, deps, fetched } = dualAnchorFederation();
    const sparse = new Array<TrustAnchorConfig>(2);
    sparse[1] = { entityId: 'https://other.example.eu' };
    await withPollutedPrototypeAsync({ 0: A }, async () => {
      expect(await verifyTrustAnchors(leafId, sparse, deps)).toBe(false);
    });
    expect(fetched).toEqual([]);
  });

  it.each([
    ['空配列', []],
    ['重複した Trust Anchor', [A, A]],
    ['null 要素', [A, null]],
    ['null', null],
    ['文字列', ANCHOR_A],
    ['不正なピン留め鍵', [A, { ...B, trustAnchorJwks: { keys: [] } }]],
  ])('Trust Anchor 設定が%sなら取得せずに false', async (_label, config) => {
    const { leafId, deps, fetched } = dualAnchorFederation();
    expect(await verifyTrustAnchors(leafId, config as never, deps)).toBe(false);
    expect(fetched).toEqual([]);
  });
});
