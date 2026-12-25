/**
 * `federationTrustAnchor.trustAnchors`（OIDF 層の複数 Trust Anchor）のテスト。
 */

import { describe, expect, it } from 'bun:test';
import { withPollutedPrototypeAsync } from '../../../__tests__/prototype-pollution.fixtures.js';
import { ErrorCodes } from '../../../errors.js';
import {
  ANCHOR_A,
  ANCHOR_A_KEY,
  ANCHOR_B,
  ANCHOR_B_KEY,
  type DualAnchorOptions,
  dualAnchorFederation,
} from '../../../trust/federation/__tests__/dual-anchor-fixtures.js';
import { toJwk } from '../../../trust/federation/__tests__/federation-fixtures.js';
import { verifyJarSignature } from '../jar-signature.js';
import { federationLayerStatus } from '../jar-trust-oidf.js';
import { CLIENT_ID, makeJarSigner, signJar, toX5cEntry } from './jar-fixtures.js';

const VERIFIER = makeJarSigner();
const A = { entityId: ANCHOR_A };
const B = { entityId: ANCHOR_B };
const pin = (key: Uint8Array) => ({ keys: [toJwk(key)] });

const federation = (options: DualAnchorOptions = {}) =>
  dualAnchorFederation({
    leafId: CLIENT_ID,
    leafJwkExtra: { x5c: [toX5cEntry(VERIFIER.rp.der)] },
    ...options,
  });

/** 型に無い不正な形も渡せるよう `object` で受ける。 */
const status = (option: object) =>
  federationLayerStatus(VERIFIER.rp.der, CLIENT_ID, option as never, undefined, undefined);

const expectUntrusted = (promise: Promise<void>) =>
  expect(promise).rejects.toMatchObject({
    code: ErrorCodes.OID4VP_REQUEST_PARSE_FAILED,
    context: { reason: 'rp_cert_untrusted' },
  });

describe('OIDF 層の複数 Trust Anchor', () => {
  it('2 つ目の Trust Anchor で成立すれば受理する', async () => {
    const { deps } = federation({ missing: [ANCHOR_A] });
    await expect(
      verifyJarSignature(signJar(VERIFIER), {
        trustAnchors: [],
        expectedClientId: CLIENT_ID,
        federationTrustAnchor: { trustAnchors: [A, B], deps },
      }),
    ).resolves.toBeUndefined();
  });

  it('配列順に評価し、先の Trust Anchor の鍵無効化宣言は revoked（迂回しない）', async () => {
    const { deps, fetched } = federation({ revokedBy: [ANCHOR_A] });
    expect(await status({ trustAnchors: [A, B], deps })).toBe('revoked');
    fetched.length = 0;
    expect(await status({ trustAnchors: [B, A], deps })).toBe('pass');
    expect(fetched.filter((url) => url.startsWith(ANCHOR_A))).toEqual([]);
  });

  it('各 Trust Anchor のピン留め鍵で検証する', async () => {
    const { deps } = federation();
    const wrongA = { ...A, trustAnchorJwks: pin(ANCHOR_B_KEY) };
    expect(
      await status({ trustAnchors: [wrongA, { ...B, trustAnchorJwks: pin(ANCHOR_B_KEY) }], deps }),
    ).toBe('pass');
    expect(
      await status({ trustAnchors: [wrongA, { ...B, trustAnchorJwks: pin(ANCHOR_A_KEY) }], deps }),
    ).toBe('not-found');
  });

  it('取得失敗で成立しなければ error', async () => {
    const { deps } = federation({ missing: [ANCHOR_A, ANCHOR_B] });
    expect(await status({ trustAnchors: [A, B], deps })).toBe('error');
  });

  it.each([
    ['空配列', { trustAnchors: [] }],
    ['重複した Trust Anchor', { trustAnchors: [A, A] }],
    ['null 要素', { trustAnchors: [A, null] }],
    ['空白の entityId', { trustAnchors: [A, { entityId: ' ' }] }],
    ['null', { trustAnchors: null }],
    ['不正なピン留め鍵', { trustAnchors: [A, { ...B, trustAnchorJwks: { keys: [] } }] }],
    ['trustAnchorEntityId との併用', { trustAnchors: [A], trustAnchorEntityId: ANCHOR_A }],
    ['trustAnchorJwks との併用', { trustAnchors: [A], trustAnchorJwks: pin(ANCHOR_A_KEY) }],
  ])('Trust Anchor 設定が%sなら取得せずに error', async (_label, option) => {
    const { deps, fetched } = federation();
    expect(await status({ ...option, deps })).toBe('error');
    expect(fetched).toEqual([]);
  });

  it('expectedClientId が無ければ評価せず、取得もしない', async () => {
    const { deps, fetched } = federation();
    await expectUntrusted(
      verifyJarSignature(signJar(VERIFIER), {
        trustAnchors: [],
        federationTrustAnchor: { trustAnchors: [A, B], deps },
      }),
    );
    expect(fetched).toEqual([]);
  });

  it('配列の穴を汚染値の Trust Anchor で埋めない', async () => {
    const { deps, fetched } = federation();
    const sparse = new Array<{ entityId: string }>(2);
    sparse[1] = { entityId: 'https://other.example.eu' };
    await withPollutedPrototypeAsync({ 0: A }, async () => {
      expect(await status({ trustAnchors: sparse, deps })).toBe('error');
    });
    expect(fetched).toEqual([]);
  });

  it('汚染された Object.prototype.trustAnchors を使わない', async () => {
    const { deps, fetched } = federation();
    await withPollutedPrototypeAsync({ trustAnchors: [A] }, async () => {
      expect(await status({ deps })).toBe('error');
      expect(fetched).toEqual([]);
      expect(await status({ trustAnchorEntityId: ANCHOR_B, deps })).toBe('pass');
    });
  });
});
