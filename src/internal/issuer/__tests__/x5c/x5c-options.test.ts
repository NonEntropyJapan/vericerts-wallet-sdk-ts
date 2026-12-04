/**
 * `StatusListResolverOptions` の鍵指定（#4084）。
 *
 * 「`issuerPublicKey`」または「`issuerTrustAnchors` + `expectedIssuer`」のどちらか一方だけを受理する。
 * 両方指定・どちらも無し・片方だけ欠けた組は生成時に 3002 で拒否する。
 */

import { describe, expect, it } from 'bun:test';
import { withPollutedPrototype } from '../../../__tests__/prototype-pollution.fixtures.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { createStatusListResolver } from '../../status-list-resolver.js';
import { ISSUER, makeStatusChain, NOW, signStatusToken, VALID_REF } from './x5c-fixtures.js';

const fx = makeStatusChain();
const token = await signStatusToken(fx);

const BASE = {
  fetchToken: async () => token,
  purpose: 'revocation',
  nowSeconds: () => NOW,
} as const;

function create(extra: Record<string, unknown>): unknown {
  return createStatusListResolver({ ...BASE, ...extra } as never);
}

function expectInvalid(extra: Record<string, unknown>): void {
  try {
    create(extra);
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    expect((error as VericertsError).code).toBe(ErrorCodes.VC_SCHEMA_INVALID);
    return;
  }
  throw new Error('生成時に拒否されなかった');
}

describe('StatusListResolverOptions の鍵指定', () => {
  it('issuerTrustAnchors + expectedIssuer だけの指定を受理する', () => {
    expect(() => create({ issuerTrustAnchors: fx.anchors, expectedIssuer: ISSUER })).not.toThrow();
  });

  it('issuerPublicKey と issuerTrustAnchors の両方は 3002', () => {
    expectInvalid({
      issuerPublicKey: fx.signer.publicKeyJwk,
      issuerTrustAnchors: fx.anchors,
      expectedIssuer: ISSUER,
    });
  });

  it('issuerPublicKey に expectedIssuer だけ足した指定も 3002（x5c 経路の設定を混ぜない）', () => {
    expectInvalid({ issuerPublicKey: fx.signer.publicKeyJwk, expectedIssuer: ISSUER });
  });

  it('どちらも無いのは 3002', () => {
    expectInvalid({});
  });

  it('issuerTrustAnchors だけ（expectedIssuer 無し・空白）は 3002', () => {
    expectInvalid({ issuerTrustAnchors: fx.anchors });
    expectInvalid({ issuerTrustAnchors: fx.anchors, expectedIssuer: '  ' });
  });

  it('expectedIssuer だけ（issuerTrustAnchors 無し）は 3002', () => {
    expectInvalid({ expectedIssuer: ISSUER });
  });

  it('issuerTrustAnchors が配列でない・空・granted な Trust Anchor が無いのは 3002', () => {
    expectInvalid({ issuerTrustAnchors: 'anchors', expectedIssuer: ISSUER });
    expectInvalid({ issuerTrustAnchors: [], expectedIssuer: ISSUER });
    expectInvalid({
      issuerTrustAnchors: [{ certDer: fx.ca.der, granted: false }],
      expectedIssuer: ISSUER,
    });
  });

  it('issuerPublicKey 指定の解決器は従来どおり x5c を無視して検証する', async () => {
    const resolver = createStatusListResolver({
      ...BASE,
      fetchToken: async () => await signStatusToken(fx, { x5c: ['!!!'] as never }),
      issuerPublicKey: fx.signer.publicKeyJwk,
    });

    expect(await resolver.resolve(VALID_REF)).toMatchObject({ valid: true });
  });
});

describe('StatusListResolverOptions の汚染耐性', () => {
  it('Object.prototype の issuerTrustAnchors / expectedIssuer を鍵指定として拾わない（3002）', () => {
    withPollutedPrototype({ issuerTrustAnchors: fx.anchors, expectedIssuer: ISSUER }, () => {
      expectInvalid({});
    });
  });

  it('Object.prototype の issuerTrustAnchors は issuerPublicKey 指定を「両方指定」にしない', async () => {
    const resolver = withPollutedPrototype(
      { issuerTrustAnchors: fx.anchors, expectedIssuer: ISSUER },
      () => createStatusListResolver({ ...BASE, issuerPublicKey: fx.signer.publicKeyJwk }),
    );

    expect(await resolver.resolve(VALID_REF)).toMatchObject({ valid: true });
  });

  it('Object.prototype の issuerPublicKey を拾わない（anchors 指定でも汚染鍵で検証しない）', async () => {
    const other = makeStatusChain();
    const resolver = withPollutedPrototype({ issuerPublicKey: other.signer.publicKeyJwk }, () =>
      createStatusListResolver({ ...BASE, issuerTrustAnchors: fx.anchors, expectedIssuer: ISSUER }),
    );

    expect(await resolver.resolve(VALID_REF)).toMatchObject({ valid: true });
  });
});
