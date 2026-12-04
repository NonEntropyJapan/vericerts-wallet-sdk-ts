/**
 * SD-JWT VC の発行時 `x5c` 出力（HAIP 1.0 §6.1.1 / #4087）の回帰テスト（実鍵・モック禁止）。
 *
 * 検証内容:
 * - `x5c` を渡すとヘッダに `alg` → `kid?` → `x5c` → `typ` の順で出力する（同期版 / 非同期版）。
 * - 出力した SD-JWT VC を `resolveX5cIssuerKey`（Wallet の `x5c` 鍵解決）が受理し、`verifySdJwt` が通る（往復）。
 * - `x5c` を渡さない発行は従来と完全に一致する（ヘッダは `{"alg","typ"}` のまま）。
 * - 不合格の `x5c`（自己署名・Trust Anchor 混入・鍵不一致・不正）は**署名前に** `3002` で拒否する。
 * - `Object.prototype.x5c` の汚染は発行ヘッダへ載らない。
 */

import { describe, expect, it } from 'bun:test';
import { base64urlnopad } from '@scure/base';
import { resolveX5cIssuerKey } from '../../../../../wallet/issuer-trust/x5c.js';
import { withPollutedPrototype } from '../../../../__tests__/prototype-pollution.fixtures.js';
import { ErrorCodes, VericertsError } from '../../../../errors.js';
import { ISSUER, makeStatusChain } from '../../../../issuer/__tests__/x5c/x5c-fixtures.js';
import { createPrivateKeySigner } from '../../../vc/signer.js';
import { type CreateSdJwtOptions, createSdJwt, createSdJwtAsync } from '../../sdjwt.js';
import { verifySdJwt } from '../../verify.js';

const VCT = 'https://example.com/credentials/identity';
const IAT = 1_767_225_600;

function options(extra: { x5c?: unknown } = {}): CreateSdJwtOptions {
  return {
    vct: VCT,
    disclosureClaims: ['name'],
    claims: { name: 'Alice' },
    salts: { name: 'salt-name' },
    issuer: ISSUER,
    nowSeconds: IAT,
    ...extra,
  } as CreateSdJwtOptions;
}

function headerOf(sdJwt: string): Record<string, unknown> {
  const headerSeg = (sdJwt.split('~')[0] as string).split('.')[0] as string;
  return JSON.parse(new TextDecoder().decode(base64urlnopad.decode(headerSeg)));
}

function rejectedWith(run: () => unknown): VericertsError {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    expect((error as VericertsError).code).toBe(ErrorCodes.VC_SCHEMA_INVALID);
    return error as VericertsError;
  }
  throw new Error('拒否されなかった');
}

describe('createSdJwt の x5c 出力', () => {
  const fx = makeStatusChain({ intermediate: true });

  it('x5c をキー順 alg → x5c → typ で出力する', () => {
    const sdJwt = createSdJwt(fx.signer, options({ x5c: fx.x5c }));
    const header = headerOf(sdJwt);
    expect(Object.keys(header)).toEqual(['alg', 'x5c', 'typ']);
    expect(header.x5c).toEqual([...fx.x5c]);
  });

  it('kid のある signer ではキー順 alg → kid → x5c → typ', () => {
    const signer = { ...fx.signer, kid: 'issuer-key-1' };
    const header = headerOf(createSdJwt(signer, options({ x5c: fx.x5c })));
    expect(Object.keys(header)).toEqual(['alg', 'kid', 'x5c', 'typ']);
  });

  it('非同期版も同じヘッダを出力する', async () => {
    const sync = createSdJwt(fx.signer, options({ x5c: fx.x5c }));
    const async = await createSdJwtAsync(fx.signer, options({ x5c: fx.x5c }));
    expect(async).toBe(sync);
  });

  it('x5c つきで発行した SD-JWT VC を Wallet の x5c 鍵解決と verifySdJwt が受理する', async () => {
    const sdJwt = createSdJwt(fx.signer, options({ x5c: fx.x5c }));
    const key = await resolveX5cIssuerKey(headerOf(sdJwt), ISSUER, fx.anchors);
    expect(key).toEqual(fx.signer.publicKeyJwk);
    const verified = verifySdJwt(sdJwt, { issuerKey: key, nowSeconds: IAT });
    expect(verified.vct).toBe(VCT);
    expect(verified.claims.name).toBe('Alice');
  });

  it('x5c を渡さない発行は従来と完全に一致する（ヘッダは alg と typ だけ）', () => {
    const plain = createSdJwt(fx.signer, options());
    expect(Object.keys(headerOf(plain))).toEqual(['alg', 'typ']);
    // `x5c: undefined` の明示も「渡さない」と同じ（バイト一致）。署名は決定的（RFC 6979）。
    expect(createSdJwt(fx.signer, options({ x5c: undefined }))).toBe(plain);
  });

  it('Object.prototype.x5c の汚染は発行ヘッダへ載らない', () => {
    const header = withPollutedPrototype({ x5c: fx.x5c }, () =>
      headerOf(createSdJwt(fx.signer, options())),
    );
    expect(Object.keys(header)).toEqual(['alg', 'typ']);
  });
});

describe('createSdJwt は不合格の x5c を署名前に拒否する', () => {
  const fx = makeStatusChain({ intermediate: true });

  /** 呼ばれたら記録する signer（署名前に拒否していることの確認用）。 */
  function countingSigner(): { signer: typeof fx.signer; calls: () => number } {
    let calls = 0;
    const signer = {
      ...fx.signer,
      sign: (input: Uint8Array): Uint8Array => {
        calls += 1;
        return fx.signer.sign(input);
      },
    };
    return { signer, calls: () => calls };
  }

  const invalid: ReadonlyArray<readonly [string, string, () => unknown]> = [
    ['空配列', 'invalid_x5c', () => []],
    ['標準 base64 でない', 'invalid_x5c', () => ['!!!']],
    ['Trust Anchor（自己署名）を含む', 'x5c_self_signed', () => [...fx.x5c, ...anchorEntries()]],
  ];

  function anchorEntries(): string[] {
    const [anchor] = fx.anchors;
    return [Buffer.from((anchor as { certDer: Uint8Array }).certDer).toString('base64')];
  }

  for (const [name, reason, build] of invalid) {
    it(`${name}は ${reason}（同期・非同期とも署名しない）`, async () => {
      const sync = countingSigner();
      const error = rejectedWith(() => createSdJwt(sync.signer, options({ x5c: build() })));
      expect(error.context?.reason).toBe(reason);
      expect(sync.calls()).toBe(0);

      const asyncSigner = countingSigner();
      await expect(
        createSdJwtAsync(asyncSigner.signer, options({ x5c: build() })),
      ).rejects.toMatchObject({ code: ErrorCodes.VC_SCHEMA_INVALID, context: { reason } });
      expect(asyncSigner.calls()).toBe(0);
    });
  }

  it('leaf の鍵が signer と一致しないと x5c_key_mismatch', () => {
    const other = createPrivateKeySigner(new Uint8Array(32).fill(9), 'ES256');
    const error = rejectedWith(() => createSdJwt(other, options({ x5c: fx.x5c })));
    expect(error.context?.reason).toBe('x5c_key_mismatch');
  });
});
