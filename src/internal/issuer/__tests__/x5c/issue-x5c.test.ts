/**
 * Status List Token の発行時 `x5c` 出力（HAIP 1.0 §6.1 / #4087）の回帰テスト（実鍵・モック禁止）。
 *
 * 検証内容:
 * - `IssueTokenOptions.x5c` を渡すと JOSE ヘッダに `alg` → `kid?` → `x5c` → `typ` の順で出力する
 *   （`signStatusListToken` / `signStatusListTokenAsync` / `StatusListManager.issueToken` /
 *   `IssuerModule.generateTokenStatusList`）。
 * - 出力した Token を #4084 の検証（`createStatusListResolver` の `x5c` 経路）が受理する（往復）。
 * - `x5c` を渡さない発行は従来と完全に一致する（バイト一致）。
 * - 不合格の `x5c`（自己署名・Trust Anchor 混入・鍵不一致・不正）は署名前に `3002` で拒否する。
 * - `Object.prototype.x5c` の汚染は発行ヘッダへ載らない。
 */

import { describe, expect, it } from 'bun:test';
import { base64 } from '@scure/base';
import { withPollutedPrototype } from '../../../__tests__/prototype-pollution.fixtures.js';
import { decodeCompactJws } from '../../../credential/vc/jws.js';
import { createPrivateKeySigner } from '../../../credential/vc/signer.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { makeRpCertificate } from '../../../trust/rp-access/__tests__/fixtures.js';
import { IssuerModule } from '../../module/issuer-module.js';
import { createStatusListResolver } from '../../status-list-resolver.js';
import {
  type IssueTokenOptions,
  signStatusListToken,
  signStatusListTokenAsync,
} from '../../status-list-token.js';
import { StatusListManager } from '../../token-status-list.js';
import { ZERO_RANDOM } from '../fixed-random.js';
import { es256SignerOf, ISSUER, makeStatusChain, NOW, URI } from './x5c-fixtures.js';

const fx = makeStatusChain({ intermediate: true });

function newList(): StatusListManager {
  // 乱数源を固定して idx 0 を払い出す（参照 `list.reference(0)` を決定的にする）。
  const list = new StatusListManager({
    uri: URI,
    issuer: ISSUER,
    size: 16,
    bits: 1,
    randomBytes: ZERO_RANDOM,
  });
  list.revoke(list.allocate());
  return list;
}

function options(extra: { x5c?: unknown } = {}): IssueTokenOptions {
  return { iatSeconds: NOW, ...extra } as IssueTokenOptions;
}

function headerKeys(token: string): string[] {
  return Object.keys(decodeCompactJws(token).header);
}

function reasonOf(run: () => unknown): string | undefined {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    expect((error as VericertsError).code).toBe(ErrorCodes.VC_SCHEMA_INVALID);
    return (error as VericertsError).context?.reason as string | undefined;
  }
  throw new Error('拒否されなかった');
}

describe('Status List Token の x5c 出力', () => {
  it('x5c をキー順 alg → x5c → typ で出力する', async () => {
    const token = await newList().issueToken(fx.signer, options({ x5c: fx.x5c }));
    const { header } = decodeCompactJws(token);
    expect(Object.keys(header)).toEqual(['alg', 'x5c', 'typ']);
    expect(header.x5c).toEqual([...fx.x5c]);
  });

  it('kid のある signer ではキー順 alg → kid → x5c → typ', async () => {
    const signer = { ...fx.signer, kid: 'status-key-1' };
    const token = await newList().issueToken(signer, options({ x5c: fx.x5c }));
    expect(headerKeys(token)).toEqual(['alg', 'kid', 'x5c', 'typ']);
  });

  it('x5c つきで発行した Token を #4084 の x5c 検証が受理する（往復）', async () => {
    const list = newList();
    const token = await list.issueToken(fx.signer, options({ x5c: fx.x5c }));
    const resolver = createStatusListResolver({
      fetchToken: async () => token,
      issuerTrustAnchors: fx.anchors,
      expectedIssuer: ISSUER,
      purpose: 'revocation',
      nowSeconds: () => NOW,
    });
    expect(await resolver.resolve(list.reference(0))).toMatchObject({ valid: false, value: 1 });
  });

  it('IssuerModule.generateTokenStatusList も x5c を通す', async () => {
    const list = newList();
    const issuer = new IssuerModule({
      issuer: ISSUER,
      signer: fx.signer,
      statusLists: { revocation: list },
    });
    const token = await issuer.generateTokenStatusList('revocation', options({ x5c: fx.x5c }));
    expect(headerKeys(token)).toEqual(['alg', 'x5c', 'typ']);
  });

  it('同期・非同期の署名関数は同じ出力を返す', async () => {
    const list = newList();
    const input = {
      issuer: ISSUER,
      uri: URI,
      bits: 1 as const,
      lst: (await list.snapshot()).lst,
    };
    const sync = signStatusListToken(input, fx.signer, options({ x5c: fx.x5c }));
    expect(await signStatusListTokenAsync(input, fx.signer, options({ x5c: fx.x5c }))).toBe(sync);
  });

  it('x5c を渡さない発行は従来と完全に一致する（ヘッダは alg と typ だけ）', async () => {
    const list = newList();
    const plain = await list.issueToken(fx.signer, options());
    expect(headerKeys(plain)).toEqual(['alg', 'typ']);
    expect(await list.issueToken(fx.signer, options({ x5c: undefined }))).toBe(plain);
  });

  it('Object.prototype.x5c の汚染は発行ヘッダへ載らない', async () => {
    const token = await withPollutedPrototype({ x5c: fx.x5c }, () =>
      newList().issueToken(fx.signer, options()),
    );
    expect(headerKeys(token)).toEqual(['alg', 'typ']);
  });
});

describe('Status List Token は不合格の x5c を署名前に拒否する', () => {
  const input = { issuer: ISSUER, uri: URI, bits: 1 as const, lst: 'eNpjYAAAAAIAAQ' };

  function countingSigner(): { signer: typeof fx.signer; calls: () => number } {
    let calls = 0;
    return {
      signer: {
        ...fx.signer,
        sign: (data: Uint8Array): Uint8Array => {
          calls += 1;
          return fx.signer.sign(data);
        },
      },
      calls: () => calls,
    };
  }

  const selfSigned = makeRpCertificate({ subject: { organizationName: 'Self' }, kind: 'ec' });
  const invalid: ReadonlyArray<readonly [string, string, unknown, typeof fx.signer | undefined]> = [
    ['空配列', 'invalid_x5c', [], undefined],
    ['標準 base64 でない', 'invalid_x5c', ['!!!'], undefined],
    ['配列でない', 'invalid_x5c', 'abc', undefined],
    [
      'Trust Anchor（自己署名）を含む',
      'x5c_self_signed',
      [...fx.x5c, base64.encode(fx.ca.der)],
      undefined,
    ],
    [
      'leaf が自己署名',
      'x5c_self_signed',
      [base64.encode(selfSigned.der)],
      es256SignerOf(selfSigned.privateKey),
    ],
    [
      'leaf の鍵が signer と不一致',
      'x5c_key_mismatch',
      fx.x5c,
      createPrivateKeySigner(new Uint8Array(32).fill(9), 'ES256'),
    ],
  ];

  for (const [name, reason, x5c, signerOverride] of invalid) {
    it(`${name}は ${reason}（同期・非同期とも署名しない）`, async () => {
      const sync = countingSigner();
      const syncSigner = signerOverride ?? sync.signer;
      expect(reasonOf(() => signStatusListToken(input, syncSigner, options({ x5c })))).toBe(reason);
      expect(sync.calls()).toBe(0);

      const asyncSide = countingSigner();
      const asyncSigner = signerOverride ?? asyncSide.signer;
      expect(
        reasonOf(() => {
          // 非同期版も入力検査は署名より前（Promise を返す前）に同期的に投げる既存の流儀。
          void signStatusListTokenAsync(input, asyncSigner, options({ x5c }));
        }),
      ).toBe(reason);
      expect(asyncSide.calls()).toBe(0);
    });
  }
});
