/**
 * Status List Token の `x5c` 鍵解決（HAIP 1.0 §6.1 / Token Status List draft-14 §11.3 / #4084）。
 *
 * `issuerTrustAnchors` + `expectedIssuer` を指定した解決器は、Token ヘッダの `x5c` を Trust Anchor まで
 * 検証し（leaf は自己署名不可・`x5c` に Trust Anchor を含めない）、`expectedIssuer` を leaf の SAN へ
 * 束縛し、leaf の P-256 鍵で署名を検証する。`x5c` の無い Token は拒否する（外部の鍵へフォールバックしない）。
 *
 * 失敗の `reason` は固定（`status_list_key_unresolved`）。どの段で落ちたかを観測チャネルにしない
 * （`wallet/issuer-trust/unresolvable.ts` と同じ規約）。証明書の期限切れだけが 3024。
 */

import { describe, expect, it } from 'bun:test';
import { base64 } from '@scure/base';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { makeRpCertificate } from '../../../trust/rp-access/__tests__/fixtures.js';
import { withUnsupportedSignatureAlg } from '../../../trust/x509/__tests__/unsupported-alg-cert.js';
import { createStatusListCache } from '../../status-list-cache.js';
import { createStatusListResolver } from '../../status-list-resolver.js';
import {
  es256SignerOf,
  ISSUER,
  makeStatusChain,
  NOW,
  REVOKED_REF,
  type StatusChainFixture,
  signStatusToken,
  VALID_REF,
} from './x5c-fixtures.js';

const REASON = 'status_list_key_unresolved';

/** 解決器を作り、`ref` を解決する。`now` は注入する（実時計・sleep を使わない）。 */
async function resolveWith(
  fx: Pick<StatusChainFixture, 'anchors'>,
  token: string,
  opts: { ref?: typeof VALID_REF; now?: number; expectedIssuer?: string } = {},
) {
  const resolver = createStatusListResolver({
    fetchToken: async () => token,
    issuerTrustAnchors: fx.anchors,
    expectedIssuer: opts.expectedIssuer ?? ISSUER,
    purpose: 'revocation',
    nowSeconds: () => opts.now ?? NOW,
  });
  return resolver.resolve(opts.ref ?? VALID_REF);
}

async function errorOf(promise: Promise<unknown>): Promise<VericertsError> {
  const error = await promise.then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(VericertsError);
  return error as VericertsError;
}

/** 3010（鍵を解決できない）で固定の reason を持つこと。 */
async function expectKeyUnresolved(promise: Promise<unknown>): Promise<void> {
  const error = await errorOf(promise);
  expect(error.code).toBe(ErrorCodes.SIG_INVALID);
  expect(error.context).toEqual({ reason: REASON });
}

describe('Status List Token の x5c 鍵解決（正常系）', () => {
  it('Trust Anchor に直接連鎖する leaf の x5c で検証でき、ビット値を読める', async () => {
    const fx = makeStatusChain();
    const token = await signStatusToken(fx);

    expect(await resolveWith(fx, token)).toMatchObject({ valid: true, value: 0 });
    expect(await resolveWith(fx, token, { ref: REVOKED_REF })).toMatchObject({
      valid: false,
      value: 1,
    });
  });

  it('中間 CA を挟んだ x5c（[leaf, 中間]）でも検証できる', async () => {
    const fx = makeStatusChain({ intermediate: true });
    const token = await signStatusToken(fx);

    expect(await resolveWith(fx, token, { ref: REVOKED_REF })).toMatchObject({ value: 1 });
  });

  it('URI SAN の無い leaf でも、origin のみの https expectedIssuer なら dNSName SAN で束縛できる（#4085 と同じ規則）', async () => {
    const fx = makeStatusChain({ san: null, dnsNames: ['issuer.example.eu'] });
    const token = await signStatusToken(fx);

    expect(await resolveWith(fx, token)).toMatchObject({ valid: true });
  });

  it('キャッシュ命中時も x5c を検証し直す（取得結果をキャッシュし、検証済みとは扱わない）', async () => {
    // leaf は NOW + 30 秒で失効。キャッシュ TTL（最大 60 秒）の内側で期限を跨ぐ。
    const fx = makeStatusChain({ leafNotAfter: new Date((NOW + 30) * 1000) });
    const token = await signStatusToken(fx);
    let now = NOW;
    let fetches = 0;
    const resolver = createStatusListResolver({
      fetchToken: async () => {
        fetches += 1;
        return token;
      },
      issuerTrustAnchors: fx.anchors,
      expectedIssuer: ISSUER,
      purpose: 'revocation',
      statusCache: createStatusListCache(() => now),
      nowSeconds: () => now,
    });

    expect(await resolver.resolve(VALID_REF)).toMatchObject({ valid: true });
    now = NOW + 31;
    const error = await errorOf(resolver.resolve(VALID_REF));

    expect(fetches).toBe(1);
    expect(error.code).toBe(ErrorCodes.VC_EXPIRED);
  });
});

describe('Status List Token の x5c 鍵解決（拒否）', () => {
  it('x5c の無い Token は拒否する（issuerTrustAnchors 指定時は外部の鍵へフォールバックしない）', async () => {
    const fx = makeStatusChain();
    const token = await signStatusToken(fx, { x5c: undefined, header: { kid: 'k1' } });

    await expectKeyUnresolved(resolveWith(fx, token));
  });

  it('x5c が構造不正（配列でない・空・base64 でない）なら拒否する', async () => {
    const fx = makeStatusChain();
    for (const x5c of ['not-an-array', [], ['!!!']]) {
      const token = await signStatusToken(fx, { x5c: x5c as never });

      await expectKeyUnresolved(resolveWith(fx, token));
    }
  });

  it('チェーンが Trust Anchor に届かない（別の CA の Trust Anchor を設定）なら拒否する', async () => {
    const fx = makeStatusChain();
    const other = makeStatusChain();
    const token = await signStatusToken(fx);

    await expectKeyUnresolved(resolveWith(other, token));
  });

  it('中間 CA が欠けて Trust Anchor に届かないなら拒否する', async () => {
    const fx = makeStatusChain({ intermediate: true });
    const token = await signStatusToken(fx, { x5c: fx.x5c.slice(0, 1) });

    await expectKeyUnresolved(resolveWith(fx, token));
  });

  it('x5c に Trust Anchor 自身を含む Token は、連鎖が成立していても拒否する', async () => {
    const fx = makeStatusChain();
    const token = await signStatusToken(fx, { x5c: [...fx.x5c, base64.encode(fx.ca.der)] });

    await expectKeyUnresolved(resolveWith(fx, token));
  });

  it('leaf が自己署名なら、Trust Anchor 一覧に登録済みでも拒否する', async () => {
    const selfSigned = makeRpCertificate({
      subject: { organizationName: 'Self Signed' },
      kind: 'ec',
      origin: ISSUER,
    });
    const fx = makeStatusChain();
    const token = await signStatusToken(
      { ...fx, signer: es256SignerOf(selfSigned.privateKey) },
      { x5c: [base64.encode(selfSigned.der)] },
    );
    const registered = { anchors: [{ certDer: selfSigned.der, granted: true }] };

    await expectKeyUnresolved(resolveWith(registered, token));
    await expectKeyUnresolved(resolveWith(fx, token));
  });

  it('署名アルゴリズム未対応（SHA-384 系）の自己発行 leaf は、Trust Anchor 一覧に登録済みでも拒否する', async () => {
    const selfSigned = makeRpCertificate({
      subject: { organizationName: 'Self Signed Sha384' },
      kind: 'ec',
      origin: ISSUER,
    });
    const der = withUnsupportedSignatureAlg(selfSigned.der);
    const fx = makeStatusChain();
    const token = await signStatusToken(
      { ...fx, signer: es256SignerOf(selfSigned.privateKey) },
      { x5c: [base64.encode(der)] },
    );

    await expectKeyUnresolved(resolveWith({ anchors: [{ certDer: der, granted: true }] }, token));
  });

  it('leaf の SAN が expectedIssuer と一致しないなら拒否する', async () => {
    const fx = makeStatusChain({ san: 'https://other.example.eu' });
    const token = await signStatusToken(fx);

    await expectKeyUnresolved(resolveWith(fx, token));
  });

  it('leaf に SAN が無いなら拒否する', async () => {
    const fx = makeStatusChain({ san: null });
    const token = await signStatusToken(fx);

    await expectKeyUnresolved(resolveWith(fx, token));
  });

  it('leaf の鍵が P-256 でない（RSA）なら拒否する', async () => {
    const fx = makeStatusChain({ leafKind: 'rsa' });
    const token = await signStatusToken(fx);

    await expectKeyUnresolved(resolveWith(fx, token));
  });

  it('署名が leaf の鍵のものでないなら拒否する', async () => {
    const fx = makeStatusChain();
    const stranger = es256SignerOf(makeRpCertificate({ subject: {}, kind: 'ec' }).privateKey);
    const token = await signStatusToken(fx, { signer: stranger });

    // 鍵は解決できているので、`issuerPublicKey` 経路と同じ署名不一致（reason なしの 3010）。
    expect((await errorOf(resolveWith(fx, token))).code).toBe(ErrorCodes.SIG_INVALID);
  });

  it('leaf が期限切れなら VC_EXPIRED（3024）で拒否する', async () => {
    const fx = makeStatusChain({ leafNotAfter: new Date((NOW - 3600) * 1000) });
    const token = await signStatusToken(fx);

    const error = await errorOf(resolveWith(fx, token));

    expect(error.code).toBe(ErrorCodes.VC_EXPIRED);
    expect(error.context).toEqual({ reason: 'status_list_certificate_expired' });
  });

  it('leaf がまだ有効でない（notBefore が未来）なら拒否する', async () => {
    const fx = makeStatusChain({ leafNotBefore: new Date((NOW + 3600) * 1000) });
    const token = await signStatusToken(fx);

    await expectKeyUnresolved(resolveWith(fx, token));
  });

  it('期限切れでも、そもそも連鎖しない leaf は 3024 ではなく 3010 にする（期限切れかどうかで観測させない）', async () => {
    const fx = makeStatusChain({ leafNotAfter: new Date((NOW - 3600) * 1000) });
    const token = await signStatusToken(fx);

    await expectKeyUnresolved(resolveWith(makeStatusChain(), token));
  });

  it('x5c で検証できても typ が statuslist+jwt でなければ 3002 のまま（既存の検査を保つ）', async () => {
    const fx = makeStatusChain();
    const token = await signStatusToken(fx, { header: { typ: 'JWT' } });

    expect((await errorOf(resolveWith(fx, token))).code).toBe(ErrorCodes.VC_SCHEMA_INVALID);
  });
});
