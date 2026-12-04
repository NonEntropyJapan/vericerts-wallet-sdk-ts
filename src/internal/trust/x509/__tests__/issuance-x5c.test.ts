/**
 * `trust/x509/issuance-x5c`（発行時の `x5c` 検査）の単体テスト（HAIP 1.0 §6.1.1 / #4087）。
 *
 * 不合格はいずれも署名前に `3002`（`VC_SCHEMA_INVALID`）+ 固定の `context.reason` で拒否する。
 * 合格した `x5c` は標準 base64（パディング付き）へ正規化して返す。
 */

import { describe, expect, it } from 'bun:test';
import { base64 } from '@scure/base';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { es256SignerOf, makeStatusChain } from '../../../issuer/__tests__/x5c/x5c-fixtures.js';
import { MAX_INTERMEDIATES } from '../../etsi-tsl/chain.js';
import { makeRpCertificate } from '../../rp-access/__tests__/fixtures.js';
import { prepareIssuanceX5c } from '../issuance-x5c.js';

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

describe('prepareIssuanceX5c', () => {
  const fx = makeStatusChain({ intermediate: true });
  const key = fx.signer.publicKeyJwk;

  it('leaf + 中間（Trust Anchor を含まない）を受理し、標準 base64 で返す', () => {
    expect(prepareIssuanceX5c(fx.x5c, key)).toEqual(fx.x5c);
  });

  it('前後の空白は落として正規化する', () => {
    const padded = fx.x5c.map((entry) => ` ${entry}\n`);
    expect(prepareIssuanceX5c(padded, key)).toEqual(fx.x5c);
  });

  it('空配列は invalid_x5c', () => {
    expect(reasonOf(() => prepareIssuanceX5c([], key))).toBe('invalid_x5c');
  });

  it('配列でない値は invalid_x5c', () => {
    expect(reasonOf(() => prepareIssuanceX5c('abc', key))).toBe('invalid_x5c');
    expect(reasonOf(() => prepareIssuanceX5c({ 0: 'abc', length: 1 }, key))).toBe('invalid_x5c');
  });

  it('文字列でない・空の要素は invalid_x5c', () => {
    expect(reasonOf(() => prepareIssuanceX5c([1], key))).toBe('invalid_x5c');
    expect(reasonOf(() => prepareIssuanceX5c([''], key))).toBe('invalid_x5c');
  });

  it('標準 base64 でない（base64url・不正文字）は invalid_x5c', () => {
    const leaf = fx.x5c[0] as string;
    expect(reasonOf(() => prepareIssuanceX5c(['!!!'], key))).toBe('invalid_x5c');
    const urlSafe = leaf.replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
    // 証明書の base64 は数百文字あるので `+` / `/` を含み、base64url 化すると別の文字列になる。
    expect(urlSafe).not.toBe(leaf);
    expect(reasonOf(() => prepareIssuanceX5c([urlSafe], key))).toBe('invalid_x5c');
  });

  it('DER として解釈できない証明書は invalid_x5c', () => {
    expect(
      reasonOf(() => prepareIssuanceX5c([base64.encode(new Uint8Array([1, 2, 3]))], key)),
    ).toBe('invalid_x5c');
  });

  it('枚数が MAX_INTERMEDIATES + 1 を超える x5c は invalid_x5c', () => {
    const leaf = fx.x5c[0] as string;
    const tooMany = Array.from({ length: MAX_INTERMEDIATES + 2 }, () => leaf);
    expect(reasonOf(() => prepareIssuanceX5c(tooMany, key))).toBe('invalid_x5c');
  });

  it('leaf が自己署名なら x5c_self_signed', () => {
    const selfSigned = makeRpCertificate({ subject: { organizationName: 'Self' }, kind: 'ec' });
    const signer = es256SignerOf(selfSigned.privateKey);
    expect(
      reasonOf(() => prepareIssuanceX5c([base64.encode(selfSigned.der)], signer.publicKeyJwk)),
    ).toBe('x5c_self_signed');
  });

  it('チェーンに自己署名の証明書（Trust Anchor 相当）を含むと x5c_self_signed', () => {
    const withAnchor = [...fx.x5c, base64.encode(fx.ca.der)];
    expect(reasonOf(() => prepareIssuanceX5c(withAnchor, key))).toBe('x5c_self_signed');
  });

  it('leaf の公開鍵が signer の公開鍵と一致しないと x5c_key_mismatch', () => {
    const other = es256SignerOf(makeRpCertificate({ subject: {}, kind: 'ec' }).privateKey);
    expect(reasonOf(() => prepareIssuanceX5c(fx.x5c, other.publicKeyJwk))).toBe('x5c_key_mismatch');
  });

  it('leaf が P-256 でない（RSA）証明書は x5c_key_mismatch', () => {
    const rsa = makeStatusChain({ leafKind: 'rsa' });
    expect(reasonOf(() => prepareIssuanceX5c(rsa.x5c, key))).toBe('x5c_key_mismatch');
  });
});
