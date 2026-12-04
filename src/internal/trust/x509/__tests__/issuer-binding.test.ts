/**
 * `issuerMatchesSan`（`iss` ↔ leaf 証明書 SubjectAltName の束縛規則、Issue #4085）の単体テスト。
 *
 * SD-JWT VC（`wallet/issuer-trust`）・Status List Token・署名付き Issuer Metadata が同じ規則で
 * 共有する関数なので、呼び出し経路に依らず規則そのものをここで固定する。
 * 受領経路まで通した回帰は `wallet/__tests__/issuer-trust/x5c-san-binding.test.ts` にある。
 */

import { describe, expect, it } from 'bun:test';
import { makeRpCertificate } from '../../rp-access/__tests__/fixtures.js';
import { issuerMatchesSan } from '../issuer-binding.js';

/** SAN を載せた leaf 証明書の DER。 */
function leaf(san: { origin?: string; dnsNames?: readonly string[] }): Uint8Array {
  return makeRpCertificate({
    subject: { organizationName: 'Issuer' },
    kind: 'ec',
    ...san,
  }).der;
}

describe('issuerMatchesSan: URI SAN（従来規則）', () => {
  const cert = leaf({ origin: 'https://ex.example.eu/tenant-a' });

  it('完全一致・末尾スラッシュ・既定ポートの揺れは一致する', () => {
    expect(issuerMatchesSan('https://ex.example.eu/tenant-a', cert)).toBe(true);
    expect(issuerMatchesSan('https://ex.example.eu/tenant-a/', cert)).toBe(true);
    expect(issuerMatchesSan('https://EX.example.eu:443/tenant-a', cert)).toBe(true);
  });

  it('パス・userinfo・query が違えば一致しない', () => {
    expect(issuerMatchesSan('https://ex.example.eu/tenant-b', cert)).toBe(false);
    expect(issuerMatchesSan('https://a@ex.example.eu/tenant-a', cert)).toBe(false);
    expect(issuerMatchesSan('https://ex.example.eu/tenant-a?x=1', cert)).toBe(false);
  });

  it('origin だけの iss は、パスつき URI SAN の証明書に束縛されない', () => {
    expect(issuerMatchesSan('https://ex.example.eu', cert)).toBe(false);
  });
});

describe('issuerMatchesSan: dNSName SAN（origin のみの https iss に限る）', () => {
  const cert = leaf({ dnsNames: ['issuer.example.eu'] });

  it('origin のみの https iss は大文字小文字・ポートを問わずホスト名で一致する', () => {
    expect(issuerMatchesSan('https://issuer.example.eu', cert)).toBe(true);
    expect(issuerMatchesSan('https://issuer.example.eu/', cert)).toBe(true);
    expect(issuerMatchesSan('HTTPS://Issuer.Example.EU', cert)).toBe(true);
    expect(issuerMatchesSan('https://issuer.example.eu:8443', cert)).toBe(true);
    expect(issuerMatchesSan('https://issuer.example.eu:8443/', cert)).toBe(true);
  });

  it('パス・query・fragment・userinfo を持つ iss は一致しない', () => {
    for (const iss of [
      'https://issuer.example.eu/tenant-a',
      'https://issuer.example.eu//',
      'https://issuer.example.eu/.',
      'https://issuer.example.eu/..',
      'https://issuer.example.eu?',
      'https://issuer.example.eu/?a=b',
      'https://issuer.example.eu#',
      'https://issuer.example.eu/#a',
      'https://a@issuer.example.eu',
      'https://@issuer.example.eu',
      'https://issuer.example.eu\\tenant-a',
    ]) {
      expect(issuerMatchesSan(iss, cert)).toBe(false);
    }
  });

  it('前後・内部の空白や制御文字で URL パーサの正規化に頼った一致をさせない', () => {
    expect(issuerMatchesSan(' https://issuer.example.eu', cert)).toBe(false);
    expect(issuerMatchesSan('https://issuer.example.eu ', cert)).toBe(false);
    expect(issuerMatchesSan('https://issuer.example.eu\n/', cert)).toBe(false);
    expect(issuerMatchesSan('https://issuer.exam\tple.eu', cert)).toBe(false);
  });

  it('https 以外・パースできない iss は一致しない', () => {
    expect(issuerMatchesSan('http://issuer.example.eu', cert)).toBe(false);
    expect(issuerMatchesSan('did:web:issuer.example.eu', cert)).toBe(false);
    expect(issuerMatchesSan('issuer.example.eu', cert)).toBe(false);
    expect(issuerMatchesSan('https://', cert)).toBe(false);
    expect(issuerMatchesSan('https://issuer.example.eu:notaport', cert)).toBe(false);
  });

  it('ホストが違えば一致しない（親ドメイン・サブドメイン・末尾ドット付きも別ホスト）', () => {
    expect(issuerMatchesSan('https://example.eu', cert)).toBe(false);
    expect(issuerMatchesSan('https://sub.issuer.example.eu', cert)).toBe(false);
    expect(issuerMatchesSan('https://issuer.example.eu.', cert)).toBe(false);
  });

  it('ワイルドカード dNSName は一致に使わない', () => {
    const wildcard = leaf({ dnsNames: ['*.example.eu'] });

    expect(issuerMatchesSan('https://issuer.example.eu', wildcard)).toBe(false);
    expect(issuerMatchesSan('https://*.example.eu', wildcard)).toBe(false);
    expect(issuerMatchesSan('https://%2A.example.eu', wildcard)).toBe(false);
  });

  it('ワイルドカードと完全一致の dNSName が並んでいれば、完全一致のほうで束縛される', () => {
    const both = leaf({ dnsNames: ['*.example.eu', 'issuer.example.eu'] });

    expect(issuerMatchesSan('https://issuer.example.eu', both)).toBe(true);
    expect(issuerMatchesSan('https://other.example.eu', both)).toBe(false);
  });

  it('dNSName も URI も持たない leaf・読めない DER は一致しない', () => {
    expect(issuerMatchesSan('https://issuer.example.eu', leaf({}))).toBe(false);
    expect(issuerMatchesSan('https://issuer.example.eu', new Uint8Array([0x30, 0x80, 0x01]))).toBe(
      false,
    );
  });
});
