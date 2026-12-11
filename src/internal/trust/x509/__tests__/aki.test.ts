/**
 * `authorityKeyIdentifierOfCertificate`（AuthorityKeyIdentifier の `keyIdentifier`、RFC 5280 §4.2.1.1）の単体テスト。
 *
 * DCQL `trusted_authorities`（`aki`）が保持 VC の `x5c` 内の証明書を識別する値の供給元。読めない・持たない
 * 証明書は例外ではなく `undefined`（fail-closed）で、証明書本文を例外に載せない。
 */

import { describe, expect, it } from 'bun:test';
import { makeCertificate } from '../../etsi-tsl/__tests__/fixtures.js';
import { authorityKeyIdentifierOfCertificate } from '../aki.js';

const KEY_ID = [0x01, 0x02, 0x03, 0xfe, 0xff, 0x00, 0x7f];

describe('authorityKeyIdentifierOfCertificate', () => {
  it('keyIdentifier [0] のバイト列をそのまま返す', () => {
    const cert = makeCertificate({ cn: 'Leaf', kind: 'ec', authorityKeyId: KEY_ID });
    expect([...(authorityKeyIdentifierOfCertificate(cert.der) as Uint8Array)]).toEqual(KEY_ID);
  });

  it('AKI 拡張を持たない証明書は undefined', () => {
    const cert = makeCertificate({ cn: 'Leaf', kind: 'ec' });
    expect(authorityKeyIdentifierOfCertificate(cert.der)).toBeUndefined();
  });

  it('keyIdentifier を持たない AKI（authorityCertSerialNumber [2] のみ）は undefined', () => {
    const cert = makeCertificate({
      cn: 'Leaf',
      kind: 'ec',
      rawAuthorityKeyIdExtnValue: [0x30, 0x03, 0x82, 0x01, 0x05],
    });
    expect(authorityKeyIdentifierOfCertificate(cert.der)).toBeUndefined();
  });

  it('空の keyIdentifier は undefined（長さ 0 の識別子を一致に使わせない）', () => {
    const cert = makeCertificate({
      cn: 'Leaf',
      kind: 'ec',
      rawAuthorityKeyIdExtnValue: [0x30, 0x02, 0x80, 0x00],
    });
    expect(authorityKeyIdentifierOfCertificate(cert.der)).toBeUndefined();
  });

  it('SEQUENCE でない extnValue は、中身のタグが 0x80 でも識別子に化けない', () => {
    // OCTET STRING（0x04）の中に [0] 要素に見えるバイト列を置く。
    const cert = makeCertificate({
      cn: 'Leaf',
      kind: 'ec',
      rawAuthorityKeyIdExtnValue: [0x04, 0x03, 0x80, 0x01, 0xaa],
    });
    expect(authorityKeyIdentifierOfCertificate(cert.der)).toBeUndefined();
  });

  it('DER として壊れた入力・空入力は例外にせず undefined', () => {
    const cert = makeCertificate({ cn: 'Leaf', kind: 'ec', authorityKeyId: KEY_ID });
    expect(authorityKeyIdentifierOfCertificate(cert.der.slice(0, 20))).toBeUndefined();
    expect(authorityKeyIdentifierOfCertificate(new Uint8Array(0))).toBeUndefined();
    expect(authorityKeyIdentifierOfCertificate(Uint8Array.of(0x30, 0x00))).toBeUndefined();
  });
});
