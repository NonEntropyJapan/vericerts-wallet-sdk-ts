/**
 * 署名アルゴリズムが未対応（SHA-384 系など。`signatureAlg === undefined`）で subject DN == issuer DN の
 * 証明書は、同期版・非同期版とも**自己署名とみなす**（fail-closed。#4087 のレビュー指摘）。
 *
 * 署名を確かめられない自己発行証明書を「自己署名でない」と判定すると、HAIP の MUST NOT（署名者が自己署名）
 * の検査をすり抜ける。特に Trust Anchor 一覧に登録済みの leaf は、チェーン検証が「一覧と一致」で通しうる。
 * DN が異なる証明書（別の主体が発行したもの）は、未対応 alg でも自己署名とは判定しない。
 */

import { describe, expect, it } from 'bun:test';
import { base64 } from '@scure/base';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { parseCertificate } from '../../etsi-tsl/x509.js';
import { makeRpCertificate } from '../../rp-access/__tests__/fixtures.js';
import { prepareIssuanceX5c } from '../issuance-x5c.js';
import {
  classifyTrustAnchorHygiene,
  isSelfSignedCertificate,
  x5cChainViolatesHygiene,
} from '../self-signed.js';
import { isSelfSignedCertificateSync } from '../self-signed-sync.js';
import { withUnsupportedSignatureAlg } from './unsupported-alg-cert.js';

const SUBJECT = { organizationName: 'Unsupported Alg', country: 'DE' } as const;

function selfIssued(): Uint8Array {
  return withUnsupportedSignatureAlg(makeRpCertificate({ subject: SUBJECT, kind: 'ec' }).der);
}

function issuedByOther(): Uint8Array {
  const ca = makeRpCertificate({ subject: { organizationName: 'Other CA' }, kind: 'ec', ca: true });
  const leaf = makeRpCertificate({
    subject: SUBJECT,
    kind: 'ec',
    serial: 5,
    issuer: { name: ca.subjectName, privateKey: ca.privateKey, kind: 'ec' },
  });
  return withUnsupportedSignatureAlg(leaf.der);
}

describe('未対応の署名アルゴリズムの証明書', () => {
  it('ヘルパーの証明書は SDK が署名アルゴリズムを解せない', () => {
    expect(parseCertificate(selfIssued()).signatureAlg).toBeUndefined();
  });

  it('DN が一致する（自己発行）なら同期・非同期とも自己署名とみなす', async () => {
    const der = selfIssued();
    expect(isSelfSignedCertificateSync(der)).toBe(true);
    expect(await isSelfSignedCertificate(der)).toBe(true);
  });

  it('DN が一致しない（別の主体が発行）なら自己署名とみなさない', async () => {
    const der = issuedByOther();
    expect(parseCertificate(der).signatureAlg).toBeUndefined();
    expect(isSelfSignedCertificateSync(der)).toBe(false);
    expect(await isSelfSignedCertificate(der)).toBe(false);
  });

  it('classifyTrustAnchorHygiene は Trust Anchor 一覧に載っていても self_signed', async () => {
    const der = selfIssued();
    expect(await classifyTrustAnchorHygiene(der)).toBe('self_signed');
    expect(await classifyTrustAnchorHygiene(der, [der])).toBe('self_signed');
  });

  it('x5cChainViolatesHygiene は未対応 alg の自己発行 leaf を違反とする', async () => {
    const der = selfIssued();
    expect(await x5cChainViolatesHygiene({ leafDer: der, intermediatesDer: [] }, [der])).toBe(true);
    expect(await x5cChainViolatesHygiene({ leafDer: der, intermediatesDer: [] }, [])).toBe(true);
  });

  it('発行側の x5c 検査は未対応 alg の自己発行証明書を x5c_self_signed で拒否する', () => {
    const leaf = makeRpCertificate({ subject: SUBJECT, kind: 'ec' });
    const der = withUnsupportedSignatureAlg(leaf.der);
    let error: unknown;
    try {
      // 署名鍵の一致より自己署名の判定が先に落ちる（鍵はダミーでよい）。
      prepareIssuanceX5c([base64.encode(der)], { kty: 'EC', crv: 'P-256', x: 'AA', y: 'AA' });
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(VericertsError);
    expect((error as VericertsError).code).toBe(ErrorCodes.VC_SCHEMA_INVALID);
    expect((error as VericertsError).context?.reason).toBe('x5c_self_signed');
  });
});
