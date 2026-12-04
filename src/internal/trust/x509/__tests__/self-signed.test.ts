/**
 * `trust/x509/self-signed`（自己署名・Trust Anchor 混入の判定）の単体テスト。
 *
 * HAIP 1.0 §5 は「要求に署名する証明書は自己署名であってはならない」「`x5c` に Trust Anchor を
 * 含めない」を課す。後続の検査（x509_hash の JAR・署名付き Issuer Metadata・Status List Token）が
 * 同じ判定を使うので、判定の境界（DN だけ一致する自己発行・署名が壊れた証明書）をここで固定する。
 */

import { describe, expect, it } from 'bun:test';
import { makeRpCertificate, type RpCertFixture } from '../../rp-access/__tests__/fixtures.js';
import {
  classifyTrustAnchorHygiene,
  isListedTrustAnchor,
  isSelfSignedCertificate,
  x5cChainViolatesHygiene,
} from '../self-signed.js';

const SUBJECT = { organizationName: 'Hygiene Subject', country: 'DE' } as const;

function makeCa(): RpCertFixture {
  return makeRpCertificate({
    subject: { organizationName: 'Hygiene CA', country: 'DE' },
    kind: 'ec',
    ca: true,
    serial: 10,
  });
}

function makeIssuedBy(ca: RpCertFixture): RpCertFixture {
  return makeRpCertificate({
    subject: SUBJECT,
    kind: 'ec',
    serial: 11,
    issuer: { name: ca.subjectName, privateKey: ca.privateKey, kind: 'ec' },
  });
}

describe('isSelfSignedCertificate', () => {
  it('subject == issuer かつ自身の鍵で署名検証が通る証明書は自己署名', async () => {
    const selfSigned = makeRpCertificate({ subject: SUBJECT, kind: 'ec', serial: 1 });
    expect(await isSelfSignedCertificate(selfSigned.der)).toBe(true);
  });

  it('RSA の自己署名も判定できる', async () => {
    const selfSigned = makeRpCertificate({ subject: SUBJECT, kind: 'rsa', serial: 2 });
    expect(await isSelfSignedCertificate(selfSigned.der)).toBe(true);
  });

  it('CA が発行した証明書は自己署名ではない', async () => {
    expect(await isSelfSignedCertificate(makeIssuedBy(makeCa()).der)).toBe(false);
  });

  it('自己署名の CA ルート証明書も自己署名と判定する', async () => {
    expect(await isSelfSignedCertificate(makeCa().der)).toBe(true);
  });

  it('subject == issuer の DN でも別の鍵が署名した自己発行（鍵ロールオーバー）は自己署名ではない', async () => {
    const other = makeRpCertificate({ subject: SUBJECT, kind: 'ec', serial: 3 });
    const selfIssued = makeRpCertificate({
      subject: SUBJECT,
      kind: 'ec',
      serial: 4,
      issuer: { name: other.subjectName, privateKey: other.privateKey, kind: 'ec' },
    });
    expect(await isSelfSignedCertificate(selfIssued.der)).toBe(false);
  });

  it('署名が壊れている証明書は自己署名と判定しない', async () => {
    const selfSigned = makeRpCertificate({ subject: SUBJECT, kind: 'ec', serial: 5 });
    const broken = Uint8Array.from(selfSigned.der);
    // 末尾は署名値（BIT STRING）。1 バイト反転して署名検証を落とす。
    broken[broken.length - 1] = (broken[broken.length - 1] as number) ^ 0xff;
    expect(await isSelfSignedCertificate(broken)).toBe(false);
  });

  it('DER として解釈できない入力は例外（呼び出し側が不正証明書として拒否する）', async () => {
    await expect(isSelfSignedCertificate(new Uint8Array([1, 2, 3]))).rejects.toThrow();
  });
});

describe('isListedTrustAnchor', () => {
  it('一覧に同一 DER があれば true', () => {
    const ca = makeCa();
    expect(isListedTrustAnchor(ca.der, [makeIssuedBy(ca).der, Uint8Array.from(ca.der)])).toBe(true);
  });

  it('一覧に無い証明書・空の一覧は false', () => {
    const ca = makeCa();
    const leaf = makeIssuedBy(ca);
    expect(isListedTrustAnchor(leaf.der, [ca.der])).toBe(false);
    expect(isListedTrustAnchor(leaf.der, [])).toBe(false);
  });
});

describe('classifyTrustAnchorHygiene', () => {
  it('通常の（CA 発行・一覧外の）リーフは違反なし', async () => {
    const ca = makeCa();
    expect(await classifyTrustAnchorHygiene(makeIssuedBy(ca).der, [ca.der])).toBeUndefined();
  });

  it('自己署名は一覧が無くても self_signed', async () => {
    const selfSigned = makeRpCertificate({ subject: SUBJECT, kind: 'ec', serial: 6 });
    expect(await classifyTrustAnchorHygiene(selfSigned.der)).toBe('self_signed');
  });

  it('一覧に登録済みの自己署名も self_signed（登録は免罪にならない）', async () => {
    const selfSigned = makeRpCertificate({ subject: SUBJECT, kind: 'ec', serial: 7 });
    expect(await classifyTrustAnchorHygiene(selfSigned.der, [selfSigned.der])).toBe('self_signed');
  });

  it('自己署名ではないが一覧にある（中間 CA 型の Trust Anchor）証明書は trust_anchor', async () => {
    const ca = makeCa();
    const intermediate = makeIssuedBy(ca);
    expect(await classifyTrustAnchorHygiene(intermediate.der, [intermediate.der])).toBe(
      'trust_anchor',
    );
  });
});

describe('x5cChainViolatesHygiene（署名付き Issuer Metadata と Status List Token の共有判定）', () => {
  const ca = makeCa();
  const leaf = makeIssuedBy(ca);
  const intermediate = makeRpCertificate({
    subject: { organizationName: 'Hygiene Intermediate', country: 'DE' },
    kind: 'ec',
    ca: true,
    serial: 12,
    issuer: { name: ca.subjectName, privateKey: ca.privateKey, kind: 'ec' },
  });

  it('CA 発行の leaf（+ 一覧外の中間 CA）は違反なし', async () => {
    expect(
      await x5cChainViolatesHygiene({ leafDer: leaf.der, intermediatesDer: [] }, [ca.der]),
    ).toBe(false);
    expect(
      await x5cChainViolatesHygiene({ leafDer: leaf.der, intermediatesDer: [intermediate.der] }, [
        ca.der,
      ]),
    ).toBe(false);
  });

  it('leaf が自己署名なら（一覧に載っていても）違反', async () => {
    const selfSigned = makeRpCertificate({ subject: SUBJECT, kind: 'ec', serial: 13 });
    expect(
      await x5cChainViolatesHygiene({ leafDer: selfSigned.der, intermediatesDer: [] }, [
        selfSigned.der,
      ]),
    ).toBe(true);
  });

  it('x5c の中間位置に Trust Anchor 一覧の証明書を含むと違反', async () => {
    expect(
      await x5cChainViolatesHygiene({ leafDer: leaf.der, intermediatesDer: [ca.der] }, [ca.der]),
    ).toBe(true);
  });

  it('DER として読めない leaf は違反（読めない証明書を違反なしにしない）', async () => {
    expect(
      await x5cChainViolatesHygiene({ leafDer: new Uint8Array([1, 2, 3]), intermediatesDer: [] }, [
        ca.der,
      ]),
    ).toBe(true);
  });
});
