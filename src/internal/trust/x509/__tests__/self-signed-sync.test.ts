/**
 * `trust/x509/self-signed-sync`（同期の自己署名判定）の単体テスト。
 *
 * 同期の `createSdJwt` が署名前に `x5c` の自己署名を拒否するために置く。判定は非同期版
 * （`isSelfSignedCertificate`）と**同じ結果**でなければならないので、境界ケースごとに両者を突き合わせる。
 * 例外は RSA だけ: 同期に署名を検証できないので、subject DN == issuer DN なら自己署名とみなす（保守側）。
 */

import { describe, expect, it } from 'bun:test';
import { makeRpCertificate, type RpCertFixture } from '../../rp-access/__tests__/fixtures.js';
import { isSelfSignedCertificate } from '../self-signed.js';
import { isSelfSignedCertificateSync } from '../self-signed-sync.js';

const SUBJECT = { organizationName: 'Sync Hygiene Subject', country: 'DE' } as const;

function makeCa(kind: 'ec' | 'rsa' = 'ec'): RpCertFixture {
  return makeRpCertificate({
    subject: { organizationName: 'Sync Hygiene CA', country: 'DE' },
    kind,
    ca: true,
    serial: 10,
  });
}

function flipLastByte(der: Uint8Array): Uint8Array {
  const broken = Uint8Array.from(der);
  broken[broken.length - 1] = (broken[broken.length - 1] as number) ^ 0xff;
  return broken;
}

describe('isSelfSignedCertificateSync', () => {
  const cases: ReadonlyArray<readonly [string, () => Uint8Array, boolean, boolean]> = [
    [
      'EC の自己署名証明書',
      () => makeRpCertificate({ subject: SUBJECT, kind: 'ec' }).der,
      true,
      true,
    ],
    [
      'RSA の自己署名証明書',
      () => makeRpCertificate({ subject: SUBJECT, kind: 'rsa' }).der,
      true,
      true,
    ],
    ['自己署名の CA ルート（EC）', () => makeCa('ec').der, true, true],
    ['自己署名の CA ルート（RSA）', () => makeCa('rsa').der, true, true],
    [
      'CA が発行した EC の証明書',
      () => {
        const ca = makeCa();
        return makeRpCertificate({
          subject: SUBJECT,
          kind: 'ec',
          issuer: { name: ca.subjectName, privateKey: ca.privateKey, kind: 'ec' },
        }).der;
      },
      false,
      false,
    ],
    [
      'RSA の CA が発行した EC の証明書',
      () => {
        const ca = makeCa('rsa');
        return makeRpCertificate({
          subject: SUBJECT,
          kind: 'ec',
          issuer: { name: ca.subjectName, privateKey: ca.privateKey, kind: 'rsa' },
        }).der;
      },
      false,
      false,
    ],
    [
      'DN だけ一致する自己発行（別の鍵が署名した鍵ロールオーバー）',
      () => {
        const other = makeRpCertificate({ subject: SUBJECT, kind: 'ec', serial: 3 });
        return makeRpCertificate({
          subject: SUBJECT,
          kind: 'ec',
          serial: 4,
          issuer: { name: other.subjectName, privateKey: other.privateKey, kind: 'ec' },
        }).der;
      },
      false,
      false,
    ],
    [
      '署名が壊れた EC の自己署名証明書',
      () => flipLastByte(makeRpCertificate({ subject: SUBJECT, kind: 'ec' }).der),
      false,
      false,
    ],
    [
      '署名が壊れた RSA の自己署名証明書（同期は DN 一致だけで保守側に倒す）',
      () => flipLastByte(makeRpCertificate({ subject: SUBJECT, kind: 'rsa' }).der),
      true,
      false,
    ],
  ];

  for (const [name, build, expectedSync, expectedAsync] of cases) {
    it(`${name}: 同期 ${expectedSync} / 非同期 ${expectedAsync}`, async () => {
      const der = build();
      expect(isSelfSignedCertificateSync(der)).toBe(expectedSync);
      expect(await isSelfSignedCertificate(der)).toBe(expectedAsync);
    });
  }

  it('DER として解釈できない入力は例外（非同期版と同じ）', () => {
    expect(() => isSelfSignedCertificateSync(new Uint8Array([1, 2, 3]))).toThrow();
  });
});
