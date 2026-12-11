/**
 * `verifyRpAccessCertificate` の失効照合が、リーフに加えて `intermediatesDer` の各中間証明書にも
 * 及ぶこと（#45）。`revokedSerials` は発行者の区別を持たないシリアルだけの集合なので、その形のまま広げる。
 */

import { describe, expect, test } from 'bun:test';
import { ErrorCodes } from '../../../errors.js';
import type { QtspServiceCertificate } from '../../etsi-tsl/tsl.js';
import { verifyRpAccessCertificate } from '../verify.js';
import { makeRpCertificate, type RpCertFixture } from './fixtures.js';

type Kind = 'ec';

function issuerOf(c: RpCertFixture): {
  name: number[];
  privateKey: RpCertFixture['privateKey'];
  kind: Kind;
} {
  return { name: c.subjectName, privateKey: c.privateKey, kind: 'ec' };
}

/** root → intermediate × count → leaf。シリアル: root 100、中間 200 + i（`c8`…）、leaf 250（`fa`）。 */
function buildChain(count: number): {
  rp: RpCertFixture;
  intermediates: RpCertFixture[];
  anchors: QtspServiceCertificate[];
  intermediatesDer: Uint8Array[];
} {
  const root = makeRpCertificate({
    kind: 'ec',
    serial: 100,
    ca: true,
    subject: { organizationName: 'EU Trusted RP CA', country: 'DE' },
  });
  const intermediates: RpCertFixture[] = [];
  let issuer = root;
  for (let i = 0; i < count; i++) {
    const c = makeRpCertificate({
      kind: 'ec',
      serial: 200 + i,
      ca: true,
      subject: { organizationName: `Intermediate CA ${i}`, country: 'DE' },
      issuer: issuerOf(issuer),
    });
    intermediates.push(c);
    issuer = c;
  }
  const rp = makeRpCertificate({
    kind: 'ec',
    serial: 250,
    subject: { organizationName: 'Example Retailer', country: 'DE' },
    origin: 'https://rp.example.de',
    issuer: issuerOf(issuer),
  });
  return {
    rp,
    intermediates,
    anchors: [{ certDer: root.der, granted: true }],
    // 葉に近い順（検証は発行者を辿るので順序によらず到達する）。
    intermediatesDer: [...intermediates].reverse().map((c) => c.der),
  };
}

function verify(
  chain: ReturnType<typeof buildChain>,
  revokedSerials: ReadonlySet<string> | undefined,
  intermediatesDer: readonly Uint8Array[] = chain.intermediatesDer,
) {
  return verifyRpAccessCertificate({
    certDer: chain.rp.der,
    requestedClaims: [],
    trustAnchors: chain.anchors,
    intermediatesDer,
    ...(revokedSerials === undefined ? {} : { revokedSerials }),
  });
}

describe('verifyRpAccessCertificate: 中間証明書の失効照合', () => {
  test('中間証明書のシリアルが revokedSerials にあれば valid:false / revoked:true', async () => {
    const chain = buildChain(1);
    const result = await verify(chain, new Set(['c8']));
    expect(result.valid).toBe(false);
    expect(result.revocation.checked).toBe(true);
    expect(result.revocation.revoked).toBe(true);
    expect(result.revocation.method).toBe('trusted-list');
    expect(result.errors).toContain(ErrorCodes.RP_ACCESS_CERT_REVOKED);
  });

  test('リーフのシリアルを入れた場合の挙動は変わらない', async () => {
    const chain = buildChain(1);
    const result = await verify(chain, new Set(['fa']));
    expect(result.valid).toBe(false);
    expect(result.revocation.revoked).toBe(true);
    expect(result.errors).toContain(ErrorCodes.RP_ACCESS_CERT_REVOKED);
  });

  test('どちらも含まない失効集合なら checked:true / revoked:false で valid（中間があっても）', async () => {
    const chain = buildChain(2);
    const result = await verify(chain, new Set(['ff', '01']));
    expect(result.valid).toBe(true);
    expect(result.revocation).toMatchObject({ checked: true, revoked: false });
    expect(result.errors).toBeUndefined();
  });

  test('revokedSerials 未指定なら checked:false / none のまま、中間があっても受理される', async () => {
    const chain = buildChain(1);
    const result = await verify(chain, undefined);
    expect(result.valid).toBe(true);
    expect(result.revocation.checked).toBe(false);
    expect(result.revocation.method).toBe('none');
    expect(result.revocation.revoked).toBe(false);
  });

  test.each([
    ['ルートに近い中間（c8）', 'c8'],
    ['リーフに近い中間（c9）', 'c9'],
  ])('中間が複数ある場合、どれか 1 枚が失効していれば拒否される: %s', async (_label, serial) => {
    const chain = buildChain(2);
    const result = await verify(chain, new Set([serial]));
    expect(result.valid).toBe(false);
    expect(result.revocation.revoked).toBe(true);
    expect(result.errors).toContain(ErrorCodes.RP_ACCESS_CERT_REVOKED);
  });

  test('Trust Anchor（ルート）のシリアルは照合しない', async () => {
    const chain = buildChain(1);
    const result = await verify(chain, new Set(['64']));
    expect(result.valid).toBe(true);
    expect(result.revocation.revoked).toBe(false);
  });

  test('解析できない中間証明書は失効判定で例外を出さず、チェーン不成立として扱う', async () => {
    const chain = buildChain(1);
    const garbage = new Uint8Array([0x30, 0x03, 0x01, 0x02]);
    const result = await verify(chain, new Set(['ff']), [garbage]);
    expect(result.valid).toBe(false);
    expect(result.errors).toContain(ErrorCodes.RP_ACCESS_CERT_SIG_INVALID);
    expect(result.errors).not.toContain(ErrorCodes.RP_ACCESS_CERT_REVOKED);
    expect(result.revocation).toMatchObject({ checked: true, revoked: false });
  });
});
