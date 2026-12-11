/**
 * `bindX509HashResponseUriToSanOrigin`（`JarTrustOptions`）: `x509_hash` の `response_uri` の origin を
 * リーフ証明書の SubjectAltName（URI）の origin に縛るオプション（既定 `false`）。
 *
 * OID4VP 1.0 §5.9.3 と HAIP は `x509_hash` に origin の一致を求めない。既定の挙動が変わらないこと
 * （従来どおり別 origin の `response_uri` を受理する）と、`true` のときの受理・拒否（別ホスト・別ポート・
 * 別 scheme・SAN URI なし）、拒否の `context` に証明書・URI・hash の値が載らないことを固定する。
 */

import { describe, expect, it } from 'bun:test';
import { base64 } from '@scure/base';
import type { VericertsError } from '../../../../errors.js';
import { makeRpCertificate } from '../../../../trust/rp-access/__tests__/fixtures.js';
import { verifyJarSignature } from '../../jar-signature.js';
import { makeJarSigner } from '../jar-fixtures.js';
import {
  expectReason,
  NOW,
  signX509HashJar,
  x509HashClaims,
  x509HashOf,
} from './jar-x509-hash-fixtures.js';

const SAN_ORIGIN = 'https://portal.example.com';
const PORTAL = makeJarSigner({ origin: SAN_ORIGIN });
const TRUST = { trustAnchors: PORTAL.anchors, now: NOW } as const;
const BIND_FLAG = { bindX509HashResponseUriToSanOrigin: true } as const;
const BIND = { ...TRUST, bindX509HashResponseUriToSanOrigin: true } as const;

function jarWithResponseUri(responseUri: string, signer = PORTAL): string {
  return signX509HashJar(signer, {
    claims: x509HashClaims(signer.rp.der, { response_uri: responseUri }),
  });
}

describe('bindX509HashResponseUriToSanOrigin: 既定（未指定 / false）', () => {
  it('SAN と別 origin の response_uri を従来どおり受理する（挙動が変わらない）', async () => {
    const jar = jarWithResponseUri('https://other.example.org/cb');
    await verifyJarSignature(jar, TRUST);
    await verifyJarSignature(jar, { ...TRUST, bindX509HashResponseUriToSanOrigin: false });
  });

  it('SAN URI の無いリーフも従来どおり受理する', async () => {
    const signer = { ...PORTAL, rp: sanlessLeaf() };
    await verifyJarSignature(signX509HashJar(signer), TRUST);
  });

  it('true 以外の値（文字列 "true"）では有効にならない', async () => {
    const jar = jarWithResponseUri('https://other.example.org/cb');
    await verifyJarSignature(jar, {
      ...TRUST,
      bindX509HashResponseUriToSanOrigin: 'true' as unknown as boolean,
    });
  });
});

describe('bindX509HashResponseUriToSanOrigin: true で origin が一致する', () => {
  it('SAN URI と同じ origin（パスは異なってよい）の response_uri を受理する', async () => {
    await verifyJarSignature(jarWithResponseUri(`${SAN_ORIGIN}/callback?x=1`), BIND);
  });

  it('既定ポートの明示（:443）は同じ origin とみなして受理する', async () => {
    await verifyJarSignature(jarWithResponseUri('https://portal.example.com:443/cb'), BIND);
  });

  it('SAN URI が明示ポートを持つとき、同じポートの response_uri を受理する', async () => {
    const signer = makeJarSigner({ origin: 'https://portal.example.com:8443' });
    const jar = jarWithResponseUri('https://portal.example.com:8443/cb', signer);
    await verifyJarSignature(jar, { trustAnchors: signer.anchors, now: NOW, ...BIND_FLAG });
  });
});

describe('bindX509HashResponseUriToSanOrigin: true で origin が食い違う', () => {
  const MISMATCH = 'jar_x509_hash_response_uri_origin_mismatch';

  it('別ホスト', async () => {
    await expectReason(
      verifyJarSignature(jarWithResponseUri('https://other.example.org/cb'), BIND),
      MISMATCH,
    );
  });

  it('同じ登録ドメインの別ホスト（サブドメイン）', async () => {
    await expectReason(
      verifyJarSignature(jarWithResponseUri('https://evil.portal.example.com/cb'), BIND),
      MISMATCH,
    );
  });

  it('別ポート', async () => {
    await expectReason(
      verifyJarSignature(jarWithResponseUri('https://portal.example.com:8443/cb'), BIND),
      MISMATCH,
    );
  });

  it('別 scheme（SAN が http、response_uri が https）', async () => {
    const signer = makeJarSigner({ origin: 'http://portal.example.com' });
    await expectReason(
      verifyJarSignature(jarWithResponseUri('https://portal.example.com/cb', signer), {
        trustAnchors: signer.anchors,
        now: NOW,
        ...BIND_FLAG,
      }),
      MISMATCH,
    );
  });

  it('userinfo 付きの response_uri（origin に化けさせない）', async () => {
    await expectReason(
      verifyJarSignature(
        jarWithResponseUri('https://portal.example.com@other.example.org/cb'),
        BIND,
      ),
      MISMATCH,
    );
  });

  it('公開 https でない response_uri は、従来どおり jar_response_uri_not_public が先に出る', async () => {
    await expectReason(
      verifyJarSignature(jarWithResponseUri('http://portal.example.com/cb'), BIND),
      'jar_response_uri_not_public',
    );
  });
});

describe('bindX509HashResponseUriToSanOrigin: SAN 側の正規化', () => {
  it('SAN URI の大文字ホスト・既定ポート・パス付きでも、同じ origin の response_uri を受理する', async () => {
    const signer = makeJarSigner({ origin: 'https://PORTAL.example.com:443/' });
    const jar = jarWithResponseUri('https://portal.example.com/cb', signer);
    await verifyJarSignature(jar, { trustAnchors: signer.anchors, now: NOW, ...BIND_FLAG });
  });

  it('末尾ドット付きホストは別 origin として拒否する（fail-closed）', async () => {
    await expectReason(
      verifyJarSignature(jarWithResponseUri('https://portal.example.com./cb'), BIND),
      'jar_x509_hash_response_uri_origin_mismatch',
    );
  });
});

describe('bindX509HashResponseUriToSanOrigin: true で SAN URI が使えない', () => {
  const MISSING = 'jar_x509_hash_san_origin_missing';

  it('リーフに SAN URI が無い', async () => {
    const signer = { ...PORTAL, rp: sanlessLeaf() };
    await expectReason(
      verifyJarSignature(signX509HashJar(signer), {
        trustAnchors: signer.anchors,
        now: NOW,
        ...BIND_FLAG,
      }),
      MISSING,
    );
  });

  it('SAN URI が origin として解釈できない（urn:）', async () => {
    const signer = makeJarSigner({ origin: 'urn:example:verifier' });
    await expectReason(
      verifyJarSignature(signX509HashJar(signer), {
        trustAnchors: signer.anchors,
        now: NOW,
        ...BIND_FLAG,
      }),
      MISSING,
    );
  });
});

describe('bindX509HashResponseUriToSanOrigin: 拒否の context', () => {
  it('reason だけを載せ、証明書・SAN URI・response_uri・hash の値を載せない', async () => {
    const responseUri = 'https://other.example.org/cb';
    const signer = { ...PORTAL, rp: sanlessLeaf() };
    const cases = [
      verifyJarSignature(jarWithResponseUri(responseUri), BIND),
      verifyJarSignature(signX509HashJar(signer), {
        trustAnchors: signer.anchors,
        now: NOW,
        ...BIND_FLAG,
      }),
    ];
    const leaves = [PORTAL.rp.der, signer.rp.der];
    for (const [index, pending] of cases.entries()) {
      const error = (await pending.then(
        () => undefined,
        (e: unknown) => e,
      )) as VericertsError | undefined;
      expect(error).toBeDefined();
      const context = error?.context;
      expect(Object.keys(context ?? {})).toEqual(['reason']);
      const serialized = JSON.stringify(context);
      const leaf = leaves[index] as Uint8Array;
      for (const secret of [
        'portal.example.com',
        'other.example.org',
        x509HashOf(leaf),
        base64.encode(leaf),
      ]) {
        expect(serialized).not.toContain(secret);
      }
      expect(JSON.stringify(error?.message ?? '')).not.toContain('portal.example.com');
    }
  });
});

/** SAN を持たない（URI も dNSName も無い）リーフ。 */
function sanlessLeaf() {
  return makeRpCertificate({
    subject: { organizationName: 'No SAN Verifier', country: 'DE' },
    kind: 'ec',
    serial: 301,
    issuer: { name: PORTAL.ca.subjectName, privateKey: PORTAL.ca.privateKey, kind: 'ec' },
  });
}
