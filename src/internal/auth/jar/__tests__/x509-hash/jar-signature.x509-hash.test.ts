/**
 * `verifyJarSignature` の `x509_hash` Client Identifier Prefix（OID4VP 1.0 Final §5.9.3 / HAIP 1.0 §5）。
 *
 * 束縛は「`client_id` の hash == SHA-256(DER(x5c[0]))」+「x5c リーフ鍵での署名」+「Trust Anchor
 * へのチェーン」だけで成立する。URL 型 `client_id` の SAN origin 束縛・`iss == client_id` は課さない
 * （`iss` は存在しても無視する）。HAIP の追加 MUST（自己署名リーフ・x5c への Trust Anchor 混入の
 * 拒否）と、固定の `reason`（証明書本文・DN を載せない）を固定する。固定時間の待ちは使わず、
 * 基準時刻 `now` を注入する。
 */

import { describe, expect, it } from 'bun:test';
import { makeRpCertificate } from '../../../../trust/rp-access/__tests__/fixtures.js';
import { verifyJarSignature, verifyJarSignatureIdentifyingVerifier } from '../../jar-signature.js';
import { CLIENT_ID, makeJarSigner, signJar } from '../jar-fixtures.js';
import {
  expectReason,
  makeIntermediateSigner,
  NOW,
  signX509HashJar,
  x5cOf,
  x509HashClaims,
  x509HashClientId,
  x509HashOf,
} from './jar-x509-hash-fixtures.js';

const VERIFIER = makeJarSigner();
const TRUST = { trustAnchors: VERIFIER.anchors, now: NOW } as const;

function jarWithClientId(clientId: string): string {
  return signX509HashJar(VERIFIER, {
    claims: x509HashClaims(VERIFIER.rp.der, { client_id: clientId }),
  });
}

describe('verifyJarSignature: x509_hash 正常系', () => {
  it('hash 一致・リーフ鍵の署名・Trust Anchor 連鎖が揃えば受理し、Verifier 識別情報を返す', async () => {
    const result = await verifyJarSignatureIdentifyingVerifier(signX509HashJar(VERIFIER), TRUST);
    expect(result).toEqual({
      clientIdPrefix: 'x509_hash',
      x509Hash: x509HashOf(VERIFIER.rp.der),
      identity: {
        legalName: 'Example Verifier',
        legalId: '',
        country: 'DE',
        origin: CLIENT_ID,
      },
    });
  });

  it('識別情報（法人名・法人 ID）が取れない証明書では hash だけを返す', async () => {
    const anonymous = makeRpCertificate({
      subject: {},
      kind: 'ec',
      serial: 300,
      issuer: { name: VERIFIER.ca.subjectName, privateKey: VERIFIER.ca.privateKey, kind: 'ec' },
    });
    const signer = { ...VERIFIER, rp: anonymous };
    const result = await verifyJarSignatureIdentifyingVerifier(signX509HashJar(signer), TRUST);
    expect(result).toEqual({ clientIdPrefix: 'x509_hash', x509Hash: x509HashOf(anonymous.der) });
  });

  it('iss が無くても、別の値でも受理する（OID4VP §5: iss は無視）', async () => {
    const leaf = VERIFIER.rp.der;
    for (const iss of [undefined, 'https://other.example', 'x509_hash:ignored']) {
      const claims = x509HashClaims(leaf, { iss });
      await verifyJarSignature(signX509HashJar(VERIFIER, { claims }), TRUST);
    }
  });

  it('response_uri の origin は client_id（origin を持たない）と突き合わせない', async () => {
    const claims = x509HashClaims(VERIFIER.rp.der, {
      response_uri: 'https://wallet-callback.example.org/cb',
    });
    await verifyJarSignature(signX509HashJar(VERIFIER, { claims }), TRUST);
  });

  it('SAN を持たない証明書でも受理する（SAN origin 束縛は課さない）', async () => {
    const noSan = makeRpCertificate({
      subject: { organizationName: 'No SAN Verifier', country: 'DE' },
      kind: 'ec',
      serial: 301,
      issuer: { name: VERIFIER.ca.subjectName, privateKey: VERIFIER.ca.privateKey, kind: 'ec' },
    });
    await verifyJarSignature(signX509HashJar({ ...VERIFIER, rp: noSan }), TRUST);
  });

  it('中間 CA を x5c に載せたチェーンも受理する（hash はリーフの DER）', async () => {
    const signer = makeIntermediateSigner();
    const jar = signX509HashJar(signer, { header: x5cOf(signer.rp.der, signer.intermediate.der) });
    const result = await verifyJarSignatureIdentifyingVerifier(jar, {
      trustAnchors: signer.anchors,
      now: NOW,
    });
    expect(result?.x509Hash).toBe(x509HashOf(signer.rp.der));
  });

  it('RSA 署名者も受理する', async () => {
    const rsa = makeJarSigner({ kind: 'rsa' });
    await verifyJarSignature(signX509HashJar(rsa), { trustAnchors: rsa.anchors, now: NOW });
  });

  it('URL 型 client_id の経路は従来どおり（戻り値なし・iss == client_id を要求）', async () => {
    expect(await verifyJarSignatureIdentifyingVerifier(signJar(VERIFIER), TRUST)).toBeUndefined();
    expect(await verifyJarSignature(signX509HashJar(VERIFIER), TRUST)).toBeUndefined();
    const claims = x509HashClaims(VERIFIER.rp.der, { client_id: CLIENT_ID });
    await expectReason(
      verifyJarSignature(signJar(VERIFIER, { claims }), TRUST),
      'jar_iss_client_id_mismatch',
    );
  });
});

describe('verifyJarSignature: x509_hash 形式検査', () => {
  const hash = x509HashOf(VERIFIER.rp.der);

  it.each([
    ['空の hash', 'x509_hash:'],
    ['短い hash（長さ違い）', `x509_hash:${hash.slice(0, 42)}`],
    ['長い hash（長さ違い）', `x509_hash:${hash}A`],
    ['パディング付き', `x509_hash:${hash}=`],
    ['標準 base64 の記号（+）', `x509_hash:${hash.slice(0, 42)}+`],
    ['標準 base64 の記号（/）', `x509_hash:${hash.slice(0, 42)}/`],
    ['空白を含む', `x509_hash:${hash.slice(0, 42)} `],
    ['hash が二重の prefix', `x509_hash:x509_hash:${hash}`],
  ])('%s は jar_x509_hash_malformed', async (_label, clientId) => {
    await expectReason(
      verifyJarSignature(jarWithClientId(clientId), TRUST),
      'jar_x509_hash_malformed',
    );
  });

  it('prefix の大文字小文字違い（X509_HASH:）は x509_hash とみなさず URL 型の検査に落ちる', async () => {
    await expectReason(
      verifyJarSignature(jarWithClientId(`X509_HASH:${hash}`), TRUST),
      'jar_iss_client_id_mismatch',
    );
  });

  it('hash の大文字小文字違いは別の値（base64url は大小を区別する）で jar_x509_hash_mismatch', async () => {
    await expectReason(
      verifyJarSignature(jarWithClientId(`x509_hash:${hash.toUpperCase()}`), TRUST),
      'jar_x509_hash_mismatch',
    );
  });
});

describe('verifyJarSignature: x509_hash 失敗系', () => {
  it('別の証明書の hash を指す client_id は jar_x509_hash_mismatch', async () => {
    const other = makeJarSigner();
    await expectReason(
      verifyJarSignature(jarWithClientId(x509HashClientId(other.rp.der)), TRUST),
      'jar_x509_hash_mismatch',
    );
  });

  it('x5c の先頭が別の証明書（hash は中間の DER）は jar_x509_hash_mismatch', async () => {
    const signer = makeIntermediateSigner();
    const claims = x509HashClaims(signer.rp.der, {
      client_id: x509HashClientId(signer.intermediate.der),
    });
    await expectReason(
      verifyJarSignature(
        signX509HashJar(signer, { claims, header: x5cOf(signer.rp.der, signer.intermediate.der) }),
        TRUST,
      ),
      'jar_x509_hash_mismatch',
    );
  });

  it('x5c が無い x509_hash 要求は missing_x5c', async () => {
    await expectReason(
      verifyJarSignature(signX509HashJar(VERIFIER, { omitX5c: true }), TRUST),
      'missing_x5c',
    );
  });

  it('署名後にペイロードを差し替えると jar_signature_invalid', async () => {
    const jar = signJar(VERIFIER, {
      claims: x509HashClaims(VERIFIER.rp.der),
      tamperedClaims: x509HashClaims(VERIFIER.rp.der, { nonce: 'tampered-0123456789abcdef' }),
    });
    await expectReason(verifyJarSignature(jar, TRUST), 'jar_signature_invalid');
  });

  it('リーフ鍵と別の鍵で署名した要求は jar_signature_invalid', async () => {
    const stranger = makeJarSigner();
    // hash と x5c はリーフのまま、署名だけ別鍵。
    const jar = signJar(
      { ...stranger, rp: { ...stranger.rp, der: VERIFIER.rp.der } },
      { claims: x509HashClaims(VERIFIER.rp.der) },
    );
    await expectReason(verifyJarSignature(jar, TRUST), 'jar_signature_invalid');
  });

  it('Trust Anchor に到達しないチェーンは rp_cert_untrusted', async () => {
    const stranger = makeJarSigner();
    await expectReason(
      verifyJarSignature(signX509HashJar(VERIFIER), { trustAnchors: stranger.anchors, now: NOW }),
      'rp_cert_untrusted',
    );
  });

  it('失効したリーフは rp_cert_untrusted', async () => {
    const revoked = new Set(['65']); // makeJarSigner の RP 証明書シリアル 101 = 0x65
    await expectReason(
      verifyJarSignature(signX509HashJar(VERIFIER), { ...TRUST, revokedSerials: revoked }),
      'rp_cert_untrusted',
    );
  });

  it('期限切れのリーフは rp_cert_untrusted', async () => {
    await expectReason(
      verifyJarSignature(signX509HashJar(VERIFIER), { ...TRUST, now: NOW + 3 * 86_400 }),
      'rp_cert_untrusted',
    );
  });

  it('Trust Anchor が設定されていなければ jar_trust_anchors_unconfigured', async () => {
    await expectReason(
      verifyJarSignature(signX509HashJar(VERIFIER), { trustAnchors: [], now: NOW }),
      'jar_trust_anchors_unconfigured',
    );
  });

  it('deep link の client_id と食い違えば jar_client_id_mismatch', async () => {
    await expectReason(
      verifyJarSignature(signX509HashJar(VERIFIER), {
        ...TRUST,
        expectedClientId: x509HashClientId(new Uint8Array([1])),
      }),
      'jar_client_id_mismatch',
    );
    await verifyJarSignature(signX509HashJar(VERIFIER), {
      ...TRUST,
      expectedClientId: x509HashClientId(VERIFIER.rp.der),
    });
  });

  it.each([
    ['http', 'http://verifier.example.com/callback'],
    ['ループバック', 'https://127.0.0.1/callback'],
    ['プライベート宛', 'https://10.0.0.5/callback'],
    ['URL でない', 'not a url'],
  ])('response_uri が公開 https でなければ（%s）jar_response_uri_not_public', async (_label, responseUri) => {
    const claims = x509HashClaims(VERIFIER.rp.der, { response_uri: responseUri });
    await expectReason(
      verifyJarSignature(signX509HashJar(VERIFIER, { claims }), TRUST),
      'jar_response_uri_not_public',
    );
  });

  it('response_uri が無ければ jar_response_uri_not_public', async () => {
    const claims = x509HashClaims(VERIFIER.rp.der, { response_uri: undefined });
    await expectReason(
      verifyJarSignature(signX509HashJar(VERIFIER, { claims }), TRUST),
      'jar_response_uri_not_public',
    );
  });

  it('typ が Request Object でなければ jar_typ_mismatch / exp 切れは jar_request_expired', async () => {
    await expectReason(
      verifyJarSignature(signX509HashJar(VERIFIER, { header: { typ: 'at+jwt' } }), TRUST),
      'jar_typ_mismatch',
    );
    const claims = x509HashClaims(VERIFIER.rp.der, { exp: NOW - 3600 });
    await expectReason(
      verifyJarSignature(signX509HashJar(VERIFIER, { claims }), TRUST),
      'jar_request_expired',
    );
  });

  it('x509_san_dns: は従来どおり拒否する', async () => {
    const claims = x509HashClaims(VERIFIER.rp.der, {
      iss: 'x509_san_dns:verifier.example.com',
      client_id: 'x509_san_dns:verifier.example.com',
    });
    await expectReason(
      verifyJarSignature(signJar(VERIFIER, { claims }), TRUST),
      'jar_client_id_not_url',
    );
  });
});
