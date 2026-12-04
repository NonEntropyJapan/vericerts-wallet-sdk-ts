/**
 * 証明書が自己署名かどうかの**同期**判定（`self-signed.ts` の `isSelfSignedCertificate` の同期版）。
 *
 * 発行側（`createSdJwt`）は同期 API で、署名前に `x5c` の自己署名を拒否しなければならない
 * （HAIP 1.0 §6.1.1。署名してから拒否すると、拒否した発行でも署名鍵が使われる）。非同期版は
 * WebCrypto（`crypto.subtle`）で署名検証するため同期 API から呼べない。そこで ECDSA P-256 は
 * `@noble/curves`（`verifyP256`）で同期に検証する。
 *
 * 判定は `isSelfSignedCertificate` と同じ（subject DN == issuer DN、かつ自身の公開鍵で署名検証が通る。
 * 署名アルゴリズムが未対応で署名を確かめられない証明書も、subject DN == issuer DN なら自己署名とみなす。
 * 理由は `self-signed.ts`）。**さらに RSA だけ保守側に倒す**:
 * RSA（sha256WithRSAEncryption）の署名は同期に検証できる手段がないため、subject DN == issuer DN だけで
 * 自己署名とみなす。発行時の検査は「疑わしいチェーンを署名前に拒否する」側なので偽陽性は安全で、
 * 鍵ロールオーバー用の自己発行 RSA 証明書をチェーンに入れた発行が拒否されるだけである
 * （受領側の検査は非同期版で署名まで確かめる）。
 *
 * セキュリティ上の注意: 戻り値・例外に証明書本文・DN を含めない。
 */

import { sha256 } from '@noble/hashes/sha2.js';
import { base64urlnopad } from '@scure/base';
import { verifyP256 } from '../../keymanager/signer.js';
import { derEquals, parseCertificate } from '../etsi-tsl/x509.js';
import { spkiToPublicKeyJwk } from './spki-jwk.js';

/** SEC1 非圧縮点の先頭バイト。 */
const UNCOMPRESSED_POINT_TAG = 0x04;

/**
 * 証明書が自己署名（subject == issuer かつ自身の鍵で署名検証が通る）かを同期に判定する。
 *
 * @param der 判定対象の証明書（DER）。
 * @throws DER として解釈できない場合（呼び出し側が不正な証明書として拒否する）。
 */
export function isSelfSignedCertificateSync(der: Uint8Array): boolean {
  const cert = parseCertificate(der);
  if (!derEquals(cert.subjectDer, cert.issuerDer)) {
    return false;
  }
  if (cert.signatureAlg === undefined || cert.signatureAlg === 'RSASSA-PKCS1-v1_5-SHA256') {
    return true;
  }
  const jwk = spkiToPublicKeyJwk(cert.spki);
  if (jwk === undefined) {
    return false;
  }
  const x = base64urlnopad.decode(jwk.x as string);
  const y = base64urlnopad.decode(jwk.y as string);
  const point = new Uint8Array([UNCOMPRESSED_POINT_TAG, ...x, ...y]);
  // X.509 の ECDSA 署名は DER。CA によっては high-S を出すので `allowHighS`（非同期版の WebCrypto と同じ受理範囲）。
  return verifyP256(sha256(cert.tbsBytes), cert.signature, point, {
    encoding: 'der',
    allowHighS: true,
  });
}
