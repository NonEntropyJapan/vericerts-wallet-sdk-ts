/**
 * 署名アルゴリズムが SDK 未対応の証明書を作るテスト用ヘルパー。
 *
 * 既存の証明書ビルダが作る ecdsa-with-SHA256 の OID（1.2.840.10045.4.3.2）の末尾を
 * ecdsa-with-SHA384（…4.3.3）へ書き換える（同じ長さなので DER は壊れない。tbsCertificate 内と外側の
 * signatureAlgorithm の両方を置き換える）。署名値は元のままなので検証は通らないが、SDK は
 * SHA-384 系を扱わず署名を確かめられない（`parseCertificate().signatureAlg === undefined`）。
 */

const ECDSA_SHA256_OID = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

/** ecdsa-with-SHA256 の OID を ecdsa-with-SHA384 に書き換えた複製を返す。 */
export function withUnsupportedSignatureAlg(der: Uint8Array): Uint8Array {
  const out = Uint8Array.from(der);
  let replaced = 0;
  for (let i = 0; i + ECDSA_SHA256_OID.length <= out.length; i++) {
    if (ECDSA_SHA256_OID.every((byte, k) => out[i + k] === byte)) {
      out[i + ECDSA_SHA256_OID.length - 1] = 0x03;
      replaced += 1;
    }
  }
  if (replaced === 0) {
    throw new Error('ecdsa-with-SHA256 の OID が見つからない');
  }
  return out;
}
