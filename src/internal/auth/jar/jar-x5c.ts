/**
 * JAR JWS の `alg` を証明書署名アルゴリズムに対応付ける（許可リスト）。
 *
 * `x5c` ヘッダの展開（`extractX5cChain`）は SD-JWT VC・Status List Token と共有するため
 * `trust/x509/x5c-chain.ts` にある。
 */

import { isNonBlankString } from '../../prototype-safety/non-empty-string.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import type { CertSignatureAlg } from '../../trust/etsi-tsl/index.js';
import { jarFailure } from './jar-failure.js';

/**
 * JAR JWS の `alg` → 証明書署名アルゴリズム（`trust/etsi-tsl` の `verifySignature` が解する形）。
 *
 * **本マップが SDK の alg 許可リストそのものである。** ここに無い `alg`（`none` / `HS256` の
 * ような MAC / `PS256` のような RSASSA-PSS / `EdDSA`）は署名検証に到達させず拒否する。
 * X.509 の RP Access Certificate が載せる公開鍵は `trust/etsi-tsl/x509.ts` が対応する
 * RSA（sha256WithRSAEncryption）と EC P-256（ecdsa-with-SHA256）の 2 種であり、JAR の署名鍵は
 * その証明書の鍵なので、対応する JWS alg も `RS256` / `ES256` の 2 つに限られる。
 *
 * `alg=none` を明示的に列挙しないのは、**許可リスト方式では列挙しないこと自体が拒否**であり、
 * 拒否リストに 1 項目足し忘れる余地を残さないためである。
 */
const CERT_ALG_BY_JAR_ALG: Readonly<Record<string, CertSignatureAlg>> = {
  ES256: 'ECDSA-P256-SHA256',
  RS256: 'RSASSA-PKCS1-v1_5-SHA256',
};

/**
 * 受け取った `alg` 文字列を SDK が対応する証明書署名アルゴリズムへ写す。
 *
 * `alg` は呼び出し側が `jwsAlgOf` で JOSE Header から取り出したものを渡す（同じキーを二度読み
 * しないため、本関数は `header` に触れない）。
 *
 * @param alg `jwsAlgOf` が返した JWS の `alg`（欠落・非文字列・空白のみなら `undefined`）。
 * @returns 対応する証明書署名アルゴリズム。`alg` が `undefined` または未対応なら `undefined`。
 */
export function certSignatureAlgOf(alg: string | undefined): CertSignatureAlg | undefined {
  if (alg === undefined) {
    return undefined;
  }
  // 許可リストは own 限定で引く。鎖読みだと、許可リストに**無い** `alg`（`none` / MAC など）が
  // 汚染された `Object.prototype` の値を拾い、攻撃者が選んだ検証アルゴリズムで照合される。
  return ownProperty<CertSignatureAlg>(CERT_ALG_BY_JAR_ALG, alg);
}

/**
 * JWS ヘッダの `alg` をそのまま（正規化せずに）返す。
 *
 * `request_object_signing_alg_values_supported` との照合は
 * **JWS の alg 名**で行う必要があるため、`certSignatureAlgOf` の写像後の名前とは別に必要になる。
 *
 * @param header デコード済み JOSE Header。
 * @returns `alg` の値。欠落・非文字列・空白のみなら `undefined`。
 */
export function jwsAlgOf(header: object): string | undefined {
  const alg = ownProperty<unknown>(header, 'alg');
  return isNonBlankString(alg) ? alg : undefined;
}

/**
 * `alg` が SDK の許可リストと（渡されていれば）Verifier metadata の双方に含まれることを確かめる。
 *
 * @returns 証明書署名アルゴリズム（`verifySignature` に渡す形）。
 * @throws 許可されない `alg` の場合（8030）。
 */
export function requireSupportedAlg(header: object, options: object): CertSignatureAlg {
  const alg = jwsAlgOf(header);
  const certAlg = certSignatureAlgOf(alg);
  if (alg === undefined || certAlg === undefined) {
    // `alg` 欠落 / `none` / MAC / 未対応の署名方式。
    throw jarFailure('unsupported_jar_alg');
  }
  const advertised = ownProperty<unknown>(options, 'requestObjectSigningAlgValuesSupported');
  if (advertised === undefined) {
    // 未指定 = SDK の許可リスト（`RS256` / `ES256`）だけで判定する。
    return certAlg;
  }
  // **指定されたが形が不正**な場合は署名アルゴリズムが告知リストに含まれるか確認できない。ここで黙って検査を
  // 飛ばすと「告知リストを渡したのに照合されていない」状態になり、呼び出し側は照合済みだと
  // 思い込む（fail-open）。渡された以上は照合できなければ拒否する。
  if (!Array.isArray(advertised) || !advertised.every((v) => typeof v === 'string')) {
    throw jarFailure('jar_alg_not_advertised');
  }
  if (!advertised.includes(alg)) {
    throw jarFailure('jar_alg_not_advertised');
  }
  return certAlg;
}
