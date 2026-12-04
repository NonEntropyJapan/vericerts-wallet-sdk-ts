/**
 * 受領した SD-JWT VC の Issuer 鍵解決 — `x5c`（証明書チェーン）→ ETSI TSL Trust Anchor 経路。
 *
 * `resolveReceivedIssuerKey` は `x5c` があれば証明書チェーンの検証を優先する。
 * この検証に失敗した場合は、JWT VC Issuer Metadata や DID の鍵に切り替えない。
 *
 * **なぜこの経路がいるか。** ARF / SD-JWT VC（draft-ietf-oauth-sd-jwt-vc）の PID Provider は `iss` に
 * HTTPS URL を載せ、検証鍵を Issuer-signed JWT ヘッダの `x5c`（証明書チェーン）で示す。DID 解決
 * しか持たないと HTTPS `iss` の Issuer は常に `3010`（`issuer_key_unresolved`）になり、呼び出し側は
 * `opts.verifyReceived` で検証を**自前で書く**しかない — 署名検証という最も間違えやすい部分を
 * 各アプリへ押し出すことになる。
 *
 * **`iss` と証明書の結び付けは必須である。** Trust Anchor へ連鎖しただけの証明書を受理すると、
 * 同じ Trust Anchor 配下の**任意の**証明書保持者が任意の `iss` を騙れる（自分の正当な証明書で
 * 他人の PID を偽造できる）。したがって `iss` が leaf 証明書の SubjectAltName（URI の完全一致、または
 * origin のみの https `iss` の dNSName 一致。規則は `trust/x509/issuer-binding.ts`）に束縛される
 * ことを必ず確かめる。JAR 署名検証が `client_id` と SAN を突き合わせる
 * （`auth/jar/jar-identity-binding.ts`）のと同じ規律である。
 *
 * 証明書を検証できない場合の扱い
 * - 失敗は真偽値ではなく throw で表し、理由は呼び出し側（`received-signature.ts`）が `3010` の
 *   `issuer_key_unresolved` へ畳む。戻り値・例外に証明書本文 / DN / VC 本文を含めない。
 */

import type { PublicKeyJwk } from '../../internal/identity/did.js';
import { isNonBlankString } from '../../internal/prototype-safety/non-empty-string.js';
import {
  grantedTrustAnchors,
  parseCertificate,
  type QtspServiceCertificate,
  verifyCertificateChain,
} from '../../internal/trust/etsi-tsl/index.js';
import {
  extractX5cChain,
  issuerMatchesSan,
  spkiToPublicKeyJwk,
} from '../../internal/trust/x509/index.js';
import { unresolvable } from './unresolvable.js';

/**
 * Issuer-signed JWT ヘッダの `x5c` を Issuer 側 Trust Anchor まで検証し、leaf の公開鍵を返す。
 *
 * @param header デコード済み JOSE Header。
 * @param iss Issuer-signed JWT payload の `iss`（型は未検査の外部入力）。
 * @param anchors `createWallet({ issuerTrustAnchors })` の値（未設定なら `undefined`）。
 * @returns leaf 証明書の EC P-256 公開鍵 JWK。
 * @throws Trust Anchor 未設定 / `x5c` 不正 / チェーン不成立 / SAN 不一致 / 鍵が P-256 でない場合。
 */
export async function resolveX5cIssuerKey(
  header: object,
  iss: unknown,
  anchors: readonly QtspServiceCertificate[] | undefined,
): Promise<PublicKeyJwk> {
  // granted でないサービス証明書は Trust Anchor に採らない（`extractQtspCertificates` の規約）。
  const trustAnchorsDer = Array.isArray(anchors) ? grantedTrustAnchors(anchors) : [];
  if (trustAnchorsDer.length === 0) {
    // 未設定は「検証を省く」ではない（`rpTrustAnchors` 未設定の `8030` と同じ方針）。
    throw unresolvable();
  }
  const chain = extractX5cChain(header);
  if (chain === undefined || !isNonBlankString(iss)) {
    throw unresolvable();
  }
  const result = await verifyCertificateChain(chain.leafDer, chain.intermediatesDer, {
    trustAnchorsDer,
  });
  if (!result.trusted || !issuerMatchesSan(iss, chain.leafDer)) {
    throw unresolvable();
  }
  let key: PublicKeyJwk | undefined;
  try {
    key = spkiToPublicKeyJwk(parseCertificate(chain.leafDer).spki);
  } catch {
    // チェーン検証を通った証明書はパースできるはずだが、例外を「解決できた」に読み替えない。
    throw unresolvable();
  }
  if (key === undefined) {
    throw unresolvable();
  }
  return key;
}
