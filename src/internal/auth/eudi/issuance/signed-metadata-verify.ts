/**
 * 署名付き Credential Issuer Metadata（JWT）の検証（OID4VCI 1.0 §12.2.3 / HAIP 1.0 §4.1・§7）。
 *
 * Wallet は署名者への信頼を確立でき**なければ**署名付き Metadata を拒否しなければならない（OID4VCI
 * §12.2.3）。鍵の運び方は HAIP §4.1 が `x5c` と定める。次を**すべて**満たしたときだけ payload を返す。
 *
 * 1. `typ` が `openidvci-issuer-metadata+jwt`、`alg` が `ES256`（HAIP §7。`none`・MAC・他の alg は拒否）
 * 2. `x5c` がある（無い Metadata は拒否する。外部の鍵へフォールバックしない）
 * 3. payload の `sub` が取得元の Credential Issuer Identifier と一致し（`sameIdentifier`）、`iat` があり、
 *    `exp` があれば期限内（`nowSeconds` を注入）
 * 4. leaf が自己署名でなく、`x5c` のどの証明書も Trust Anchor 一覧にない（HAIP §4.1 の MUST NOT。
 *    `trust/x509/self-signed.ts`。JAR の `x509_hash`・Status List Token と同じ判定）
 * 5. leaf が `issuerTrustAnchors` まで連鎖する（`nowSeconds` 時点の有効期間・CA 制約・名前制約を含む）
 * 6. Credential Issuer Identifier が leaf の SubjectAltName に束縛される（`trust/x509/issuer-binding.ts` の
 *    `issuerMatchesSan`。SD-JWT VC の `x5c` 鍵解決・Status List Token と同じ規則）
 * 7. leaf の鍵（EC P-256）で署名が通る
 *
 * 失敗は 3004（`ISSUER_COMMUNICATION_FAILED`）に固定の `reason` で正規化する。署名・`typ`・クレーム・
 * 鍵の不備は `signed_metadata_invalid`、**信頼を確立できない**もの（Trust Anchor の欠如・自己署名・
 * Trust Anchor 混入・チェーン不成立・SAN の不一致）は `signed_metadata_untrusted`。署名なしの JSON へ
 * 取り直す判断は呼び出し側にも許さない（`signed-metadata.ts`）。
 *
 * セキュリティ上の注意: 例外の `context` に証明書本文・DN・JWT・Issuer 識別子を含めない。
 */

import { decodeCompactJws, verifyWithJwkOrFalse } from '../../../credential/vc/jws.js';
import { ownProperty } from '../../../prototype-safety/own-property.js';
import { parseCertificate, verifyCertificateChain } from '../../../trust/etsi-tsl/index.js';
import {
  extractX5cChain,
  issuerMatchesSan,
  spkiToPublicKeyJwk,
  x5cChainViolatesHygiene,
} from '../../../trust/x509/index.js';
import { sameIdentifier } from '../../oid4vci/identifier/same-identifier.js';
import { metadataFailure } from './metadata.js';

/** 署名付き Metadata の JOSE ヘッダ `typ`（OID4VCI 1.0 §12.2.3）。 */
export const SIGNED_METADATA_TYP = 'openidvci-issuer-metadata+jwt';

const INVALID = 'signed_metadata_invalid';
const UNTRUSTED = 'signed_metadata_untrusted';

/** NumericDate（非負整数のエポック秒）か。`NaN` / 小数 / 負値は期限判定を狂わせるので受理しない。 */
function isNumericDate(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}

/** `sub` / `iat` / `exp` の検査（`signed_metadata_invalid`）。 */
function assertClaims(payload: object, credentialIssuer: string, nowSeconds: number): void {
  const sub = ownProperty<unknown>(payload, 'sub');
  const iat = ownProperty<unknown>(payload, 'iat');
  const exp = ownProperty<unknown>(payload, 'exp');
  if (
    typeof sub !== 'string' ||
    !sameIdentifier(sub, credentialIssuer) ||
    !isNumericDate(iat) ||
    (exp !== undefined && (!isNumericDate(exp) || nowSeconds >= exp))
  ) {
    throw metadataFailure(INVALID);
  }
}

/**
 * 署名付き Metadata を検証し、payload（メタデータ項目がトップレベルに並ぶ）を返す。
 *
 * @param jwt 取得した署名付き Metadata（コンパクト JWS。検証前の値）。
 * @param credentialIssuer 取得に用いた Credential Issuer Identifier（`sub` と leaf の SAN の束縛先）。
 * @param trustAnchorsDer granted な Trust Anchor 証明書（DER）。空なら信頼を確立できない。
 * @param nowSeconds 期限（`exp`・証明書の有効期間）を検査する基準時刻（Unix 秒。注入する）。
 * @returns 検証済みの payload。
 * @throws 3004（`signed_metadata_invalid` / `signed_metadata_untrusted`）。
 */
export async function verifySignedIssuerMetadata(
  jwt: string,
  credentialIssuer: string,
  trustAnchorsDer: readonly Uint8Array[],
  nowSeconds: number,
): Promise<Record<string, unknown>> {
  // 信頼の起点が無ければ署名の検査へ進まない（「検証を省く」へ倒さない）。
  if (trustAnchorsDer.length === 0) {
    throw metadataFailure(UNTRUSTED);
  }
  let decoded: ReturnType<typeof decodeCompactJws>;
  try {
    decoded = decodeCompactJws(jwt);
  } catch {
    // JWT 本文は載せない。cause も渡さない。
    throw metadataFailure(INVALID);
  }
  const chain = extractX5cChain(decoded.header);
  if (
    ownProperty<unknown>(decoded.header, 'typ') !== SIGNED_METADATA_TYP ||
    ownProperty<unknown>(decoded.header, 'alg') !== 'ES256' ||
    chain === undefined
  ) {
    throw metadataFailure(INVALID);
  }
  assertClaims(decoded.payload, credentialIssuer, nowSeconds);
  if (await x5cChainViolatesHygiene(chain, trustAnchorsDer)) {
    throw metadataFailure(UNTRUSTED);
  }
  const result = await verifyCertificateChain(chain.leafDer, chain.intermediatesDer, {
    trustAnchorsDer,
    now: nowSeconds,
  });
  if (!result.trusted || !issuerMatchesSan(credentialIssuer, chain.leafDer)) {
    throw metadataFailure(UNTRUSTED);
  }
  let key: ReturnType<typeof spkiToPublicKeyJwk>;
  try {
    key = spkiToPublicKeyJwk(parseCertificate(chain.leafDer).spki);
  } catch {
    // チェーン検証を通った証明書はパースできるはずだが、例外を「解決できた」に読み替えない。
    throw metadataFailure(INVALID);
  }
  if (key === undefined || !verifyWithJwkOrFalse('ES256', decoded, key)) {
    throw metadataFailure(INVALID);
  }
  return decoded.payload;
}
