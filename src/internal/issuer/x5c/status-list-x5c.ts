/**
 * Status List Token の署名検証鍵を JOSE ヘッダ `x5c` から解決する（HAIP 1.0 §6.1 / Token Status List
 * draft-14 §11.3）。
 *
 * HAIP は Status List Token の検証鍵を `x5c` に含めることを MUST とし、Trust Anchor の証明書は
 * `x5c` に含めてはならず（MUST NOT）、署名する証明書は自己署名であってはならない（MUST NOT）と定める。
 * 本モジュールは `issuerTrustAnchors` + `expectedIssuer` を指定した解決器の鍵解決である。次を**すべて**
 * 満たしたときだけ leaf の P-256 公開鍵を返す。
 *
 * 1. `x5c` がある（無い Token は拒否する。外部から渡された鍵へフォールバックしない）
 * 2. leaf が自己署名でなく、`x5c` のどの証明書も Trust Anchor 一覧にない（`trust/x509/self-signed.ts`。
 *    JAR の `x509_hash`・署名付き Issuer Metadata と同じ判定）
 * 3. leaf が Trust Anchor まで連鎖する（`now` 時点の有効期間・CA 制約・名前制約を含む）
 * 4. `expectedIssuer` が leaf の SubjectAltName に束縛される（`trust/x509/issuer-binding.ts` の
 *    `issuerMatchesSan`。SD-JWT VC の `x5c` 鍵解決・署名付き Issuer Metadata と同じ規則）
 * 5. leaf の鍵が EC P-256 である
 *
 * 失敗は 3010（`SIG_INVALID`）に固定の `reason` で正規化し、どの段で落ちたかを観測チャネルにしない
 * （`wallet/issuer-trust/unresolvable.ts` と同じ規約）。例外は **leaf の期限切れ**だけで、運用上の
 * 区別（証明書の更新漏れ）が要るので 3024（`VC_EXPIRED`）にする。ただし 3024 にするのは、leaf の
 * 失効直前の時刻ならチェーンが成立した場合に限る。そもそも連鎖しない証明書は期限切れでも 3010 のまま
 * である（期限切れかどうかを、連鎖しない証明書で観測させない）。
 *
 * セキュリティ上の注意: 例外の `context` に証明書本文・DN・`expectedIssuer` を含めない。
 */

import { decodeCompactJws } from '../../credential/vc/jws.js';
import { ErrorCodes, VericertsError } from '../../errors.js';
import type { PublicKeyJwk } from '../../identity/did.js';
import { isNonBlankString } from '../../prototype-safety/non-empty-string.js';
import {
  grantedTrustAnchors,
  parseCertificate,
  type QtspServiceCertificate,
  verifyCertificateChain,
} from '../../trust/etsi-tsl/index.js';
import {
  extractX5cChain,
  issuerMatchesSan,
  spkiToPublicKeyJwk,
  type X5cChain,
  x5cChainViolatesHygiene,
} from '../../trust/x509/index.js';
import {
  supportedAlgOf,
  type VerifiedStatusListToken,
  verifyDecodedStatusListToken,
} from '../status-list-token-verify.js';

/** `x5c` 経路の信頼設定（解決器の生成時に検証・正規化済みのもの）。 */
export interface StatusListX5cTrust {
  /** granted な Trust Anchor 証明書（DER）。 */
  readonly trustAnchorsDer: readonly Uint8Array[];
  /** 参照元 VC の `iss`。leaf の SubjectAltName に束縛する。 */
  readonly expectedIssuer: string;
}

/** 3010 の `context.reason`（`x5c` から鍵を解決できなかったことを表す固定値）。 */
const KEY_UNRESOLVED_REASON = 'status_list_key_unresolved';

function keyUnresolved(): VericertsError {
  return new VericertsError(ErrorCodes.SIG_INVALID, { context: { reason: KEY_UNRESOLVED_REASON } });
}

function certificateExpired(): VericertsError {
  return new VericertsError(ErrorCodes.VC_EXPIRED, {
    context: { reason: 'status_list_certificate_expired' },
  });
}

/** 連鎖しなかった `x5c` が、leaf の期限切れだけが原因か（失効の瞬間には連鎖していたか）。 */
async function failedOnlyByLeafExpiry(
  chain: X5cChain,
  trustAnchorsDer: readonly Uint8Array[],
  nowSeconds: number,
): Promise<boolean> {
  let leafNotAfter: number;
  try {
    leafNotAfter = parseCertificate(chain.leafDer).notAfter;
  } catch {
    return false;
  }
  if (!(nowSeconds > leafNotAfter)) {
    return false;
  }
  const atExpiry = await verifyCertificateChain(chain.leafDer, chain.intermediatesDer, {
    trustAnchorsDer,
    now: leafNotAfter,
  });
  return atExpiry.trusted;
}

/**
 * Status List Token の JOSE ヘッダ `x5c` から署名検証鍵（leaf の P-256 公開鍵 JWK）を解決する。
 *
 * @param header デコード済み JOSE Header。
 * @param trust Trust Anchor と `expectedIssuer`。
 * @param nowSeconds 証明書の有効期間を検査する基準時刻（Unix 秒。注入する）。
 * @returns leaf 証明書の EC P-256 公開鍵 JWK。
 * @throws `x5c` が無い・不正 / 自己署名・Trust Anchor 混入 / チェーン不成立 / SAN 不一致 / 鍵が P-256 でない
 *         場合 `SIG_INVALID`（3010。`context.reason` は固定）。leaf が期限切れの場合 `VC_EXPIRED`（3024）。
 */
export async function resolveStatusListX5cKey(
  header: object,
  trust: StatusListX5cTrust,
  nowSeconds: number,
): Promise<PublicKeyJwk> {
  const chain = extractX5cChain(header);
  if (chain === undefined || (await x5cChainViolatesHygiene(chain, trust.trustAnchorsDer))) {
    throw keyUnresolved();
  }
  const result = await verifyCertificateChain(chain.leafDer, chain.intermediatesDer, {
    trustAnchorsDer: trust.trustAnchorsDer,
    now: nowSeconds,
  });
  if (!result.trusted) {
    throw (await failedOnlyByLeafExpiry(chain, trust.trustAnchorsDer, nowSeconds))
      ? certificateExpired()
      : keyUnresolved();
  }
  if (!issuerMatchesSan(trust.expectedIssuer, chain.leafDer)) {
    throw keyUnresolved();
  }
  let key: PublicKeyJwk | undefined;
  try {
    key = spkiToPublicKeyJwk(parseCertificate(chain.leafDer).spki);
  } catch {
    // チェーン検証を通った証明書はパースできるはずだが、例外を「解決できた」に読み替えない。
    throw keyUnresolved();
  }
  if (key === undefined) {
    throw keyUnresolved();
  }
  return key;
}

/**
 * 解決器のオプション（`issuerTrustAnchors` + `expectedIssuer`）を `x5c` 経路の信頼設定に正規化する。
 *
 * granted でないサービス証明書は Trust Anchor に採らない（`wallet/issuer-trust/x5c.ts` と同じ規約）。
 * granted な Trust Anchor が 1 つも無い設定は「検証を省く」ではなく設定不正として拒否する。
 *
 * @throws 配列でない / granted な Trust Anchor が無い / `expectedIssuer` が空白のみ・非文字列の場合
 *         `VC_SCHEMA_INVALID`（3002）。
 */
export function parseStatusListX5cTrust(
  issuerTrustAnchors: unknown,
  expectedIssuer: unknown,
): StatusListX5cTrust {
  const trustAnchorsDer = Array.isArray(issuerTrustAnchors)
    ? grantedTrustAnchors(issuerTrustAnchors as readonly QtspServiceCertificate[])
    : [];
  if (trustAnchorsDer.length === 0 || !isNonBlankString(expectedIssuer)) {
    throw new VericertsError(ErrorCodes.VC_SCHEMA_INVALID);
  }
  return { trustAnchorsDer, expectedIssuer };
}

/**
 * `x5c` で解決した鍵で Status List Token を検証する（`verifyStatusListToken` の `x5c` 版）。
 *
 * `alg=none` / 未対応 alg は鍵解決より前に拒否する。鍵を解決した後の署名・`typ`・`sub` 一致・payload の
 * 検査は `verifyStatusListToken` と同一（{@link verifyDecodedStatusListToken}）。
 *
 * @param token コンパクト JWT 文字列。
 * @param uri 参照元の Status List URI（`sub` と一致しなければならない）。
 * @param trust Trust Anchor と `expectedIssuer`。
 * @param nowSeconds 証明書の有効期間を検査する基準時刻（Unix 秒）。
 * @throws {@link resolveStatusListX5cKey} と `verifyStatusListToken` の例外。
 */
export async function verifyStatusListTokenWithX5c(
  token: string,
  uri: string,
  trust: StatusListX5cTrust,
  nowSeconds: number,
): Promise<VerifiedStatusListToken> {
  const decoded = decodeCompactJws(token);
  const alg = supportedAlgOf(decoded);
  const key = await resolveStatusListX5cKey(decoded.header, trust, nowSeconds);
  return verifyDecodedStatusListToken(decoded, alg, uri, key);
}
