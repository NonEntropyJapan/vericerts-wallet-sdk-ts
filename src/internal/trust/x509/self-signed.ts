/**
 * 証明書が「自己署名」か、あるいは Trust Anchor 一覧に載っている証明書そのものかの判定。
 *
 * HAIP 1.0 §5 は、署名付き要求・メタデータ・Status List Token の署名者について次の 2 点を課す。
 * - 署名に使う証明書は自己署名であってはならない（自己署名なら、Trust Anchor 一覧への登録の有無に
 *   よらず「署名者が自分自身を信頼の起点に据えた」形になる）。
 * - `x5c` に Trust Anchor の証明書を含めない（含めると、Verifier / Issuer が起点を選べる形に近づく）。
 *
 * 呼び出し側（`x509_hash` の JAR、署名付き Issuer Metadata、Status List Token の `x5c`）が
 * 同じ基準で判定できるよう、判定だけをここに置く。**どの経路でどの reason に倒すかは呼び出し側の
 * 責務**で、本モジュールは `x5c` や JWS に触れない。
 *
 * 自己署名の定義は「subject DN == issuer DN、かつ自身の公開鍵で署名検証が通る」。DN が一致する
 * だけの自己発行証明書（別の鍵が署名した鍵ロールオーバー用の証明書）は自己署名ではない。
 * **ただし署名アルゴリズムが未対応（ECDSA-SHA256・RSA-SHA256 以外。ECDSA-SHA384・RSA-PSS など。`signatureAlg === undefined`）で署名を
 * 確かめられない証明書は、subject DN == issuer DN なら自己署名とみなす**（fail-closed）。確かめられない
 * まま「自己署名でない」と判定すると、Trust Anchor 一覧に登録済みの自己発行 leaf をチェーン検証が
 * 一覧との一致で通しうるため、HAIP の MUST NOT をすり抜ける。偽陽性（鍵ロールオーバー用の自己発行証明書が
 * 拒否される）は安全側である。DN が異なる証明書は未対応 alg でも自己署名とみなさない。
 *
 * セキュリティ上の注意: 戻り値・例外に証明書本文・DN を含めない。
 */

import { verifySignature } from '../etsi-tsl/verify.js';
import { derEquals, parseCertificate } from '../etsi-tsl/x509.js';
import type { X5cChain } from './x5c-chain.js';

/** 判定で見つかった違反の種別。 */
export type TrustAnchorHygieneViolation = 'self_signed' | 'trust_anchor';

/**
 * 証明書が自己署名（subject == issuer かつ自身の鍵で署名検証が通る）かを判定する。署名アルゴリズムが
 * 未対応で署名を確かめられない証明書は、subject == issuer なら自己署名とみなす（fail-closed）。
 *
 * @param der 判定対象の証明書（DER）。
 * @throws DER として解釈できない場合（呼び出し側が不正な証明書として拒否する）。
 */
export async function isSelfSignedCertificate(der: Uint8Array): Promise<boolean> {
  const cert = parseCertificate(der);
  if (!derEquals(cert.subjectDer, cert.issuerDer)) {
    return false;
  }
  if (cert.signatureAlg === undefined) {
    return true;
  }
  return verifySignature(cert.signatureAlg, cert.spki, cert.signature, cert.tbsBytes);
}

/** 証明書が Trust Anchor 一覧（DER）のいずれかと一致する（DER 全体が同一）かを判定する。 */
export function isListedTrustAnchor(
  der: Uint8Array,
  trustAnchorsDer: readonly Uint8Array[],
): boolean {
  return trustAnchorsDer.some((anchor) => derEquals(anchor, der));
}

/**
 * 自己署名・Trust Anchor 混入の違反を 1 つ返す（無ければ `undefined`）。
 *
 * 自己署名を先に見る: Trust Anchor 一覧に登録済みの自己署名証明書は「登録されているから通す」ことを
 * せず、`self_signed` として拒否する（一覧との一致は自己署名の免罪にならない）。一覧との一致検査は
 * `trustAnchorsDer` を渡す呼び出しでのみ行う（`x509_hash` の JAR のように Trust Anchor 一覧を持つ
 * 検査向け。一覧を持たない検査は省略して自己署名だけを見る）。
 *
 * @param der 判定対象の証明書（DER）。
 * @param trustAnchorsDer Wallet が信頼する Trust Anchor の証明書（DER）。省略時は自己署名のみ判定。
 * @throws DER として解釈できない場合。
 */
export async function classifyTrustAnchorHygiene(
  der: Uint8Array,
  trustAnchorsDer: readonly Uint8Array[] = [],
): Promise<TrustAnchorHygieneViolation | undefined> {
  if (await isSelfSignedCertificate(der)) {
    return 'self_signed';
  }
  return isListedTrustAnchor(der, trustAnchorsDer) ? 'trust_anchor' : undefined;
}

/**
 * `x5c` チェーンが HAIP の MUST NOT に反するか（leaf が自己署名、または `x5c` のどれかが Trust Anchor 一覧の
 * 証明書そのもの）を判定する。署名付き Issuer Metadata と Status List Token の `x5c` 検査が共有する。
 *
 * DER として読めない証明書は違反として扱う（読めない証明書を「違反なし」へ読み替えない。fail-closed）。
 * どの違反かは区別しない（観測チャネルにしない）。区別が要る検査（`x509_hash` の JAR）は
 * {@link classifyTrustAnchorHygiene} を直接使う。
 *
 * @param chain `extractX5cChain` が返したチェーン。
 * @param trustAnchorsDer Wallet が信頼する Trust Anchor の証明書（DER）。
 */
export async function x5cChainViolatesHygiene(
  chain: X5cChain,
  trustAnchorsDer: readonly Uint8Array[],
): Promise<boolean> {
  try {
    return (
      (await classifyTrustAnchorHygiene(chain.leafDer, trustAnchorsDer)) !== undefined ||
      chain.intermediatesDer.some((der) => isListedTrustAnchor(der, trustAnchorsDer))
    );
  } catch {
    return true;
  }
}
