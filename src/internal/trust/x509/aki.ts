/**
 * X.509 Authority Key Identifier 拡張の `keyIdentifier` の取り出し（RFC 5280 §4.2.1.1）。
 *
 * ```
 * AuthorityKeyIdentifier ::= SEQUENCE {
 *   keyIdentifier             [0] KeyIdentifier           OPTIONAL,
 *   authorityCertIssuer       [1] GeneralNames            OPTIONAL,
 *   authorityCertSerialNumber [2] CertificateSerialNumber OPTIONAL }
 * ```
 *
 * DCQL の `trusted_authorities`（type `aki`）が、保持 VC の `x5c` 内の証明書を識別する値として使う
 * （OID4VP §6.1.1.1）。ここが返すのは**「どの CA 鍵で発行されたと名乗っているか」の識別子**であり、
 * 発行者を信頼する根拠ではない（信頼判定は受領時のチェーン検証が行う）。
 *
 * セキュリティ上の注意:
 * - 戻り値・例外に証明書本文を含めない。返すのは `keyIdentifier` のバイト列だけである。
 * - 読めない証明書は例外ではなく `undefined`（識別子を持たない）として返す（fail-closed。呼び出し側は
 *   「一致する識別子が無い」として扱う）。
 */

import { Asn1Error, type Asn1Node, readChildren, readNode } from '../asn1.js';
import { certificateExtensions } from './san.js';

/** AuthorityKeyIdentifier 拡張の OID（RFC 5280 §4.2.1.1）。 */
export const OID_AUTHORITY_KEY_IDENTIFIER = '2.5.29.35';

/** SEQUENCE の DER タグ。 */
const TAG_SEQUENCE = 0x30;
/** `keyIdentifier [0] IMPLICIT OCTET STRING`（context-specific・primitive・タグ番号 0）。 */
const TAG_KEY_IDENTIFIER = 0x80;

/**
 * 拡張の一覧から AuthorityKeyIdentifier の `keyIdentifier` を取り出す。
 *
 * @param byOid {@link certificateExtensions} の `byOid`（拡張 OID → 拡張値）。
 * @returns `keyIdentifier`。拡張が無い・SEQUENCE でない・`keyIdentifier` を持たない・空の場合は `undefined`。
 */
export function authorityKeyIdentifier(
  byOid: ReadonlyMap<string, Asn1Node>,
): Uint8Array | undefined {
  const aki = byOid.get(OID_AUTHORITY_KEY_IDENTIFIER);
  // SEQUENCE でない中身を子要素の並びとして読むと、別構造のバイト列がタグ次第で識別子に化ける。
  if (aki === undefined || aki.tag !== TAG_SEQUENCE) {
    return undefined;
  }
  let children: readonly Asn1Node[];
  try {
    children = readChildren(aki);
  } catch {
    return undefined;
  }
  const keyIdentifier = children.find((child) => child.tag === TAG_KEY_IDENTIFIER);
  // 空の識別子は何とも一致させない（長さ 0 を許すと「識別子なし」同士が一致し得る）。
  return keyIdentifier === undefined || keyIdentifier.content.length === 0
    ? undefined
    : keyIdentifier.content;
}

/**
 * 証明書 DER から AuthorityKeyIdentifier の `keyIdentifier` を取り出す。
 *
 * @param der 証明書の DER バイト列。
 * @returns `keyIdentifier`。DER を読めない・同一 OID の拡張が重複する・拡張が無い・`keyIdentifier` を
 *   持たない場合は `undefined`（fail-closed）。
 */
export function authorityKeyIdentifierOfCertificate(der: Uint8Array): Uint8Array | undefined {
  try {
    const tbs = readChildren(readNode(der))[0];
    if (tbs === undefined || tbs.tag !== TAG_SEQUENCE) {
      return undefined;
    }
    return authorityKeyIdentifier(certificateExtensions(readChildren(tbs)).byOid);
  } catch (error) {
    if (error instanceof Asn1Error) {
      return undefined;
    }
    throw error;
  }
}
