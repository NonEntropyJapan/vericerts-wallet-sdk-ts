/**
 * 保持クレデンシャルの JOSE ヘッダ `x5c` から、DCQL `trusted_authorities`（`aki`）の照合に使う
 * Authority Key Identifier（`keyIdentifier`）の一覧を作る。
 *
 * OID4VP §6.1.1.1 は `aki` の照合対象を「Credential 内の証明書チェーン（SD-JWT のヘッダ等）」と定める。
 * 供給元は**保持 VC の原本（コンパクト JWS / SD-JWT の Issuer-signed JWT）の `x5c`** であり、提示のたびに
 * 取り出す（保存フィールドは増やさない。外部の Trust List から引く値は供給元にしない）。
 *
 * **これは一致判定の絞り込みであり、発行者の信頼判定ではない。** `x5c` → Trust Anchor のチェーン検証と
 * `iss` ↔ SAN の束縛は受領時（`wallet/issuer-trust/`）で完了している前提で、提示時に `x5c` を再検証
 * しない。署名検証もしない。
 *
 * 返す値は `keyIdentifier` を base64url（パディングなし）にした文字列で、`x5c` の各証明書ぶんを
 * 先頭（leaf）から順に並べる。`x5c` が無い / チェーンとして不正 / 証明書が壊れている / AKI 拡張が無い
 * 証明書は、その分を含めない（空配列 = どの `aki` 条件にも一致しない。fail-closed）。
 *
 * セキュリティ上の注意:
 * - 例外・戻り値に証明書本文を含めない。
 */

import { base64urlnopad } from '@scure/base';
import { parseJsonWithoutPrototype } from '../prototype-safety/parse-json.js';
import { authorityKeyIdentifierOfCertificate, extractX5cChain } from '../trust/x509/index.js';

/** 識別子を持たない（= どの `aki` 条件にも一致しない）ことを表す値。 */
const NO_AUTHORITY_KEY_IDS: readonly string[] = Object.freeze([]);

/**
 * デコード済み JOSE ヘッダの `x5c` から AKI 一覧を作る。
 *
 * `extractX5cChain` は `x5c` を own 限定で読み、配列でない・空・枚数超過・base64 不正のいずれかなら
 * チェーンを 1 件も返さない（部分採用しない）。
 *
 * @param header デコード済み JOSE ヘッダ。
 * @returns 各証明書の AKI `keyIdentifier`（base64url・パディングなし）。取り出せなければ空。
 */
export function authorityKeyIdsFromHeader(header: object): readonly string[] {
  const chain = extractX5cChain(header);
  if (chain === undefined) {
    return NO_AUTHORITY_KEY_IDS;
  }
  const ids: string[] = [];
  for (const der of [chain.leafDer, ...chain.intermediatesDer]) {
    const keyIdentifier = authorityKeyIdentifierOfCertificate(der);
    if (keyIdentifier !== undefined) {
      ids.push(base64urlnopad.encode(keyIdentifier));
    }
  }
  return ids.length === 0 ? NO_AUTHORITY_KEY_IDS : ids;
}

/**
 * コンパクト JWS（または SD-JWT。先頭の Issuer-signed JWT）の原本から AKI 一覧を作る。
 *
 * 形式不正は例外にせず空に倒す（署名検証はしないので、不正な原本は単に「識別子を持たない」）。
 * ペイロードと署名は読まず、ヘッダ（第 1 セグメント）だけをデコードする。
 *
 * @param raw コンパクト JWS 原本。
 * @returns 各証明書の AKI `keyIdentifier`（base64url・パディングなし）。取り出せなければ空。
 */
export function authorityKeyIdsFromCompactJws(raw: string): readonly string[] {
  try {
    const headerSegment = raw.split('.', 1)[0] ?? '';
    const header = parseJsonWithoutPrototype(
      new TextDecoder().decode(base64urlnopad.decode(headerSegment)),
    );
    if (typeof header !== 'object' || header === null || Array.isArray(header)) {
      return NO_AUTHORITY_KEY_IDS;
    }
    return authorityKeyIdsFromHeader(header);
  } catch {
    return NO_AUTHORITY_KEY_IDS;
  }
}
