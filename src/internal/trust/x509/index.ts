/**
 * trust/x509 のうち**ディレクトリ外から使われる面**だけを束ねるエントリ。
 *
 * X.509 v3 拡張まわりの読み取りは submodule に分かれているが、`trust/x509/` の外にいる
 * 消費者が必要とするのは次の経路だけである。
 *
 * - `trust/rp-access/cert.ts`: RP Access Certificate の `origin`（URI SAN）と
 *   SubjectDirectoryAttributes を読むための拡張走査。
 * - `auth/jar/*`・`issuer/x5c/`・`wallet/issuer-trust/x5c.ts`: JOSE ヘッダ `x5c` の展開（`x5c-chain.ts`。
 *   SD-JWT VC・Status List Token・JAR で共有。`auth` から `trust` への向きに揃えるためここに置く）。
 * - `auth/authority-key-ids.ts`: DCQL `trusted_authorities`（`aki`）の照合に使う、`x5c` 各証明書の
 *   AuthorityKeyIdentifier `keyIdentifier`（`aki.ts`。一致判定の絞り込みで、発行者の信頼判定ではない）。
 * - `wallet/issuer-trust/x5c.ts`: `x5c` の leaf への `iss` の束縛（`issuerMatchesSan`。URI SAN と、
 *   origin のみの https `iss` に限る dNSName）と JWS 検証鍵を取る。
 * - `auth/jar/jar-x509-hash.ts`（署名付きメタデータは `auth/eudi/issuance/signed-metadata-verify.ts`、
 *   Status List Token は `issuer/x5c/status-list-x5c.ts` が同じ判定を呼ぶ）:
 *   HAIP §5 の「自己署名の署名者を拒否」「`x5c` に Trust Anchor を含めない」の判定（`self-signed.ts`）。
 *   署名付きメタデータ・Status List Token は `issuerMatchesSan` と `x5cChainViolatesHygiene`（`x5c` チェーン全体の判定）も
 *   同じ規則で共有する。
 *
 * CA 制約・名前制約・チェーン述語（`ca-constraints` / `name-constraints` / `name-matching` /
 * `critical` / `path-constraints`）は `trust/x509/` 内と `etsi-tsl/`（`x509.ts` / `chain.ts`）
 * からしか使われないので、ここからは再エクスポートしない。使う側がいない公開面を置くと、
 * 「どこから読まれているか」を調べないと変更の影響範囲が決まらなくなる。**ディレクトリ内の
 * import は従来どおり具体ファイルを直接指す**（入口を二重に持たないため）。
 */

export { authorityKeyIdentifierOfCertificate } from './aki.js';
export { issuerMatchesSan } from './issuer-binding.js';
export {
  type CertificateExtensions,
  certificateExtensions,
  OID_SUBJECT_ALT_NAME,
  OID_SUBJECT_DIR_ATTRS,
  subjectAltNameDnsNames,
  subjectAltNameDnsNamesOfCertificate,
  subjectAltNameUris,
  subjectAltNameUrisOfCertificate,
} from './san.js';
export {
  classifyTrustAnchorHygiene,
  isListedTrustAnchor,
  isSelfSignedCertificate,
  type TrustAnchorHygieneViolation,
  x5cChainViolatesHygiene,
} from './self-signed.js';
export { spkiToPublicKeyJwk } from './spki-jwk.js';
export { extractX5cChain, type X5cChain } from './x5c-chain.js';
