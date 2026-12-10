/**
 * 用途別 entry `@vericerts/vericerts-wallet-sdk/bitstring-status-list`。
 *
 * サブパス専用バレル。W3C Bitstring Status List v1.0 の生成・検証・失効確認だけを公開する。
 * 同じ名前はメインバレル（`exports/issuer.ts` 経由）からも引けるが、メインバレルは
 * `ethers` / `viem` / `permissionless` を含む全サーフェスを引くため、ブラウザ向けの検証画面のように
 * Status List の確認だけが要る利用者は、本 entry から読むとそれらを巻き込まない。
 *
 * 内部バレル `internal/issuer/index.ts`（Token Status List・`IssuerModule` を含む）を経由せず
 * `internal/issuer/bitstring-status-list/index.ts` を直接指すのは、そちらが引く依存を ESM 出力
 * （`--splitting`）で本 entry のチャンクへ入れないためである。CJS もこの entry を専用に出力し、
 * メインバレルと同じ Status List 実装と VericertsError を使う。
 *
 * リスト VC の発行（`signBitstringStatusListCredential`）は VCDM 2.0 の flat 形 `vc+jwt`（`typ: vc+jwt`、
 * `vc` claim なし、日付は `validFrom` / `validUntil`）だけを出す。検証（`verifyBitstringStatusListCredential` /
 * `resolveBitstringStatus`）は flat 形と既存の `vc` claim 形の両方を受ける。`credentialSubject.ttl`
 * （キャッシュのヒント）は `statusListTtlMs` で載せる。有効期間（`ttlSeconds`）とは別物。
 */

export {
  BITSTRING_STATUS_LIST_CREDENTIAL_TYPE,
  BITSTRING_STATUS_LIST_ENTRY_TYPE,
  BITSTRING_STATUS_LIST_TYPE,
  BitstringStatusList,
  type BitstringStatusListCredentialOptions,
  type BitstringStatusListEntry,
  type BitstringStatusMessage,
  type BitstringStatusPurpose,
  type BitstringStatusResolverOptions,
  type BitstringStatusResult,
  type CreateBitstringStatusListEntryOptions,
  checkBitstringStatus,
  createBitstringStatusListEntry,
  MAX_BITSTRING_STATUS_SIZE,
  MIN_BITSTRING_STATUS_LIST_BITS,
  resolveBitstringStatus,
  signBitstringStatusListCredential,
  verifyBitstringStatusListCredential,
} from '../internal/issuer/bitstring-status-list/index.js';
