/**
 * 用途別 entry `@vericerts/vericerts-wallet-sdk/status-list`。
 *
 * サブパス専用バレル。IETF Token Status List（draft-ietf-oauth-status-list）の検証・解決だけを公開する。
 * 同じ名前はメインバレル（`exports/issuer.ts` 経由）からも引けるが、メインバレルは
 * `ethers` / `viem` / `permissionless` を含む全サーフェスを引くため、ブラウザや Service Worker のように
 * Status List の確認だけが要る利用者は、本 entry から読むとそれらを巻き込まない。
 *
 * 内部バレル `internal/issuer/index.ts`（発行側の `IssuerModule` などを含む）を経由せず各モジュールを
 * 直接指すのは、そちらが引く依存を ESM 出力（`--splitting`）で本 entry のチャンクへ入れないためである。
 */

export type { TtlCache } from '../internal/cache/index.js';
export type { StatusReference } from '../internal/credential/sdjwt/sdjwt.js';
export type { StatusCheckResult, StatusListResolver } from '../internal/credential/sdjwt/status.js';
export type {
  FailSafeAuditContext,
  FailSafeAuditRecord,
  FailSafeDecision,
  FailSafePolicy,
} from '../internal/failsafe-policy/index.js';
export type { PublicKeyJwk } from '../internal/identity/did.js';
export type { StatusBits } from '../internal/issuer/bitstring.js';
export {
  createStatusListCache,
  type StatusListCacheEvent,
  type StatusListTokenResponse,
} from '../internal/issuer/status-list-cache.js';
export {
  createStatusListResolver,
  type StatusListKeyOptions,
  type StatusListResolverBaseOptions,
  type StatusListResolverOptions,
} from '../internal/issuer/status-list-resolver.js';
export { STATUS_LIST_TOKEN_TYP } from '../internal/issuer/status-list-token.js';
export {
  readStatusBit,
  type VerifiedStatusListToken,
  verifyStatusListToken,
} from '../internal/issuer/status-list-token-verify.js';
export {
  STATUS_VALUE_SET,
  STATUS_VALUE_VALID,
  type StatusPurpose,
} from '../internal/issuer/status-list-types.js';
export {
  assertStatusValid,
  DEFAULT_STATUS_CACHE_MAX_TTL_SECONDS,
  evaluateCacheFreshness,
  evaluateStatusEntry,
  parseMaxAgeSeconds,
  type StatusCacheFreshness,
  type StatusCacheFreshnessInput,
  type StatusEntryState,
} from '../internal/issuer/status-list-verifier.js';
export type { Metrics } from '../internal/observability/metrics.js';
export type { QtspServiceCertificate } from '../internal/trust/etsi-tsl/index.js';
