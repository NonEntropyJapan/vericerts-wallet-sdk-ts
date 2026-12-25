/**
 * OpenID Federation Trust Chain 構築・検証（`buildTrustChain`）と信頼アンカー検証。
 *
 * OpenID Federation 1.0 §4 に沿って Trust Chain を構築し、§6.1 の `metadata_policy` を解決して
 * Leaf の metadata へ適用する（`TrustChain.resolvedMetadata`）。
 *
 * Trust Chain の構築手順:
 *
 * 1. Leaf（`entityId`）の Entity Configuration（自己署名）を解決する。
 * 2. Leaf の `authority_hints` から Trust Anchor 方向の上位を辿る。
 * 3. 各上位について:
 *    a. 上位の Entity Configuration（自己署名）を解決し、その署名鍵集合を得る。
 *    b. 上位の `federation_fetch_endpoint` から「下位（child）についての Subordinate Statement」を取得する。
 *    c. Subordinate Statement の署名を上位の鍵集合で検証する（`iss == 上位`, `sub == child`）。
 *    d. Subordinate Statement 内の `jwks`（= child の正当な鍵）が、直前に検証した child の鍵と一致することを確認する。
 * 4. 上位が Trust Anchor（`trustAnchor`）に一致したら終了。到達不能・ループ・深度超過・
 *    署名/鍵/期限の不整合は Trust Chain 不成立とする。
 *
 * b-d（Subordinate Statement の取得・署名/鍵検証）と JWK Set 等価判定は `subordinate.ts` に、
 * チェーン走査（authority_hints の追跡・上限・循環検出・ノード列組み立て）は `chain-search.ts` に分離する。
 * 本ファイルは単一 Trust Anchor の入口（複数は `multi-anchor.ts`）を担う。
 *
 * 信頼アンカー検証: Trust Anchor は「Leaf から Subordinate Statement 連鎖で到達でき、かつ
 * 各 Statement の署名・鍵・有効期間が全て成立する」ことをもって検証成立とする。到達不能なら
 * `verifyTrustAnchor` は `false` を返す。
 *
 * 鍵無効化宣言（`revoked_keys`）: 各 Subordinate Statement は「下位の鍵 `kid` を `revoked_at` 以降は
 * 信頼しない」という override を宣言できる。本ファイルは各段でこの宣言を
 * 下位の Entity Configuration に適用し（`subordinate.ts` / `assertChildKeysNotRevoked`）、さらにチェーン確定後に
 * 各 Subordinate Statement を実際に署名した鍵とも突合する（`assertChainSignaturesNotRevoked`）。
 * **どちらの判定時刻も Statement の自己申告 `iat` ではなく検証時刻 `now`** とする。Federation の
 * Statement は「`now` 時点で誰を信頼してよいか」を表す基盤情報である一方、その `iat` は失効
 * させられた当の鍵の保有者が自己申告する値だからである。
 * 宣言は `sub` を紐付けたまま `TrustChain.revokedKeys` に集約する。`kid` は 1 つの JWKS 内でしか
 * 一意でないため、`sub` を捨てると別エンティティの同名 `kid` と衝突する。
 *
 * **VC への適用は VC 検証経路が行う。** `buildTrustChain` は VC を受け取らないため chain 構築時には
 * 突合できない。`verifyCredential` / `verifySdJwt` に `issuerTrust` として本 chain を渡すと、署名検証の
 * 直後に `assertCredentialKeyNotRevoked` が自動的に適用される。渡さなければ突合は
 * 走らない（opt-in）。
 *
 * エラーコード:
 * - チェーン不成立（到達不能 / 署名 / 鍵不一致 / policy 不整合 / 期限）→ `TRUST_CHAIN_INVALID`（5010）。
 * - Entity Configuration 取得失敗 → `resolveEntityConfiguration` 由来の `FEDERATION_FETCH_FAILED`（5011）。
 * - 鍵無効化宣言に該当する署名 → `FEDERATION_KEY_REVOKED`（5012）。fail-closed（FC-11）であり
 *   5010 へ正規化しない。`FailSafePolicy` による fail-open の対象外。
 * - `10304`（FEDERATION_TRUST_CHAIN_FAILED）は本ファイルからは送出しない。
 *   到達不能を含むチェーン不成立は上記のとおり全て 5010 に正規化する設計であり、`10304` は
 *   spec 側で Deprecated 済み。`ErrorCodes` にも未定義。
 *
 * セキュリティ上の注意:
 * - 例外メッセージや `context` に entity_id・URL・JWT・鍵を含めない。
 */

import { MetricNames, type Metrics } from '../../observability/metrics.js';
import { safeEmit } from '../../observability/safe-emit.js';
import { nonObjectPrototypeProperty, ownProperty } from '../../prototype-safety/own-property.js';
import { type BuildTrustChainOptions, parsePinnedJwks } from './anchor-pin/anchor-pin.js';
import { createChainSession, searchTrustChain } from './chain-search.js';
import type { BuildTrustChainDeps } from './fail-open/trust-chain-anchor-deps.js';
import type { EntityConfiguration, TrustChain } from './federation-types.js';
import { runWithSearchDeadline } from './search-deadline.js';

export type { BuildTrustChainOptions } from './anchor-pin/anchor-pin.js';
export { MAX_TRUST_CHAIN_LENGTH } from './chain-search.js';
export type { BuildTrustChainDeps } from './fail-open/trust-chain-anchor-deps.js';
export { assertCredentialKeyNotRevoked } from './revocation/trust-chain-revocation.js';
export { jwksEqual } from './subordinate.js';

/**
 * Trust Chain 構築の所要時間を `vericerts_trust_chain_build_duration_seconds`
 * （labels: `source: 'federation'`）へ記録する。成否に関わらず呼び出し全体を 1 回計測する。
 */
export async function measureTrustChainBuild(
  deps: BuildTrustChainDeps,
  build: () => Promise<TrustChain>,
): Promise<TrustChain> {
  const metrics = nonObjectPrototypeProperty<Metrics>(deps, 'metrics');
  if (metrics === undefined) {
    return build();
  }
  const startedAt = Date.now();
  try {
    return await build();
  } finally {
    safeEmit(() =>
      metrics
        .histogram(MetricNames.TRUST_CHAIN_BUILD_DURATION_SECONDS, { source: 'federation' })
        .observe((Date.now() - startedAt) / 1000),
    );
  }
}

/**
 * OpenID Federation Trust Chain を構築・検証する。
 *
 * @param entityId Leaf の Entity Identifier（HTTPS URL）。
 * @param trustAnchor Trust Anchor の Entity Identifier（HTTPS URL）。
 * @param deps 依存注入（`fetchFn` / `now` / `metrics` / 探索全体の `timeoutMs`・`signal`）。
 *        省略時はランタイム既定・探索全体の上限なし。
 * @param options `trustAnchorJwks`: Trust Anchor の公開鍵をピン留めする（未指定なら従来どおり
 *        自己署名のみで、戻り値の `anchorPinned` が `false`）。
 * @returns 構築・検証済み Trust Chain（`valid === true`）。
 * @throws 到達不能・署名/鍵/期限/policy 不整合の場合（VericertsError、TRUST_CHAIN_INVALID）、
 *         Entity Configuration 取得失敗の場合と `deps.timeoutMs` / `deps.signal` で打ち切った場合
 *         （FEDERATION_FETCH_FAILED）、その指定が不正な場合（VC_SCHEMA_INVALID）。
 */
export async function buildTrustChain(
  entityId: string,
  trustAnchor: string,
  deps: BuildTrustChainDeps = {},
  options: BuildTrustChainOptions = {},
): Promise<TrustChain> {
  return measureTrustChainBuild(deps, async () => {
    // ピン留め鍵は取得より前に検証する（不正な設定を「未指定」へ倒さない）。
    const pinned = parsePinnedJwks(options);
    return runWithSearchDeadline(deps, (deadline) =>
      searchTrustChain(
        createChainSession(deps, deadline),
        entityId,
        { entityId: trustAnchor, pinned },
        selectAuthorityHint,
      ),
    );
  });
}

/**
 * `authority_hints` から次に辿る上位を 1 つだけ選ぶ。
 *
 * Trust Anchor が hints に含まれればそれを優先し、無ければ先頭の hint を辿る（単純化した
 * 深さ優先。分岐の網羅探索は `buildTrustChainWithAnchors` が行う）。
 *
 * @param config 現在ノードの検証済み Entity Configuration。
 * @param trustAnchor 目標 Trust Anchor。
 * @returns 次に辿る上位（0 または 1 件）。
 */
function selectAuthorityHint(config: EntityConfiguration, trustAnchor: string): readonly string[] {
  const hints = ownProperty<readonly string[]>(config.statement, 'authority_hints');
  if (hints === undefined || hints.length === 0) {
    return [];
  }
  return [hints.includes(trustAnchor) ? trustAnchor : (hints[0] as string)];
}
