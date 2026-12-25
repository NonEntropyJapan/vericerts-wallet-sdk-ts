/**
 * 複数の Trust Anchor を受け取る Trust Chain 構築（`buildTrustChainWithAnchors`）。
 *
 * ## 優先順位と決定性
 *
 * - 優先順位は**呼び出し側が渡した配列の順**。先頭の Trust Anchor から順に探し、最初に有効なチェーンが
 *   得られたものを返す（チェーン長は比べない。§10.3 の local policy）。後ろの Trust Anchor は探索しない。
 * - 1 つの Trust Anchor への探索は深さ優先で、各エンティティでは目標の Trust Anchor が
 *   `authority_hints` にあれば最初に、残りは宣言順に試す。到達できない経路・検証に失敗する経路
 *   （署名 / 期限 / `constraints` / `metadata_policy`）は飛ばして次の候補を試す。
 * - 探索は、経路上のエンティティへ戻る hint（循環）・`MAX_TRUST_CHAIN_LENGTH` 段・Trust Anchor ごと
 *   `MAX_AUTHORITY_ATTEMPTS` 回で打ち切る。取得済みの Statement は取り直さず、Statement 本文量の予算は
 *   呼び出し 1 回で共有する。
 *
 * ## 失敗の扱い
 *
 * - 鍵無効化宣言（`FEDERATION_KEY_REVOKED`、FC-11）に当たった場合は、別の経路・Trust Anchor へ
 *   **進まず**即座に送出する（ある上位の失効宣言を別の Trust Anchor で迂回させない）。ただし先に有効な
 *   チェーンが見つかれば、探索していない経路の宣言は見ない。
 * - すべて失敗した場合、取得失敗が 1 件でもあれば `FEDERATION_FETCH_FAILED`（再試行で成立し得る）、
 *   無ければ `TRUST_CHAIN_INVALID`。
 * - `deps.timeoutMs` / `deps.signal` で打ち切った場合は、それまでの失敗に関わらず残りの経路・
 *   Trust Anchor を試さず `FEDERATION_FETCH_FAILED` を送出する（予算は呼び出し 1 回で共有する）。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { isNonEmptyString } from '../../prototype-safety/non-empty-string.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import { type BuildTrustChainOptions, parsePinnedJwks } from './anchor-pin/anchor-pin.js';
import {
  createChainSession,
  keepFailure,
  type SearchAnchor,
  searchTrustChain,
} from './chain-search.js';
import type { BuildTrustChainDeps } from './fail-open/trust-chain-anchor-deps.js';
import type { EntityConfiguration, TrustChain } from './federation-types.js';
import { runWithSearchDeadline } from './search-deadline.js';
import { measureTrustChainBuild } from './trust-chain.js';

/** 1 回の呼び出しで指定できる Trust Anchor の上限（探索量を縛る）。 */
export const MAX_TRUST_ANCHORS = 16;

/** Trust Anchor 1 件の設定。`trustAnchorJwks` はその Anchor のピン留め鍵（`buildTrustChain` と同じ扱い）。 */
export interface TrustAnchorConfig extends BuildTrustChainOptions {
  /** Trust Anchor の Entity Identifier（HTTPS URL）。 */
  readonly entityId: string;
}

/**
 * Trust Anchor の設定を検証して、走査の目標へ変換する。
 *
 * @throws 空・上限超過・Entity Identifier の欠落や重複・不正なピン留め鍵の場合（TRUST_CHAIN_INVALID）。
 */
export function parseTrustAnchors(
  trustAnchors: readonly TrustAnchorConfig[],
): readonly SearchAnchor[] {
  if (
    !Array.isArray(trustAnchors) ||
    trustAnchors.length === 0 ||
    trustAnchors.length > MAX_TRUST_ANCHORS
  ) {
    throw new VericertsError(ErrorCodes.TRUST_CHAIN_INVALID);
  }
  // `Array.from` は疎な配列の穴も訪れる（`map` は飛ばすため、下の検査をすり抜ける）。
  const anchors = Array.from(trustAnchors, (config: TrustAnchorConfig) => {
    const entityId =
      typeof config === 'object' && config !== null
        ? ownProperty<unknown>(config, 'entityId')
        : undefined;
    if (!isNonEmptyString(entityId)) {
      throw new VericertsError(ErrorCodes.TRUST_CHAIN_INVALID);
    }
    return { entityId, pinned: parsePinnedJwks(config) };
  });
  // 同じ Anchor に異なるピン留め鍵を並べると、どちらを信頼するのかが曖昧になる。
  if (new Set(anchors.map((anchor) => anchor.entityId)).size !== anchors.length) {
    throw new VericertsError(ErrorCodes.TRUST_CHAIN_INVALID);
  }
  return anchors;
}

/** 目標の Trust Anchor を先頭に、`authority_hints` の全候補を返す（重複は除く）。 */
function allAuthorityHints(config: EntityConfiguration, trustAnchor: string): Iterable<string> {
  const hints = ownProperty<readonly string[]>(config.statement, 'authority_hints') ?? [];
  return new Set(hints.includes(trustAnchor) ? [trustAnchor, ...hints] : hints);
}

/**
 * 指定した Trust Anchor のいずれかに到達する Trust Chain を構築・検証する。
 *
 * どの Trust Anchor で成立したかは戻り値の `trustAnchor`、そのピン留めの有無は `anchorPinned` で分かる。
 * 優先順位・探索・失敗の扱いは本ファイル冒頭を参照。
 *
 * @param entityId Leaf の Entity Identifier（HTTPS URL）。
 * @param trustAnchors 信頼する Trust Anchor（優先順。1 件以上 `MAX_TRUST_ANCHORS` 件以下）。
 * @param deps 依存注入（`buildTrustChain` と同じ）。
 * @returns 構築・検証済み Trust Chain。
 * @throws どの Trust Anchor へも成立しない場合（VericertsError、TRUST_CHAIN_INVALID または
 *         FEDERATION_FETCH_FAILED）、鍵無効化宣言に該当する場合（FEDERATION_KEY_REVOKED）、
 *         `deps.timeoutMs` / `deps.signal` で打ち切った場合（FEDERATION_FETCH_FAILED）、
 *         その指定が不正な場合（VC_SCHEMA_INVALID）。
 */
export async function buildTrustChainWithAnchors(
  entityId: string,
  trustAnchors: readonly TrustAnchorConfig[],
  deps: BuildTrustChainDeps = {},
): Promise<TrustChain> {
  return measureTrustChainBuild(deps, async () => {
    // 全 Anchor の設定は取得より前に検証する。
    const anchors = parseTrustAnchors(trustAnchors);
    return runWithSearchDeadline(deps, async (deadline) => {
      const session = createChainSession(deps, deadline);
      let failure: VericertsError | undefined;
      for (const anchor of anchors) {
        try {
          return await searchTrustChain(session, entityId, anchor, allAuthorityHints);
        } catch (error) {
          failure = keepFailure(failure, error);
        }
      }
      throw failure;
    });
  });
}
