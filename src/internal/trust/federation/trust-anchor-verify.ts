/**
 * 信頼アンカー検証（`verifyTrustAnchor` / `verifyTrustAnchors`。`trust-chain.ts` から 1 ファイル
 * 行数上限のため分離）。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { hasArrayHole } from '../../prototype-safety/array-hole.js';
import type { TrustChain } from './federation-types.js';
import { buildTrustChainWithAnchors, type TrustAnchorConfig } from './multi-anchor.js';
import {
  type BuildTrustChainDeps,
  type BuildTrustChainOptions,
  buildTrustChain,
} from './trust-chain.js';

/**
 * Leaf が指定 Trust Anchor 配下にあることを検証する（信頼アンカー検証）。
 *
 * `buildTrustChain` を試行し、成立すれば `true`、Trust Chain 不成立（TRUST_CHAIN_INVALID）および
 * 鍵無効化宣言に該当（FEDERATION_KEY_REVOKED）なら `false` を返す。取得失敗
 * （FEDERATION_FETCH_FAILED）等の再試行可能なエラーは呼び出し側で扱えるようそのまま送出する。
 *
 * FEDERATION_KEY_REVOKED を `false` に写すのは、鍵漏洩の宣言があった時点で「この Leaf は当該 Trust
 * Anchor 配下ではない」という本関数の問いへの答えが確定するため。到達不能とは意味が異なるので、
 * 想定外の例外として素通りさせず捕捉対象へ明示的に加える。5012 の詳細（漏洩か単なる到達不能か）を
 * 区別したい呼び出し側は `buildTrustChain` を直接使う。
 *
 * **鍵ピン留めの扱い:** `options.trustAnchorJwks` を渡すと `buildTrustChain` と同じく Anchor の
 * Entity Configuration がその鍵で署名され自己 `jwks` に含まれることを要求し、満たさなければ `false`
 * （不正な設定値も未指定へ倒さず `false`）。**省略した場合の `true` は Anchor の自己署名と TLS だけを
 * 根拠にする**（TLS を破れる攻撃者が自己署名の Anchor と Subordinate Statement を返せば成立する）。
 * 戻り値は boolean のため両者を区別できない。区別が要る呼び出し側は `buildTrustChain` の
 * `TrustChain.anchorPinned` を使う。
 *
 * @param entityId Leaf の Entity Identifier。
 * @param trustAnchor Trust Anchor の Entity Identifier。
 * @param deps 依存注入。
 * @param options `trustAnchorJwks`: Trust Anchor の公開鍵のピン留め（`buildTrustChain` の第 4 引数と同じ）。
 * @returns Trust Anchor 配下であれば `true`。
 * @throws Entity Configuration 取得失敗等の再試行可能なエラー（VericertsError、FEDERATION_FETCH_FAILED）。
 */
export async function verifyTrustAnchor(
  entityId: string,
  trustAnchor: string,
  deps: BuildTrustChainDeps = {},
  options: BuildTrustChainOptions = {},
): Promise<boolean> {
  return isUnderAnchor(buildTrustChain(entityId, trustAnchor, deps, options));
}

/**
 * Leaf が指定した Trust Anchor の**いずれか**の配下にあることを検証する。
 *
 * `buildTrustChainWithAnchors` を使う（配列順が優先順位。各 Anchor は自分の `trustAnchorJwks` で
 * ピン留めする）。どれかで成立すれば `true`。どれでも Trust Chain 不成立、鍵無効化宣言に該当
 * （FEDERATION_KEY_REVOKED。後ろの Anchor は試さない）、または Anchor 設定が不正（空配列・重複・
 * `null` 要素・配列の穴・不正なピン留め鍵など。取得は行わない）なら `false`。取得失敗を含んで成立しなければ
 * FEDERATION_FETCH_FAILED を送出する。
 *
 * ピン留めの扱いは `verifyTrustAnchor` と同じで、ピン留めの無い Anchor による `true` は自己署名と
 * TLS だけを根拠にする。どの Anchor で成立したかが要る場合は `buildTrustChainWithAnchors` を使う。
 *
 * @param entityId Leaf の Entity Identifier。
 * @param trustAnchors 信頼する Trust Anchor（優先順。1 件以上 `MAX_TRUST_ANCHORS` 件以下）。
 * @param deps 依存注入。
 * @returns いずれかの Trust Anchor 配下であれば `true`。
 * @throws 再試行可能なエラー（VericertsError、FEDERATION_FETCH_FAILED）。
 */
export async function verifyTrustAnchors(
  entityId: string,
  trustAnchors: readonly TrustAnchorConfig[],
  deps: BuildTrustChainDeps = {},
): Promise<boolean> {
  if (hasArrayHole(trustAnchors)) {
    return false;
  }
  return isUnderAnchor(buildTrustChainWithAnchors(entityId, trustAnchors, deps));
}

/** Trust Chain 構築の結果を `verifyTrustAnchor` 系の真偽値へ写す。 */
async function isUnderAnchor(building: Promise<TrustChain>): Promise<boolean> {
  // 「Trust Anchor 配下でない」ことが確定するコード。いずれも false（例外ではない）で返す。
  const notUnderAnchor: readonly string[] = [
    ErrorCodes.TRUST_CHAIN_INVALID,
    ErrorCodes.FEDERATION_KEY_REVOKED,
  ];
  try {
    return (await building).valid;
  } catch (error) {
    if (error instanceof VericertsError && notUnderAnchor.includes(error.code)) {
      return false;
    }
    throw error;
  }
}
