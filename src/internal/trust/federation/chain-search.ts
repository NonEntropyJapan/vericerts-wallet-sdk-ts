/**
 * 1 つの Trust Anchor へ向けたチェーン走査（`authority_hints` の追跡・上限・循環検出・ノード列組み立て）。
 *
 * `buildTrustChain`（単一 Trust Anchor）と `buildTrustChainWithAnchors`（複数）が共有する。どの上位を
 * 試すかは呼び出し側が `AuthoritySelector` で与える。複数の候補を返した場合は順に試し、
 * `TRUST_CHAIN_INVALID` / `FEDERATION_FETCH_FAILED` で失敗した経路は次の候補へ進む。
 * `FEDERATION_KEY_REVOKED`（FC-11）・探索全体の打ち切り（5011、`search-deadline.ts`）・それ以外の
 * 失敗は別経路を試さず即座に送出する。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import type { FailSafeWarning } from '../../failsafe-policy/index.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import { assertAnchorPinned } from './anchor-pin/anchor-pin.js';
import { enforceChainConstraints } from './constraints/enforce.js';
import { resolveAbortableEntityConfiguration } from './entity-configuration.js';
import {
  anchorEntityConfigurationDeps,
  type BuildTrustChainDeps,
} from './fail-open/trust-chain-anchor-deps.js';
import type {
  EntityConfiguration,
  EntityStatement,
  JsonWebKeySet,
  RevokedKeyDeclaration,
  ScopedRevokedKeyDeclaration,
  TrustChain,
  TrustChainNode,
} from './federation-types.js';
import { resolveSubjectMetadata } from './metadata-policy/resolve.js';
import { assertChainSignaturesNotRevoked } from './revocation/trust-chain-revocation.js';
import { isSearchCancellation, type SearchDeadline } from './search-deadline.js';
import type { VerifiedStatement } from './statement/statement.js';
import { createStatementBudget, type StatementBudget } from './statement/statement-budget.js';
import { verifySubordinate } from './subordinate.js';

/** Trust Chain の最大段数（Leaf から Trust Anchor まで、最大 5 段）。 */
export const MAX_TRUST_CHAIN_LENGTH = 5;

/**
 * 1 つの Trust Anchor を目指す走査で、上位を辿ってよい延べ回数。分岐の多い `authority_hints` で
 * 経路数が指数的に増えても、取得と検証をここで打ち切る。
 */
export const MAX_AUTHORITY_ATTEMPTS = 16;

/** 走査の目標となる Trust Anchor（ピン留め鍵は検証済み）。 */
export interface SearchAnchor {
  readonly entityId: string;
  readonly pinned: JsonWebKeySet | undefined;
}

/** 現在のエンティティから次に試す上位を、試す順に返す。 */
export type AuthoritySelector = (config: EntityConfiguration, anchorId: string) => Iterable<string>;

/** 構築 1 回で共有する時刻・予算・取得済み Statement。 */
export interface ChainSession {
  readonly nowSeconds: number;
  readonly budget: StatementBudget;
  resolveConfig(entityId: string, anchor: SearchAnchor): Promise<EntityConfiguration>;
  verifySubordinate(
    parent: EntityConfiguration,
    child: EntityConfiguration,
  ): Promise<VerifiedStatement>;
}

/**
 * 構築 1 回ぶんのセッションを作る。取得済みの Statement は経路・Trust Anchor をまたいで再利用し、
 * 同じものを取り直さない（§10.1）。
 */
export function createChainSession(
  deps: BuildTrustChainDeps,
  deadline: SearchDeadline,
): ChainSession {
  // 任意の依存注入は自身のプロパティに限って読む。継承した `now` は Entity
  // Statement の有効期間（exp / iat）と鍵無効化（revoked_at）の突合を攻撃者が選んだ時刻で
  // 行わせ、期限切れ Statement・失効済み鍵で組んだチェーンを成立させる。継承した `fetchFn` は
  // Statement の取得先を攻撃者の関数へ委譲する。
  const nowFn = ownProperty<() => number>(deps, 'now');
  const nowSeconds = Math.floor((nowFn?.() ?? Date.now()) / 1000);
  // 連鎖全体で Statement 本文（デコード・JSON パース量）を数える予算。
  const budget = createStatementBudget();
  const configs = new Map<string, Promise<EntityConfiguration>>();
  const pinVerified = new WeakSet<EntityConfiguration>();
  const subordinates = new WeakMap<
    EntityConfiguration,
    WeakMap<EntityConfiguration, Promise<VerifiedStatement>>
  >();

  return {
    nowSeconds,
    budget,
    async resolveConfig(entityId, anchor) {
      deadline.throwIfCancelled();
      // Trust Anchor 自身の Entity Configuration は FO-6 対象外。
      const isAnchor = entityId === anchor.entityId;
      let pending = configs.get(entityId);
      if (pending === undefined) {
        pending = resolveAbortableEntityConfiguration(
          entityId,
          isAnchor ? anchorEntityConfigurationDeps(deps) : deps,
          budget,
          deadline.signal,
        );
        configs.set(entityId, pending);
      }
      let config = await pending;
      if (!isAnchor) {
        return config;
      }
      // 中間ノードとして FO-6（stale キャッシュ）で通過したものは Trust Anchor に使わず、取り直す。
      if (ownProperty<unknown>(config, 'warnings') !== undefined) {
        config = await resolveAbortableEntityConfiguration(
          entityId,
          anchorEntityConfigurationDeps(deps),
          budget,
          deadline.signal,
        );
        configs.set(entityId, Promise.resolve(config));
      }
      if (anchor.pinned !== undefined && !pinVerified.has(config)) {
        assertAnchorPinned(config, anchor.pinned, budget);
        pinVerified.add(config);
      }
      return config;
    },
    verifySubordinate(parent, child) {
      deadline.throwIfCancelled();
      let byChild = subordinates.get(parent);
      if (byChild === undefined) {
        byChild = new WeakMap();
        subordinates.set(parent, byChild);
      }
      let verified = byChild.get(child);
      if (verified === undefined) {
        verified = verifySubordinate(
          parent,
          child.entityId,
          child.statement.jwks,
          nowSeconds,
          deps,
          budget,
          deadline.signal,
        );
        byChild.set(child, verified);
      }
      return verified;
    },
  };
}

/**
 * 別の経路・Trust Anchor を試してよい失敗を記録し、最終的に送出する失敗を返す。取得失敗
 * （再試行で成立し得る）が 1 件でもあればそれを、無ければ直近の不成立を残す。
 *
 * @throws `error` が別経路を試してはならない失敗（鍵無効化・打ち切り・設定不備・想定外）の場合、
 *         そのまま。
 */
export function keepFailure(previous: VericertsError | undefined, error: unknown): VericertsError {
  if (
    !(error instanceof VericertsError) ||
    (error.code !== ErrorCodes.TRUST_CHAIN_INVALID &&
      error.code !== ErrorCodes.FEDERATION_FETCH_FAILED) ||
    isSearchCancellation(error)
  ) {
    throw error;
  }
  return previous?.code === ErrorCodes.FEDERATION_FETCH_FAILED ? previous : error;
}

/** Leaf から現在のエンティティまでの、検証済みの経路。 */
interface ChainPath {
  readonly current: EntityConfiguration;
  readonly nodes: readonly TrustChainNode[];
  /**
   * Leaf から `current` までの全エンティティの Entity Configuration（`nodes` には Anchor 以外の中間の EC が
   * 積まれないため別に持つ。`allowed_entity_types` の強制が 2 段以上下の中間を見落とさないため）。
   */
  readonly below: readonly EntityStatement[];
  readonly revokedKeys: readonly ScopedRevokedKeyDeclaration[];
  readonly warnings: readonly FailSafeWarning[];
}

/** 自己署名 Entity Configuration のノード。 */
function configurationNode(config: EntityConfiguration): TrustChainNode {
  return {
    iss: config.statement.iss,
    sub: config.statement.sub,
    kind: 'entity-configuration',
    statement: config.statement,
    jwt: config.jwt,
  };
}

/** 揃った経路を検証し、TrustChain を組み立てる。 */
function finalizeChain(
  anchor: SearchAnchor,
  path: Omit<ChainPath, 'current' | 'below'>,
  nowSeconds: number,
): TrustChain {
  const { nodes, revokedKeys, warnings } = path;
  // チェーンが揃ってから、各 Subordinate Statement の署名鍵を宣言と突合する（FC-11）。
  // 判定は検証時刻 `nowSeconds` 基準（Statement の `iat` は自己申告値で詐称可能なため）。
  // Entity Configuration 側（`assertChildKeysNotRevoked`）も同じ `nowSeconds` を使う。
  assertChainSignaturesNotRevoked(nodes, revokedKeys, nowSeconds);
  const leaf = nodes[0] as TrustChainNode;
  // §6.1.4: `metadata_policy` の解決・適用はチェーン検証の一部。失敗すればチェーン不成立。
  const resolvedMetadata = resolveSubjectMetadata(
    leaf.statement,
    nodes.filter((node) => node.kind === 'subordinate-statement').map((node) => node.statement),
  );
  return {
    valid: true,
    resolvedMetadata,
    leaf: leaf.sub,
    trustAnchor: anchor.entityId,
    nodes,
    length: nodes.length,
    revokedKeys,
    anchorPinned: anchor.pinned !== undefined,
    // 警告が無いときはフィールド自体を生やさない（`[]` を返すと「FO-6 が起きた」と読めるため）。
    ...(warnings.length === 0 ? {} : { warnings }),
  };
}

/**
 * `entityId`（Leaf）から `anchor` までの Trust Chain を探して検証する。
 *
 * @throws 到達不能・検証失敗の場合（VericertsError、TRUST_CHAIN_INVALID）、取得失敗の場合
 *         （FEDERATION_FETCH_FAILED）、鍵無効化宣言に該当する場合（FEDERATION_KEY_REVOKED）。
 */
export async function searchTrustChain(
  session: ChainSession,
  entityId: string,
  anchor: SearchAnchor,
  selectAuthorities: AuthoritySelector,
): Promise<TrustChain> {
  const { nowSeconds, budget } = session;
  let attempts = 0;

  /** 上位 `parentId` を 1 段検証し、Anchor なら完成させ、そうでなければさらに上を辿る。 */
  const climb = async (path: ChainPath, parentId: string): Promise<TrustChain> => {
    // 3a. 上位の Entity Configuration（自己署名）を解決する。
    const parent = await session.resolveConfig(parentId, anchor);
    // 3b-d. 上位が発行する「current についての Subordinate Statement」を検証する。
    const verified = await session.verifySubordinate(parent, path.current);
    const subordinate = verified.statement;
    const nodes: TrustChainNode[] = [
      ...path.nodes,
      {
        iss: subordinate.iss,
        sub: subordinate.sub,
        kind: 'subordinate-statement',
        statement: subordinate,
        signingKid: verified.signingKid,
        ...(verified.jwt === undefined ? {} : { jwt: verified.jwt }),
      },
    ];

    // 宣言は「この Statement の `sub`（= child）の鍵」についてのものなので、平坦化する前に
    // `sub` を紐付ける。`kid` は JWKS 内でしか一意でないため、これを捨てると別エンティティの
    // 同名 `kid` と衝突する。
    const scoped: readonly ScopedRevokedKeyDeclaration[] = (
      ownProperty<readonly RevokedKeyDeclaration[]>(subordinate, 'revoked_keys') ?? []
    ).map((declaration) => ({ ...declaration, sub: subordinate.sub }));

    // §6.2: この Statement の発行者が課す constraints を、`sub` から Leaf までの下位全体へ強制する。
    // 直下（child）の鍵への無効化宣言の適用はこれより前（`verifySubordinate`）で済んでいる。
    enforceChainConstraints(subordinate, nodes, path.below, budget);
    const revokedKeys = [...path.revokedKeys, ...scoped];
    const warnings = [...path.warnings, ...(parent.warnings ?? [])];

    if (parentId === anchor.entityId) {
      // Trust Anchor の自己署名 Entity Configuration をチェーン末尾に加える。
      nodes.push(configurationNode(parent));
      return finalizeChain(anchor, { nodes, revokedKeys, warnings }, nowSeconds);
    }
    return extend({
      current: parent,
      nodes,
      below: [...path.below, parent.statement],
      revokedKeys,
      warnings,
    });
  };

  /** 2-4. `authority_hints` を辿って Trust Anchor へ到達する。 */
  const extend = async (path: ChainPath): Promise<TrustChain> => {
    // 段数（=チェーンに含まれるエンティティ数）で上限を判定する。Leaf を 1 段目とする。
    if (path.below.length >= MAX_TRUST_CHAIN_LENGTH) {
      throw new VericertsError(ErrorCodes.TRUST_CHAIN_INVALID);
    }
    let failure: VericertsError | undefined;
    for (const parentId of selectAuthorities(path.current, anchor.entityId)) {
      // 経路上のエンティティへ戻る hint は循環。
      if (path.below.some((statement) => statement.sub === parentId)) {
        continue;
      }
      // 上限に達したら残りの hint は見ない（件数は下位が自由に書ける）。
      if (attempts === MAX_AUTHORITY_ATTEMPTS) {
        break;
      }
      attempts += 1;
      try {
        return await climb(path, parentId);
      } catch (error) {
        failure = keepFailure(failure, error);
      }
    }
    // 上位がない / Trust Anchor に到達できる候補がない。
    throw failure ?? new VericertsError(ErrorCodes.TRUST_CHAIN_INVALID);
  };

  // 1. Leaf の Entity Configuration（自己署名）を解決する。
  const leaf = await session.resolveConfig(entityId, anchor);
  // FO-6（Entity Configuration 到達不能時の stale キャッシュ通過）は各ノードで独立に起こり得るため
  // チェーン単位で集約する。Subordinate Statement の取得は FO-6 の対象外。
  const start: ChainPath = {
    current: leaf,
    nodes: [configurationNode(leaf)],
    below: [leaf.statement],
    revokedKeys: [],
    warnings: leaf.warnings ?? [],
  };
  // Leaf 自身が Trust Anchor である退化ケース（1 段チェーン）。Subordinate Statement が無いため
  // 鍵無効化宣言も存在しない。
  return entityId === anchor.entityId ? finalizeChain(anchor, start, nowSeconds) : extend(start);
}
