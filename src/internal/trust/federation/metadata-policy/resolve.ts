/**
 * Trust Chain の `metadata_policy` の解決と、主体の metadata への適用（OpenID Federation §6.1.4）。
 *
 * 入力の Statement は署名検証済みであること。policy の違反・衝突・不正な形はすべて
 * `TRUST_CHAIN_INVALID`（fail-closed）。
 */

import { ownProperty } from '../../../prototype-safety/own-property.js';
import type { EntityMetadata, EntityStatement, MetadataPolicy } from '../federation-types.js';
import {
  applyParameterPolicy,
  isJsonObject,
  mergeParameterPolicy,
  type ParameterPolicy,
  parseParameterPolicy,
  policyError,
} from './operators.js';

/** Entity Type → パラメータ名 → 解決済み policy。 */
type ResolvedPolicy = Map<string, Map<string, ParameterPolicy>>;

const requireObject = (value: unknown): Record<string, unknown> =>
  isJsonObject(value) ? value : policyError();

/** 1 つの `metadata_policy` を検証しながら `resolved`（上位側の解決結果）へマージする。 */
function mergeStatementPolicy(resolved: ResolvedPolicy, policy: unknown): void {
  for (const [entityType, parameters] of Object.entries(requireObject(policy))) {
    let typePolicy = resolved.get(entityType);
    if (typePolicy === undefined) {
      typePolicy = new Map();
      resolved.set(entityType, typePolicy);
    }
    for (const [parameter, operators] of Object.entries(requireObject(parameters))) {
      const next = parseParameterPolicy(parameter, operators);
      const current = typePolicy.get(parameter);
      typePolicy.set(parameter, current === undefined ? next : mergeParameterPolicy(current, next));
    }
  }
}

/**
 * 1 つの Entity Type の metadata に、直属上位の Statement の `metadata`（主体本人にだけ効く。§3.1.1）を
 * 重ねてから policy を適用する。
 */
function applyParameters(
  declared: unknown,
  superior: unknown,
  typePolicy: Map<string, ParameterPolicy> | undefined,
): Record<string, unknown> {
  const parameters = new Map(Object.entries(requireObject(declared)));
  if (superior !== undefined) {
    for (const [parameter, value] of Object.entries(requireObject(superior))) {
      parameters.set(parameter, value === null ? policyError() : value);
    }
  }
  for (const [parameter, policy] of typePolicy ?? []) {
    const result = applyParameterPolicy(parameter, parameters.get(parameter), policy);
    if (result === undefined) {
      parameters.delete(parameter);
    } else {
      parameters.set(parameter, result);
    }
  }
  // `fromEntries` は `__proto__` という名のパラメータもプロトタイプにせず own に置く。
  return Object.fromEntries(parameters);
}

function resolve(
  subject: EntityStatement,
  subordinates: readonly EntityStatement[],
): EntityMetadata {
  // 解決は最上位（Trust Anchor）の Statement から順に行う（§6.1.4.1）。
  const resolved: ResolvedPolicy = new Map();
  for (let i = subordinates.length - 1; i >= 0; i--) {
    const statement = subordinates[i] as EntityStatement;
    const policy = ownProperty<MetadataPolicy>(statement, 'metadata_policy');
    if (policy !== undefined) {
      mergeStatementPolicy(resolved, policy);
    }
  }
  const declared = ownProperty<EntityMetadata>(subject, 'metadata');
  const immediate = subordinates[0];
  const superior =
    immediate === undefined ? undefined : ownProperty<EntityMetadata>(immediate, 'metadata');
  // 適用するものが無ければ、主体の宣言をそのまま返す。
  if (resolved.size === 0 && superior === undefined) {
    return declared ?? {};
  }
  const superiorTypes = superior === undefined ? {} : requireObject(superior);
  // policy も上位の metadata も、主体が自分の Entity Configuration に持つ Entity Type にだけ効く。
  return Object.fromEntries(
    Object.entries(declared === undefined ? {} : requireObject(declared)).map(
      ([entityType, parameters]) => {
        const fromSuperior = ownProperty<unknown>(superiorTypes, entityType);
        const typePolicy = resolved.get(entityType);
        return [
          entityType,
          fromSuperior === undefined && typePolicy === undefined
            ? parameters
            : applyParameters(parameters, fromSuperior, typePolicy),
        ];
      },
    ),
  );
}

/**
 * Trust Chain の主体の解決済み metadata（Resolved Metadata）を求める。
 *
 * @param subject 主体の Entity Configuration のクレーム。
 * @param subordinates Subordinate Statement のクレーム。直属上位が発行したものが先頭、
 *   Trust Anchor が発行したものが末尾（`TrustChain.nodes` の並び）。
 * @returns 直属上位の `metadata` を重ね、解決済み policy を適用した metadata。
 * @throws policy の解決・適用に失敗する場合（VericertsError、TRUST_CHAIN_INVALID）。
 */
export function resolveSubjectMetadata(
  subject: EntityStatement,
  subordinates: readonly EntityStatement[],
): EntityMetadata {
  try {
    return resolve(subject, subordinates);
  } catch (error) {
    // 極端に深い入れ子の値は比較キーの生成でスタックが尽きる。policy エラーへ正規化する。
    if (error instanceof RangeError) {
      return policyError();
    }
    throw error;
  }
}
