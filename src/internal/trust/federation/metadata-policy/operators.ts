/**
 * metadata policy の標準演算子 7 種（OpenID Federation §6.1.3.1）の検証・マージ・適用。
 *
 * 対象は 1 つのメタデータパラメータの policy。チェーン全体の解決と metadata への適用は
 * `resolve.ts` が担う。
 *
 * - 違反（不正な値の型 / 許されない演算子の組み合わせ / マージ不能 / 適用時の制約違反）はすべて
 *   `TRUST_CHAIN_INVALID`（fail-closed）。
 * - 標準外の演算子は仕様どおり無視する。理解必須とする `metadata_policy_crit` は Statement の構造検証
 *   （`constraints/parse.ts`）が拒否する。
 * - 値の型は仕様の必須型に加え、任意型（オブジェクト / 数値）も扱う。
 */

import { ErrorCodes, VericertsError } from '../../../errors.js';

/** 1 パラメータの policy（標準演算子のみ。`value: null` は「削除」を表すので存在と区別する）。 */
export interface ParameterPolicy {
  value?: unknown;
  add?: readonly unknown[];
  default?: unknown;
  one_of?: readonly unknown[];
  subset_of?: readonly unknown[];
  superset_of?: readonly unknown[];
  essential?: boolean;
}

/** 空白区切りの文字列を配列として扱うパラメータ（§6.1.3.1.8）。 */
const SPACE_DELIMITED_PARAMETER = 'scope';

export function policyError(): never {
  throw new VericertsError(ErrorCodes.TRUST_CHAIN_INVALID);
}

export function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** JSON 値の同一性キー（オブジェクトのキー順は無関係、配列は順序どおり）。 */
function keyOf(value: unknown): string {
  return JSON.stringify(value, (_key, member: unknown) =>
    isJsonObject(member)
      ? Object.fromEntries(
          Object.keys(member)
            .sort()
            .map((key) => [key, member[key]]),
        )
      : member,
  );
}

/** `inner` の全要素が `outer` に含まれるか。 */
function isSubset(inner: readonly unknown[], outer: readonly unknown[]): boolean {
  const allowed = new Set(outer.map(keyOf));
  return inner.every((item) => allowed.has(keyOf(item)));
}

function union(a: readonly unknown[], b: readonly unknown[]): unknown[] {
  const seen = new Set<string>();
  return [...a, ...b].filter((item) => {
    const key = keyOf(item);
    if (seen.has(key)) {
      return false;
    }
    seen.add(key);
    return true;
  });
}

function intersection(a: readonly unknown[], b: readonly unknown[]): unknown[] {
  const allowed = new Set(b.map(keyOf));
  return a.filter((item) => allowed.has(keyOf(item)));
}

/** 配列演算子の対象・設定値として扱える配列（要素は文字列 / 数値 / オブジェクト）。違えば policy エラー。 */
function requireArray(value: unknown): readonly unknown[] {
  return Array.isArray(value) &&
    value.every(
      (item) => typeof item === 'string' || typeof item === 'number' || isJsonObject(item),
    )
    ? value
    : policyError();
}

/** `scope` の文字列は空白区切りの配列として扱う。 */
function toPolicyValue(parameter: string, value: unknown): unknown {
  return parameter === SPACE_DELIMITED_PARAMETER && typeof value === 'string'
    ? value.split(' ').filter((item) => item !== '')
    : value;
}

/** 演算子の組み合わせ条件（§6.1.3.1）。単独の policy とマージ結果の双方に適用する。 */
function assertCombinable(policy: ParameterPolicy): void {
  const { value, add, one_of: oneOf, subset_of: subsetOf, superset_of: supersetOf } = policy;
  if (value !== undefined) {
    if (value === null && (policy.default !== undefined || policy.essential === true)) {
      policyError();
    }
    if (oneOf !== undefined && !isSubset([value], oneOf)) {
      policyError();
    }
    if (add !== undefined && !isSubset(add, requireArray(value))) {
      policyError();
    }
    if (subsetOf !== undefined && !isSubset(requireArray(value), subsetOf)) {
      policyError();
    }
    if (supersetOf !== undefined && !isSubset(supersetOf, requireArray(value))) {
      policyError();
    }
  }
  if (
    oneOf !== undefined &&
    (add !== undefined || subsetOf !== undefined || supersetOf !== undefined)
  ) {
    policyError();
  }
  if (subsetOf !== undefined) {
    if (add !== undefined && !isSubset(add, subsetOf)) {
      policyError();
    }
    if (supersetOf !== undefined && !isSubset(supersetOf, subsetOf)) {
      policyError();
    }
  }
}

/**
 * 1 パラメータの policy（`metadata_policy` の第 3 階層）を検証して読み込む。
 *
 * @param parameter メタデータパラメータ名。
 * @param raw 未検証の演算子群。
 * @returns プロトタイプを持たないオブジェクト（`Object.prototype` の汚染値を演算子と読まない）。
 * @throws 形・値の型・組み合わせが不正な場合（TRUST_CHAIN_INVALID）。
 */
export function parseParameterPolicy(parameter: string, raw: unknown): ParameterPolicy {
  if (!isJsonObject(raw)) {
    return policyError();
  }
  const policy: ParameterPolicy = Object.create(null);
  for (const [operator, operand] of Object.entries(raw)) {
    switch (operator) {
      case 'value':
        policy.value = toPolicyValue(parameter, operand);
        break;
      case 'default':
        policy.default = operand === null ? policyError() : toPolicyValue(parameter, operand);
        break;
      case 'add':
      case 'one_of':
      case 'subset_of':
      case 'superset_of':
        policy[operator] = requireArray(operand);
        break;
      case 'essential':
        policy.essential = typeof operand === 'boolean' ? operand : policyError();
        break;
    }
  }
  assertCombinable(policy);
  return policy;
}

/**
 * 上位側の policy に下位側の policy をマージする（§6.1.4.1）。
 *
 * @throws 値をマージできない、または結果の組み合わせが許されない場合（TRUST_CHAIN_INVALID）。
 */
export function mergeParameterPolicy(
  superior: ParameterPolicy,
  subordinate: ParameterPolicy,
): ParameterPolicy {
  const merged: ParameterPolicy = Object.assign(Object.create(null), superior, subordinate);
  for (const operator of ['value', 'default'] as const) {
    if (
      superior[operator] !== undefined &&
      subordinate[operator] !== undefined &&
      keyOf(superior[operator]) !== keyOf(subordinate[operator])
    ) {
      policyError();
    }
  }
  for (const operator of ['add', 'superset_of'] as const) {
    const upper = superior[operator];
    const lower = subordinate[operator];
    if (upper !== undefined && lower !== undefined) {
      merged[operator] = union(upper, lower);
    }
  }
  if (superior.subset_of !== undefined && subordinate.subset_of !== undefined) {
    merged.subset_of = intersection(superior.subset_of, subordinate.subset_of);
  }
  if (superior.one_of !== undefined && subordinate.one_of !== undefined) {
    const common = intersection(superior.one_of, subordinate.one_of);
    merged.one_of = common.length === 0 ? policyError() : common;
  }
  if (superior.essential === true) {
    merged.essential = true;
  }
  assertCombinable(merged);
  return merged;
}

/** 値を変更する演算子（`value` / `add` / `default`）を順に適用する。 */
function applyModifiers(current: unknown, policy: ParameterPolicy): unknown {
  let result = current;
  if (policy.value !== undefined) {
    result = policy.value === null ? undefined : policy.value;
  }
  if (policy.add !== undefined) {
    result = union(result === undefined ? [] : requireArray(result), policy.add);
  }
  return result === undefined ? policy.default : result;
}

/** 値の検査（`one_of` / `subset_of` / `superset_of`）を順に適用する。`subset_of` は値も絞る。 */
function applyChecks(current: unknown, policy: ParameterPolicy): unknown {
  let result = current;
  if (policy.one_of !== undefined && !isSubset([result], policy.one_of)) {
    policyError();
  }
  if (policy.subset_of !== undefined) {
    result = intersection(requireArray(result), policy.subset_of);
  }
  if (policy.superset_of !== undefined && !isSubset(policy.superset_of, requireArray(result))) {
    policyError();
  }
  return result;
}

/**
 * 解決済み policy を 1 つのメタデータパラメータへ適用する（§6.1.4.2）。
 *
 * @param parameter メタデータパラメータ名。
 * @param current 適用前の値（パラメータが無ければ `undefined`）。
 * @param policy 解決済みの policy。
 * @returns 適用後の値（パラメータを持たないなら `undefined`）。
 * @throws 値の型が演算子に合わない・制約に違反する場合（TRUST_CHAIN_INVALID）。
 */
export function applyParameterPolicy(
  parameter: string,
  current: unknown,
  policy: ParameterPolicy,
): unknown {
  // 標準演算子が 1 つも無い（標準外だけ・空）policy は値に触れない。
  if (Object.keys(policy).length === 0) {
    return current;
  }
  // `null` はどの演算子も対象にできない（仕様は metadata の null 値自体を禁じる）。
  if (current === null) {
    return policyError();
  }
  const spaceDelimited = parameter === SPACE_DELIMITED_PARAMETER;
  // `scope` は文字列のパラメータ。配列などを文字列へ変換して通さない。
  if (spaceDelimited && current !== undefined && typeof current !== 'string') {
    return policyError();
  }
  const modified = applyModifiers(toPolicyValue(parameter, current), policy);
  // 不在のパラメータは検査を飛ばし、`essential` だけが必須性を判定する。
  const result = modified === undefined ? undefined : applyChecks(modified, policy);
  if (result === undefined) {
    return policy.essential === true ? policyError() : undefined;
  }
  if (!spaceDelimited) {
    return result;
  }
  // policy が作った値も、文字列の配列でなければ `scope` にできない。
  return Array.isArray(result) && result.every((item) => typeof item === 'string')
    ? result.join(' ')
    : policyError();
}
