/**
 * DCQL の提示計画（OID4VP §6.4.2）: 候補を返し（`planDcqlPresentation`）、選択を検証して既定を補う
 * （`resolveDcqlSelection`）。
 *
 * 既存の `evaluateDcql` / `findMatchingCredentialIndexes` は**要件ごと**の一致を返す純粋関数で、
 * `credential_sets`（どの Credential Query の組み合わせを提示するか）は扱わない。本モジュールがその上に
 * 次の 2 段を足す。既存 API の戻り値・シグネチャは変えない。
 *
 * 1. `planDcqlPresentation(query, credentials)`: Credential Query ごとの候補（`multiple: true` は一致した全件）、
 *    必須の Credential Set ごとの「満たせる選択肢」（Verifier の優先順のまま）、任意（`required: false`）の
 *    Credential Set を返す。必須集合を満たせなければ `satisfiable: false`（拒否ではなく「マッチしない」）。
 * 2. `resolveDcqlSelection(plan, choice?)`: 呼び出し側の選択（`DcqlSelection`）を計画に照らして検証し、選択が
 *    無い部分を既定で補って、提示する (Credential Query, 保持クレデンシャル) の組を返す。
 *
 * **選択が無いときの既定**（選ぶ画面の無い呼び出し側も、同意画面で未選択のときも同じ）:
 * 必須集合は先頭の満たせる選択肢、各 Credential Query は先頭の候補 1 件（`multiple: true` でも 1 件だけ）、
 * 任意集合は含めない。選択が無いことを理由に拒否はしない。範囲外の選択だけが `8035` になる。
 *
 * `claim_sets` は候補ごとに SDK が先頭の満たせる組を採る（OID4VP §6.4.1）。採った組の番号は候補の
 * `claimSetIndex` に載せて示すだけで、選択の対象にはしない。
 *
 * 評価は仕事量予算（`budget.ts`）に従い、組み合わせは展開しない（Credential Query の候補は 1 回の評価で
 * 使い回し、選択肢ごとに全件の存在だけを確かめる）。
 *
 * セキュリティ上の注意: 例外メッセージ・`context` にクレーム値・VC 本文・`id` を含めない。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import type { WorkBudget } from '../../primitives/work-budget.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import { chargeDcqlWork, createDcqlWorkBudget } from './budget.js';
import { parseCredentialSets } from './credential-sets.js';
import {
  type DcqlClaimPathElement,
  type DcqlCredential,
  type DcqlCredentialSet,
  type DcqlQuery,
  gateRequirements,
  type QueryableCredential,
} from './dcql.js';
import { rejectTooManyDcqlMatches } from './limits.js';
import {
  evaluateCredentialRequirement,
  type MatchedClaims,
  matchedClaimPaths,
} from './requirement.js';

/** Credential Query 1 件に対する保持クレデンシャル 1 件の候補。 */
export interface DcqlCandidate {
  /** `planDcqlPresentation` に渡した `credentials` 配列での添字。選択（`DcqlSelection`）はこの値で指す。 */
  readonly credentialIndex: number;
  /** 候補クレデンシャルの ID（`QueryableCredential.id`）。空・重複し得るので識別には `credentialIndex` を使う。 */
  readonly credentialId: string;
  /** 採った組（`claim_sets` があれば）または `claims` 全件の path（`a.b.c` 形式。整数は 10 進数、`null` は `*`）。 */
  readonly matchedClaims: readonly string[];
  /** `matchedClaims` と同じ順序の path（整数・`null` の要素を型のまま保つ）。 */
  readonly matchedClaimPaths: readonly (readonly DcqlClaimPathElement[])[];
  /** 採った `claim_sets` の番号（0 起点）。示すだけで、選択の対象ではない。要件が `claim_sets` を持たなければ無い。 */
  readonly claimSetIndex?: number;
}

/** Credential Query 1 件分の計画。 */
export interface DcqlQueryPlan {
  /** Credential Query の `id`（`vp_token` のキーになる）。 */
  readonly queryId: string;
  /** `multiple: true` か。`true` は複数の保持クレデンシャルを提示でき、`vp_token` のキーは配列になる。 */
  readonly multiple: boolean;
  /** 一致した保持クレデンシャルの全件（保持順）。`multiple: false` でも、提示するのはこのうち 1 件。 */
  readonly candidates: readonly DcqlCandidate[];
}

/** Credential Set の選択肢 1 件（Verifier が優先順に並べた `options` のうち、満たせるもの）。 */
export interface DcqlOptionPlan {
  /** `options` での位置（0 起点。Verifier の優先順）。選択（`DcqlSelection`）はこの値で指す。 */
  readonly optionIndex: number;
  /** この選択肢で提示する Credential Query の `id`（すべて満たされる必要がある）。 */
  readonly queryIds: readonly string[];
}

/** Credential Set 1 件分の計画。 */
export interface DcqlSetPlan {
  /**
   * `credential_sets` での位置（0 起点）。`credential_sets` が無いクエリでは、すべての Credential Query を
   * 必須とする 1 件の暗黙の集合（`setIndex: 0`、選択肢 1 つ）を表す。
   */
  readonly setIndex: number;
  /** 必須か。`false` の集合は自動では含めず、含めるかは呼び出し側（同意画面）が決める。 */
  readonly required: boolean;
  /** Verifier が付けた目的（表示用。評価には使わない）。 */
  readonly purpose?: unknown;
  /**
   * 満たせる選択肢（Verifier の優先順のまま。満たせないものは除く）。必須集合で空なら、計画全体が
   * `satisfiable: false` になる。任意集合で空なら、その集合は `optionalSets` に載せない。
   */
  readonly options: readonly DcqlOptionPlan[];
}

/** `planDcqlPresentation` の戻り値。 */
export interface DcqlPresentationPlan {
  /** Credential Query ごとの候補（クエリの順）。候補が無い Query も載る。 */
  readonly queries: readonly DcqlQueryPlan[];
  /** 必須の Credential Set（集合の順）。 */
  readonly requiredSets: readonly DcqlSetPlan[];
  /** 満たせる選択肢を持つ任意（`required: false`）の Credential Set（集合の順）。 */
  readonly optionalSets: readonly DcqlSetPlan[];
  /** すべての必須集合が、満たせる選択肢を 1 つ以上持つか。`false` なら全体として「マッチしない」。 */
  readonly satisfiable: boolean;
}

/** 選択する Credential Set の選択肢。 */
export interface DcqlSetSelection {
  /** `DcqlSetPlan.setIndex`。 */
  readonly setIndex: number;
  /** `DcqlOptionPlan.optionIndex`（その集合の満たせる選択肢のうちから）。 */
  readonly optionIndex: number;
}

/** Credential Query ごとに提示する保持クレデンシャルの選択。 */
export interface DcqlCredentialSelection {
  /** `DcqlQueryPlan.queryId`（採った選択肢に含まれる Query）。 */
  readonly queryId: string;
  /**
   * 提示する保持クレデンシャルの `DcqlCandidate.credentialIndex`（その Query の候補のうちから）。
   * 1 件以上で、`multiple: false` の Query は 1 件だけ。重複は不可。
   */
  readonly credentialIndexes: readonly number[];
}

/**
 * 呼び出し側（同意画面）の選択。すべて省略可能で、省略した部分は既定で補う（`resolveDcqlSelection`）。
 *
 * 要求の取り直しのたびに検証し直される。承認後に要求が差し替わって範囲外になった選択は、署名の前に
 * `8035`（`selection_out_of_range`）で拒否される。
 */
export interface DcqlSelection {
  /**
   * 選ぶ Credential Set の選択肢。必須集合は省略すると先頭の満たせる選択肢。**任意集合は載せたものだけ**を
   * 含める（載せなければ含めない）。
   */
  readonly sets?: readonly DcqlSetSelection[];
  /** Credential Query ごとの保持クレデンシャル。省略した Query は先頭の候補 1 件。 */
  readonly credentials?: readonly DcqlCredentialSelection[];
}

/** 提示する Credential Query 1 件と、その保持クレデンシャル。 */
export interface DcqlPresentationChoice {
  /** Credential Query の `id`。 */
  readonly queryId: string;
  /** `multiple: true` か（`vp_token` のキーを配列にするか）。 */
  readonly multiple: boolean;
  /** 提示する保持クレデンシャルの `credentialIndex`（1 件以上。`multiple: false` は 1 件）。 */
  readonly credentialIndexes: readonly number[];
}

/** `resolveDcqlSelection` の戻り値。 */
export interface DcqlResolvedSelection {
  /** 提示する Credential Query と保持クレデンシャル（クエリの順）。 */
  readonly presentations: readonly DcqlPresentationChoice[];
}

/**
 * 提示計画の失敗（8035）。理由は固定識別子のみ。選び方・計画が原因で、同じ入力で再試行しても通らないので
 * `retriable: false`。
 */
function planFailure(reason: string): VericertsError {
  return new VericertsError(ErrorCodes.PRESENTATION_SUBMIT_FAILED, {
    context: { reason },
    retriable: false,
  });
}

/** 手組みのクエリの不正（8030）。`parseDcqlQuery` と同じ失敗面。 */
function queryFailure(): VericertsError {
  return new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
}

/** 要件 1 件ぶんの候補を、保持クレデンシャル全件に対して評価して集める。 */
function collectCandidates(
  requirement: DcqlCredential,
  format: string,
  credentials: readonly QueryableCredential[],
  budget: WorkBudget,
  counted: { total: number },
): DcqlCandidate[] {
  const candidates: DcqlCandidate[] = [];
  // 採った組（`claim_sets` なしは `undefined`）ごとに path を 1 度だけ作って共有する。
  const claimsBySet = new Map<number | undefined, MatchedClaims>();
  credentials.forEach((credential, credentialIndex) => {
    const hit = evaluateCredentialRequirement(requirement, credential, format, budget);
    if (hit === undefined) {
      return;
    }
    rejectTooManyDcqlMatches(counted.total);
    counted.total += 1;
    let claims = claimsBySet.get(hit.claimSetIndex);
    if (claims === undefined) {
      claims = matchedClaimPaths(requirement, budget, hit.claimSetIndex);
      claimsBySet.set(hit.claimSetIndex, claims);
    }
    candidates.push({
      credentialIndex,
      credentialId: hit.credentialId,
      matchedClaims: claims.joined,
      matchedClaimPaths: claims.paths,
      ...(hit.claimSetIndex !== undefined ? { claimSetIndex: hit.claimSetIndex } : {}),
    });
  });
  return candidates;
}

/** Credential Set 1 件の、満たせる選択肢（優先順のまま）。 */
function satisfiableOptions(
  set: DcqlCredentialSet,
  hasCandidates: ReadonlyMap<string, boolean>,
  budget: WorkBudget,
): DcqlOptionPlan[] {
  const options: DcqlOptionPlan[] = [];
  set.options.forEach((queryIds, optionIndex) => {
    chargeDcqlWork(budget, 1 + queryIds.length);
    if (queryIds.every((queryId) => hasCandidates.get(queryId) === true)) {
      options.push({ optionIndex, queryIds });
    }
  });
  return options;
}

/**
 * DCQL クエリに対する提示計画（候補・満たせる選択肢・任意集合）を返す。
 *
 * `credentials` の添字が `DcqlCandidate.credentialIndex` になる。選択（`DcqlSelection`）はこの添字で指すので、
 * 計画を作った配列と、のちに提示へ渡す配列は同じ順序でなければならない。
 *
 * @param query パース済みの DCQL クエリ（`parseDcqlQuery`）。
 * @param credentials 正規化済み保持クレデンシャル。
 * @param budget 仕事量予算。複数回の評価で共有するときだけ渡す（省略時は新しい予算）。
 * @returns 提示計画。必須集合を満たせなければ `satisfiable: false`（例外ではない）。
 * @throws query が不正（オブジェクトでない・要件配列が不正・手組みの `credential_sets` の不正・
 *   要件に `id` が無い）・上限超過のとき（VericertsError、code `8030`）。要求 format が未対応のとき（`8050`）。
 *   仕事量予算を超えるとき（`8030`、`reason: 'dcql_work_budget_exceeded'`）。
 */
export function planDcqlPresentation(
  query: DcqlQuery,
  credentials: readonly QueryableCredential[],
  budget: WorkBudget = createDcqlWorkBudget(),
): DcqlPresentationPlan {
  const gated = gateRequirements(query);
  const counted = { total: 0 };
  const queries: DcqlQueryPlan[] = gated.map(({ requirement, format }) => {
    const queryId = ownProperty<unknown>(requirement, 'id');
    if (typeof queryId !== 'string') {
      throw queryFailure();
    }
    return {
      queryId,
      multiple: ownProperty<unknown>(requirement, 'multiple') === true,
      candidates: collectCandidates(requirement, format, credentials, budget, counted),
    };
  });
  const hasCandidates = new Map(queries.map((q) => [q.queryId, q.candidates.length > 0]));

  // `credential_sets` が無ければすべての Credential Query が必須（暗黙の 1 集合・選択肢 1 つ）。
  const rawSets = ownProperty<unknown>(query, 'credential_sets');
  const sets: readonly DcqlCredentialSet[] =
    rawSets === undefined
      ? [{ options: [queries.map((q) => q.queryId)], required: true }]
      : parseCredentialSets(rawSets, new Set(hasCandidates.keys()));

  const requiredSets: DcqlSetPlan[] = [];
  const optionalSets: DcqlSetPlan[] = [];
  sets.forEach((set, setIndex) => {
    const options = satisfiableOptions(set, hasCandidates, budget);
    const required = ownProperty<boolean>(set, 'required') !== false;
    const purpose = ownProperty<unknown>(set, 'purpose');
    const plan: DcqlSetPlan = {
      setIndex,
      required,
      ...(purpose !== undefined ? { purpose } : {}),
      options,
    };
    if (required) {
      requiredSets.push(plan);
    } else if (options.length > 0) {
      optionalSets.push(plan);
    }
  });
  return {
    queries,
    requiredSets,
    optionalSets,
    satisfiable: requiredSets.every((set) => set.options.length > 0),
  };
}

/**
 * 提示に使い得る Credential Query の `id`（必須・任意の集合の、満たせる選択肢に含まれるもの）。
 *
 * 必須集合を満たせなければ空。`matchCredentialsAgainstRequest` と `selectMatchingCredentials` が
 * 同じ基準で候補を絞るための共有点。
 */
export function usableQueryIds(plan: DcqlPresentationPlan): ReadonlySet<string> {
  const usable = new Set<string>();
  if (!plan.satisfiable) {
    return usable;
  }
  for (const set of [...plan.requiredSets, ...plan.optionalSets]) {
    for (const option of set.options) {
      for (const queryId of option.queryIds) {
        usable.add(queryId);
      }
    }
  }
  return usable;
}

/**
 * 提示計画のうち、提示に使い得る保持クレデンシャルの添字（昇順・重複なし）。
 *
 * 必須集合を満たせなければ空。満たせるなら、{@link usableQueryIds} の Credential Query の候補。
 */
export function usableCandidateIndexes(plan: DcqlPresentationPlan): number[] {
  const usable = usableQueryIds(plan);
  const indexes = new Set<number>();
  for (const query of plan.queries) {
    if (usable.has(query.queryId)) {
      for (const candidate of query.candidates) {
        indexes.add(candidate.credentialIndex);
      }
    }
  }
  return [...indexes].sort((a, b) => a - b);
}

/** 選択の要素が非負の安全な整数か。 */
function isIndex(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

/**
 * 配列を添字で読む（穴・配列でない値は `invalid_selection`）。`length` は 1 回だけ読む。
 *
 * 選択は呼び出し側（同意画面）の入力で、アクセサ・穴・`Array.prototype` の汚染を持ち得る。
 */
function readList(value: unknown): readonly unknown[] {
  if (!Array.isArray(value)) {
    throw planFailure('invalid_selection');
  }
  const length = value.length;
  const items: unknown[] = [];
  for (let index = 0; index < length; index += 1) {
    if (!Object.hasOwn(value, index)) {
      throw planFailure('invalid_selection');
    }
    items.push(value[index]);
  }
  return items;
}

/** 選択の 1 要素をオブジェクトとして読む（そうでなければ `invalid_selection`）。 */
function asRecord(value: unknown): object {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw planFailure('invalid_selection');
  }
  return value;
}

/** Credential Set の選択を検証し、採る選択肢（集合 → 選択肢）を決める。 */
function chooseOptions(
  plan: DcqlPresentationPlan,
  rawSets: readonly unknown[],
): Map<number, DcqlOptionPlan> {
  const chosen = new Map<number, DcqlOptionPlan>();
  // 必須集合の既定は先頭の満たせる選択肢。任意集合は選択に載せたものだけを含める。
  for (const set of plan.requiredSets) {
    chosen.set(set.setIndex, set.options[0] as DcqlOptionPlan);
  }
  const known = new Map<number, DcqlSetPlan>(
    [...plan.requiredSets, ...plan.optionalSets].map((set) => [set.setIndex, set]),
  );
  const seen = new Set<number>();
  for (const raw of rawSets) {
    const entry = asRecord(raw);
    const setIndex = ownProperty<unknown>(entry, 'setIndex');
    const optionIndex = ownProperty<unknown>(entry, 'optionIndex');
    if (!isIndex(setIndex) || !isIndex(optionIndex)) {
      throw planFailure('invalid_selection');
    }
    if (seen.has(setIndex)) {
      throw planFailure('selection_out_of_range');
    }
    seen.add(setIndex);
    const option = known.get(setIndex)?.options.find((o) => o.optionIndex === optionIndex);
    if (option === undefined) {
      throw planFailure('selection_out_of_range');
    }
    chosen.set(setIndex, option);
  }
  return chosen;
}

/**
 * 選択を計画に照らして検証し、選択が無い部分を既定で補って、提示する (Credential Query, 保持クレデンシャル)
 * の組を返す。
 *
 * - Credential Set: 必須集合は選択した選択肢（無ければ先頭の満たせる選択肢）。任意集合は選択に載せたものだけ。
 * - Credential Query: 採った選択肢に含まれる Query だけを提示する（重複は 1 回）。各 Query は選択した保持
 *   クレデンシャル（無ければ先頭の候補 1 件）。`multiple: false` の Query は 1 件だけ。
 *
 * 選択が無いことは拒否の理由にならない。計画に無い・満たせない選択肢、候補に無い保持クレデンシャル、
 * `multiple: false` への複数指定、採っていない Query への指定は範囲外として拒否する。
 *
 * @param plan `planDcqlPresentation` の戻り値（提示の時点で要求を取り直した結果で作ったもの）。
 * @param choice 呼び出し側の選択（省略時はすべて既定）。
 * @throws 計画が `satisfiable: false` のとき（VericertsError、code `8035`、`reason: 'no_matching_credential'`）。
 *   選択の形が不正なとき（`reason: 'invalid_selection'`）、範囲外のとき（`reason: 'selection_out_of_range'`）
 *   （いずれも `8035`）。
 */
export function resolveDcqlSelection(
  plan: DcqlPresentationPlan,
  choice?: DcqlSelection,
): DcqlResolvedSelection {
  if (!plan.satisfiable) {
    throw planFailure('no_matching_credential');
  }
  if (
    choice !== undefined &&
    (typeof choice !== 'object' || choice === null || Array.isArray(choice))
  ) {
    throw planFailure('invalid_selection');
  }
  const rawSets = ownProperty<unknown>(choice ?? {}, 'sets');
  const rawCredentials = ownProperty<unknown>(choice ?? {}, 'credentials');
  const chosen = chooseOptions(plan, rawSets === undefined ? [] : readList(rawSets));

  // 採った選択肢に含まれる Query（重複は 1 回）。
  const included = new Set<string>();
  for (const option of chosen.values()) {
    for (const queryId of option.queryIds) {
      included.add(queryId);
    }
  }
  const byQuery = new Map(plan.queries.map((q) => [q.queryId, q]));

  const selected = new Map<string, readonly number[]>();
  for (const raw of rawCredentials === undefined ? [] : readList(rawCredentials)) {
    const entry = asRecord(raw);
    const queryId = ownProperty<unknown>(entry, 'queryId');
    const indexes = ownProperty<unknown>(entry, 'credentialIndexes');
    if (typeof queryId !== 'string') {
      throw planFailure('invalid_selection');
    }
    const list = readList(indexes);
    if (!list.every(isIndex)) {
      throw planFailure('invalid_selection');
    }
    const queryPlan = byQuery.get(queryId);
    const candidateIndexes = new Set(queryPlan?.candidates.map((c) => c.credentialIndex));
    if (
      queryPlan === undefined ||
      !included.has(queryId) ||
      selected.has(queryId) ||
      list.length === 0 ||
      (!queryPlan.multiple && list.length > 1) ||
      new Set(list).size !== list.length ||
      !list.every((index) => candidateIndexes.has(index))
    ) {
      throw planFailure('selection_out_of_range');
    }
    selected.set(queryId, list);
  }

  const presentations: DcqlPresentationChoice[] = [];
  for (const queryPlan of plan.queries) {
    if (!included.has(queryPlan.queryId)) {
      continue;
    }
    // 満たせる選択肢に含まれる Query は、必ず候補を持つ。先頭の候補 1 件が既定。
    const credentialIndexes = selected.get(queryPlan.queryId) ?? [
      (queryPlan.candidates[0] as DcqlCandidate).credentialIndex,
    ];
    presentations.push({
      queryId: queryPlan.queryId,
      multiple: queryPlan.multiple,
      credentialIndexes,
    });
  }
  return { presentations };
}
