/**
 * DCQL 要件 1 件 × クレデンシャル 1 件の評価（`dcql.ts` の `evaluateDcql` / `findMatchingCredentialIndexes` が使う）。
 *
 * 一致した識別子を返し、`matchedClaims` は要件（と採った `claim_sets` の組）ごとに一度だけ作る。
 */

import type { WorkBudget } from '../../primitives/work-budget.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import { chargeDcqlWork } from './budget.js';
import type {
  DcqlClaim,
  DcqlClaimPathElement,
  DcqlCredential,
  DcqlMeta,
  DcqlTrustedAuthority,
  QueryableCredential,
} from './dcql.js';
import { hasUnsupportedMetaMember } from './dcql-parse.js';

/**
 * Claims Path Pointer（OID4VP §7）でクレーム object を辿り、選ばれた値の一覧を返す。
 *
 * 文字列はオブジェクトのキー、非負整数は配列の添字、`null` は配列の全要素を選ぶ。選択中の要素が
 * 想定の型（文字列ならオブジェクト、整数・`null` なら配列）でなければ辿れない。キー・添字が無い要素は
 * 選択から外し、選択が空になれば辿れない。いずれも `undefined`（= 存在しない）を返す。
 * キー・添字は own だけを読む。仕事量は path の 1 要素と、`null` で展開した配列の要素ごとに計上する。
 */
function resolvePath(
  claims: Readonly<Record<string, unknown>>,
  path: readonly unknown[],
  budget: WorkBudget,
): readonly unknown[] | undefined {
  chargeDcqlWork(budget, 1 + path.length);
  let selected: readonly unknown[] = [claims];
  for (const element of path) {
    const next: unknown[] = [];
    for (const current of selected) {
      if (typeof element === 'string') {
        if (typeof current !== 'object' || current === null || Array.isArray(current)) {
          return undefined;
        }
        if (Object.hasOwn(current, element)) {
          next.push((current as Record<string, unknown>)[element]);
        }
      } else if (typeof element === 'number' || element === null) {
        if (!Array.isArray(current)) {
          return undefined;
        }
        if (element === null) {
          // 配列の全要素。展開した要素数ぶんを走査の前に計上する。
          chargeDcqlWork(budget, current.length);
          for (let index = 0; index < current.length; index += 1) {
            if (Object.hasOwn(current, index)) {
              next.push(current[index]);
            }
          }
        } else if (Object.hasOwn(current, element)) {
          next.push(current[element]);
        }
      } else {
        // 文字列・整数・null 以外は評価できない（パースを経ない手組みのクエリ）。
        return undefined;
      }
    }
    if (next.length === 0) {
      return undefined;
    }
    selected = next;
  }
  return selected;
}

/**
 * VC の `type` が `type_values` の内側配列のいずれか 1 つを包含するか。
 *
 * OID4VP 1.0 の `jwt_vc_json` / `jwt_vc_json-ld` 向けメタ。内側配列は AND（全要素を含むこと）、
 * 外側は OR（いずれか 1 つを満たせばよい）。`type` を own 限定で読めない・配列でないクレデンシャルは
 * 一致させない（fail-closed。SD-JWT VC のように `type` を持たない形式はここで落ちる）。
 */
function matchesTypeValues(
  typeValues: readonly (readonly string[])[],
  claims: Readonly<Record<string, unknown>>,
  budget: WorkBudget,
): boolean {
  const credentialTypes = ownProperty<unknown>(claims, 'type');
  if (!Array.isArray(credentialTypes)) {
    return false;
  }
  for (const required of typeValues) {
    chargeDcqlWork(budget, required.length + credentialTypes.length);
    if (required.every((type) => credentialTypes.includes(type))) {
      return true;
    }
  }
  return false;
}

/** 値が `values` のいずれかに一致するか（プリミティブの厳密一致）。走査の前に要素数ぶんを計上する。 */
function valueMatches(value: unknown, values: readonly unknown[], budget: WorkBudget): boolean {
  chargeDcqlWork(budget, values.length);
  return values.some((candidate) => candidate === value);
}

/**
 * クレーム条件 1 件が保持 VC に対して満たされるか。
 *
 * path で選ばれた値がすべて `values` のいずれかに一致する必要がある（`null` で複数選ばれるとき、
 * 一致しない要素が 1 つでもあれば満たさない）。`values` が無ければ、選ばれた値が存在すれば足りる。
 */
function claimSatisfied(
  claim: unknown,
  claimsObject: Readonly<Record<string, unknown>>,
  budget: WorkBudget,
): boolean {
  if (typeof claim !== 'object' || claim === null) {
    return false;
  }
  const path = ownProperty<unknown>(claim, 'path');
  if (!Array.isArray(path)) {
    return false;
  }
  const selected = resolvePath(claimsObject, path, budget);
  if (selected === undefined) {
    return false;
  }
  const values = ownProperty<unknown>(claim, 'values');
  if (values === undefined) {
    return true;
  }
  return Array.isArray(values) && selected.every((value) => valueMatches(value, values, budget));
}

/**
 * `claim_sets` を先頭から順に調べ、含まれる全クレームを満たす最初の組の番号を返す（OID4VP §6.4.1）。
 *
 * クレームの評価結果は 1 回の呼び出しの中で使い回す（同じクレームが複数の組に現れても評価は 1 回）。
 * 組の展開はしないので、仕事量は「組の件数 × 各組の長さ」と「クレーム数」に比例する。どの組も満たさなければ
 * `undefined`。手組みのクエリで、`id` を持たない・重複する・存在しない `id`、空の組、穴あきの組は、
 * その組を満たせないものとして飛ばす（fail-closed）。
 */
function firstSatisfiedClaimSet(
  claims: readonly unknown[],
  claimSets: unknown,
  claimsObject: Readonly<Record<string, unknown>>,
  budget: WorkBudget,
): number | undefined {
  if (!Array.isArray(claimSets)) {
    return undefined;
  }
  chargeDcqlWork(budget, claims.length);
  // `id` → `claims` の添字。重複する `id` は曖昧なので参照できないものにする（-1）。
  const indexById = new Map<string, number>();
  for (let index = 0; index < claims.length; index += 1) {
    const id = Object.hasOwn(claims, index)
      ? ownProperty<unknown>(claims[index] as object, 'id')
      : undefined;
    if (typeof id === 'string') {
      indexById.set(id, indexById.has(id) ? -1 : index);
    }
  }
  const results = new Map<number, boolean>();
  const satisfied = (id: unknown): boolean => {
    const index = typeof id === 'string' ? indexById.get(id) : undefined;
    if (index === undefined || index < 0) {
      return false;
    }
    let result = results.get(index);
    if (result === undefined) {
      result = claimSatisfied(claims[index], claimsObject, budget);
      results.set(index, result);
    }
    return result;
  };
  for (let setIndex = 0; setIndex < claimSets.length; setIndex += 1) {
    const set: unknown = Object.hasOwn(claimSets, setIndex) ? claimSets[setIndex] : undefined;
    if (!Array.isArray(set) || set.length === 0) {
      continue;
    }
    chargeDcqlWork(budget, set.length);
    let all = true;
    for (let position = 0; position < set.length && all; position += 1) {
      all = Object.hasOwn(set, position) && satisfied(set[position]);
    }
    if (all) {
      return setIndex;
    }
  }
  return undefined;
}

/**
 * 保持 VC の AKI がいずれかの `aki` 要素の値のいずれかと一致するか（`trusted_authorities` は OR）。
 *
 * 比較は base64url 文字列の完全一致（大文字小文字を区別）。**`aki` 以外の type・形の崩れた要素は一致させない**
 * （パースを経ない手組みのクエリでも、評価できない条件を黙って無視せず fail-closed。`aki` だけの
 * `trusted_authorities` を要求した要件が、評価不能な要素のために素通りしない）。`authorityKeyIds` が
 * 未指定・空の VC は一致しない。比較回数（VC の AKI 数 × 値の数）を予算に計上する。
 */
function matchesTrustedAuthorities(
  authorities: unknown,
  credential: QueryableCredential,
  budget: WorkBudget,
): boolean {
  const authorityKeyIds = ownProperty<unknown>(credential, 'authorityKeyIds');
  if (
    !Array.isArray(authorityKeyIds) ||
    authorityKeyIds.length === 0 ||
    !Array.isArray(authorities)
  ) {
    return false;
  }
  chargeDcqlWork(budget, authorities.length);
  for (const authority of authorities as readonly DcqlTrustedAuthority[]) {
    if (typeof authority !== 'object' || authority === null) {
      continue;
    }
    const values = ownProperty<unknown>(authority, 'values');
    if (ownProperty<unknown>(authority, 'type') !== 'aki' || !Array.isArray(values)) {
      continue;
    }
    chargeDcqlWork(budget, authorityKeyIds.length * values.length);
    if (values.some((value) => authorityKeyIds.includes(value))) {
      return true;
    }
  }
  return false;
}

/**
 * 1 要件 × 1 クレデンシャルの一致（識別子と採った `claim_sets` の番号だけ）。`matchedClaims` は要件・組ごとに 1 つ共有するため持たない。
 */
export interface RequirementHit {
  readonly credentialId: string;
  readonly queryId: string;
  /** 採った `claim_sets` の番号。要件が `claim_sets` を持たなければ無い。 */
  readonly claimSetIndex?: number;
}

/**
 * 単一 DCQL 要件に対し単一クレデンシャルがマッチするか評価する。
 *
 * **評価に使うメンバはすべて own 限定で読む**（`own-property.ts` の規約）。任意メンバ
 * （`meta` / `vct_values` / `claims` / `claim.values` / `credential.vct`）は「条件なし」が own
 * プロパティの**不在**で表されるので、鎖読みだと制約を持たない要件が継承値を条件に使う
 * （fail-open。回帰テスト `dcql-evaluate.proto-pollution.test.ts` 参照）。必須メンバ
 * （`format` / `id` / `credential.claims` / `claim.path`）も同じで、型が要求していても実体は
 * 外部由来の JSON（DCQL クエリは RP が組む）である。とくに `format` は両側を突き合わせるため、
 * **双方が own に持たなければ同じ継承値どうしが一致して検査が素通りする**。読めない必須メンバは
 * 「マッチしない」に倒す（fail-closed）。
 *
 * **要件側の `format` は読み直さず `evaluateDcql` が読んだ値を受け取る。** own の
 * アクセサプロパティは呼ばれるたびに別の値を返せるので、対応 format の検査（`SUPPORTED_FORMATS`）に
 * 通した値と突き合わせに使う値が同じ読み取りから来ていないと、「ゲートには対応 format を、
 * 比較には別の値を」返す要件を作れてしまう。own 限定・**1 回読み**で揃える。
 *
 * @param requiredFormat `evaluateDcql` が own 限定で読み、対応 format と確認済みの要件 format。
 */
export function evaluateCredentialRequirement(
  requirement: DcqlCredential,
  credential: QueryableCredential,
  requiredFormat: string,
  budget: WorkBudget,
): RequirementHit | undefined {
  // 要件 1 件 × VC 1 件の突き合わせは、format 不一致で即終了する場合も固定費 1 を計上する。
  chargeDcqlWork(budget, 1);
  if (requiredFormat !== ownProperty(credential, 'format')) {
    return undefined;
  }

  const meta = ownProperty<DcqlMeta>(requirement, 'meta') ?? {};
  // 評価できない制約（`type_values` 等）を無視すると無関係な VC が通る。パースを経ない手組みの
  // クエリでも fail-closed でマッチさせない。
  if (hasUnsupportedMetaMember(meta)) {
    return undefined;
  }
  // `vct_values` が指定されていれば（空配列でも）vct の一致を必須とする。空配列は「制約なし」ではない。
  const vctValues = ownProperty<readonly string[]>(meta, 'vct_values');
  const vct = ownProperty<string>(credential, 'vct');
  if (vctValues !== undefined) {
    chargeDcqlWork(budget, vctValues.length);
    if (vct === undefined || !vctValues.includes(vct)) {
      return undefined;
    }
  }

  const claimsObject = ownProperty<Readonly<Record<string, unknown>>>(credential, 'claims');
  const credentialId = ownProperty<string>(credential, 'id');
  const queryId = ownProperty<string>(requirement, 'id');
  if (claimsObject === undefined || credentialId === undefined || queryId === undefined) {
    return undefined;
  }

  // `type_values` が指定されていれば（空配列でも）`type` の包含を必須とする。
  const typeValues = ownProperty<readonly (readonly string[])[]>(meta, 'type_values');
  if (typeValues !== undefined && !matchesTypeValues(typeValues, claimsObject, budget)) {
    return undefined;
  }
  // `trusted_authorities` は追加の絞り込み条件（AND）。指定されていれば（空配列でも）一致を必須とする。
  const trustedAuthorities = ownProperty<unknown>(requirement, 'trusted_authorities');
  if (
    trustedAuthorities !== undefined &&
    !matchesTrustedAuthorities(trustedAuthorities, credential, budget)
  ) {
    return undefined;
  }
  const claims = ownProperty<readonly unknown[]>(requirement, 'claims') ?? [];
  if (!Array.isArray(claims)) {
    return undefined;
  }
  // `claim_sets` があれば先頭の満たせる組を採り（OID4VP §6.4.1）、無ければ `claims` 全件の AND。
  const claimSets = ownProperty<unknown>(requirement, 'claim_sets');
  if (claimSets !== undefined) {
    const claimSetIndex = firstSatisfiedClaimSet(claims, claimSets, claimsObject, budget);
    return claimSetIndex === undefined ? undefined : { credentialId, queryId, claimSetIndex };
  }
  for (const claim of claims) {
    if (!claimSatisfied(claim, claimsObject, budget)) {
      return undefined;
    }
  }

  return { credentialId, queryId };
}

/** 一致した要件のクレーム path（`CredentialMatch.matchedClaims` / `matchedClaimPaths`）。変更不能。 */
export interface MatchedClaims {
  /** `a.b.c` 形式に連結した path。整数は 10 進数、`null`（配列の全要素）は `*`。 */
  readonly joined: readonly string[];
  /** 整数・`null` の要素を型のまま保った path（`joined` と同じ順序）。 */
  readonly paths: readonly (readonly DcqlClaimPathElement[])[];
}

/**
 * 一致した要件のクレーム path を返す。`claim_sets` を持つ要件では、採った組（`claimSetIndex`）に含まれる
 * クレームだけを組の順に並べる（採られなかったクレームは含めない）。持たない要件は `claims` 全件。
 *
 * 一致した要件はそのクレームをすべて満たしているので、一覧は要件と組だけで決まりクレデンシャルに依存しない。
 * 一致のたびに連結文字列を確保しない（保有数 H に比例して増えない）よう、要件・組ごとに 1 度だけ作って
 * その全一致で共有する（変更不能）。
 *
 * `claim_sets` の各 `id` を `claims` から `find` で引くため、組の長さ × `claims` の件数（比較の上限）を予算に計上する。
 */
export function matchedClaimPaths(
  requirement: DcqlCredential,
  budget: WorkBudget,
  claimSetIndex?: number,
): MatchedClaims {
  const claims = ownProperty<readonly DcqlClaim[]>(requirement, 'claims') ?? [];
  let adopted: readonly DcqlClaim[] = claims;
  if (claimSetIndex !== undefined) {
    const set = (ownProperty<readonly (readonly string[])[]>(requirement, 'claim_sets') ?? [])[
      claimSetIndex
    ];
    chargeDcqlWork(budget, (set ?? []).length * claims.length);
    const seen = new Set<string>();
    adopted = (set ?? []).flatMap((id) => {
      const claim = claims.find((candidate) => ownProperty<string>(candidate, 'id') === id);
      if (claim === undefined || seen.has(id)) {
        return [];
      }
      seen.add(id);
      return [claim];
    });
  }
  const paths = adopted.map((claim) =>
    Object.freeze([...(ownProperty<readonly DcqlClaimPathElement[]>(claim, 'path') ?? [])]),
  );
  const joined = paths.map((path) =>
    path.map((element) => (element === null ? '*' : String(element))).join('.'),
  );
  return { joined: Object.freeze(joined), paths: Object.freeze(paths) };
}
