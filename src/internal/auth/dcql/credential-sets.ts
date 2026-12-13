/**
 * DCQL `credential_sets`（OID4VP §6.4.2）の検証と正規化。
 *
 * `parseDcqlQuery`（RP の JSON）と `planDcqlPresentation`（`plan.ts`。呼び出し側が手組みした `DcqlQuery` も
 * 受ける）が**同じ検証**を通すため、1 か所に置く。入力は未検証の値として扱い、形式不正は `8030`
 * （`context.reason: 'invalid_credential_sets' | 'invalid_credential_query_id'`）で拒否する。
 * `context` には値・`id` を載せない。
 *
 * 件数は走査の前に上限で縛り（`limits.ts`）、組み合わせは展開しない。メンバは own 限定・1 回読み、
 * 配列は添字で読み、穴（own でない添字）は不正として拒否する（`Array.prototype` の汚染値を拾わない）。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { isNonEmptyString } from '../../prototype-safety/non-empty-string.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import type { DcqlCredentialSet } from './dcql.js';
import {
  MAX_DCQL_CREDENTIAL_SET_OPTIONS,
  MAX_DCQL_CREDENTIAL_SETS,
  MAX_DCQL_OPTION_LENGTH,
  rejectCountOver,
} from './limits.js';

const INVALID_CREDENTIAL_SETS = { reason: 'invalid_credential_sets' } as const;
const INVALID_CREDENTIAL_QUERY_ID = { reason: 'invalid_credential_query_id' } as const;

function failed(context: { readonly reason: string }): VericertsError {
  return new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED, { context });
}

/**
 * 配列を件数の上限つきで読む。穴・配列でない値は `invalid_credential_sets`。
 *
 * `length` は 1 回だけ読み、上限検査とループで同じ値を使う。
 */
function readArray(value: unknown, max: number): readonly unknown[] {
  if (!Array.isArray(value)) {
    throw failed(INVALID_CREDENTIAL_SETS);
  }
  const length = value.length;
  rejectCountOver(length, max);
  const items: unknown[] = [];
  for (let index = 0; index < length; index += 1) {
    if (!Object.hasOwn(value, index)) {
      throw failed(INVALID_CREDENTIAL_SETS);
    }
    items.push(value[index]);
  }
  return items;
}

/** `purpose`（OID4VP §6.4.2: 文字列・数値・オブジェクト）か。評価には使わず、同意画面の表示用に保持する。 */
function isPurpose(value: unknown): boolean {
  return (
    typeof value === 'string' ||
    typeof value === 'number' ||
    (typeof value === 'object' && value !== null && !Array.isArray(value))
  );
}

/**
 * `credential_sets` を検証して正規化する。
 *
 * 各要素は `options`（非空の「Credential Query の `id` の配列」の非空配列）が必須で、`required`
 * （boolean。既定 `true`）と `purpose`（任意）を持てる。`options` の各 `id` は `queryIds` に存在すること
 * （存在しなければ `invalid_credential_query_id`）。
 *
 * @param raw 検証対象の `credential_sets`。
 * @param queryIds `credentials[*].id` の集合。
 * @returns 正規化した集合（`required` は常に明示）。
 * @throws 形式不正・未知の `id`・上限超過のとき（VericertsError、code `8030`）。
 */
export function parseCredentialSets(
  raw: unknown,
  queryIds: ReadonlySet<string>,
): readonly DcqlCredentialSet[] {
  const sets = readArray(raw, MAX_DCQL_CREDENTIAL_SETS);
  if (sets.length === 0) {
    throw failed(INVALID_CREDENTIAL_SETS);
  }
  return sets.map((set): DcqlCredentialSet => {
    if (typeof set !== 'object' || set === null || Array.isArray(set)) {
      throw failed(INVALID_CREDENTIAL_SETS);
    }
    const options = readArray(
      ownProperty<unknown>(set, 'options'),
      MAX_DCQL_CREDENTIAL_SET_OPTIONS,
    );
    if (options.length === 0) {
      throw failed(INVALID_CREDENTIAL_SETS);
    }
    const required = ownProperty<unknown>(set, 'required');
    if (required !== undefined && typeof required !== 'boolean') {
      throw failed(INVALID_CREDENTIAL_SETS);
    }
    const purpose = ownProperty<unknown>(set, 'purpose');
    if (purpose !== undefined && !isPurpose(purpose)) {
      throw failed(INVALID_CREDENTIAL_SETS);
    }
    return {
      options: options.map((option) => {
        const ids = readArray(option, MAX_DCQL_OPTION_LENGTH);
        if (ids.length === 0 || !ids.every(isNonEmptyString)) {
          throw failed(INVALID_CREDENTIAL_SETS);
        }
        if (!ids.every((id) => queryIds.has(id))) {
          throw failed(INVALID_CREDENTIAL_QUERY_ID);
        }
        return ids as readonly string[];
      }),
      required: required ?? true,
      ...(purpose !== undefined ? { purpose } : {}),
    };
  });
}
