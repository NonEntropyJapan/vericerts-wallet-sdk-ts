/**
 * 要件配列が穴あき（sparse）のとき、`Array.prototype` に汚染された値を要件として評価しない。
 *
 * `evaluateDcql` / `findMatchingCredentialIndexes` は要件配列を添字で読むため、own チェックが無いと
 * 穴の添字が `Array.prototype[index]` に解決され、汚染値が要件として評価される。
 * `parseDcqlQuery` 経由の JSON では穴あき配列は作れない（影響は SDK を直接呼ぶ側だけ）。
 *
 * 汚染は `afterEach` で必ず戻す（失敗したテストが他のテストへ漏らさない）。
 */

import { afterEach, describe, expect, it } from 'bun:test';
import { ErrorCodes } from '../../../errors.js';
import {
  type DcqlQuery,
  evaluateDcql,
  findMatchingCredentialIndexes,
  type QueryableCredential,
} from '../../dcql/dcql.js';

const CREDENTIAL: QueryableCredential = {
  id: 'cred-1',
  format: 'jwt_vc_json',
  claims: { credentialSubject: { name: 'Alice' } },
};

/** 添字 0 が穴の要件配列（`[ , ]`）。 */
function sparseQuery(): DcqlQuery {
  // biome-ignore lint/suspicious/noSparseArray: 穴あき配列そのものが検証対象。
  return { credentials: [,] } as unknown as DcqlQuery;
}

const PARSE_FAILED = ErrorCodes.OID4VP_REQUEST_PARSE_FAILED;

afterEach(() => {
  // テストが載せた汚染（添字 0 / 1）を必ず戻す。残すと同じプロセスの後続テストが壊れる。
  for (const index of [0, 1]) {
    // biome-ignore lint/suspicious/noExplicitAny: テスト用の汚染の後始末。
    delete (Array.prototype as any)[index];
  }
});

describe('穴あきの要件配列は Array.prototype の汚染値を要件にしない', () => {
  it('evaluateDcql: 穴の要素を 8030 で拒否する', () => {
    // biome-ignore lint/suspicious/noExplicitAny: テスト用の汚染。
    (Array.prototype as any)[0] = { id: 'x', format: 'jwt_vc_json' };
    expect(() => evaluateDcql(sparseQuery(), [CREDENTIAL])).toThrow(
      expect.objectContaining({ code: PARSE_FAILED }),
    );
  });

  it('findMatchingCredentialIndexes: 穴の要素を 8030 で拒否する', () => {
    // biome-ignore lint/suspicious/noExplicitAny: テスト用の汚染。
    (Array.prototype as any)[0] = { id: 'x', format: 'jwt_vc_json' };
    expect(() => findMatchingCredentialIndexes(sparseQuery(), [CREDENTIAL])).toThrow(
      expect.objectContaining({ code: PARSE_FAILED }),
    );
  });

  it('汚染が無くても穴の要素は 8030（undefined を要件扱いにしない）', () => {
    expect(() => evaluateDcql(sparseQuery(), [CREDENTIAL])).toThrow(
      expect.objectContaining({ code: PARSE_FAILED }),
    );
  });

  it('穴のない要件配列は従来どおり評価できる（汚染があっても own の要素だけを使う）', () => {
    // biome-ignore lint/suspicious/noExplicitAny: テスト用の汚染。
    (Array.prototype as any)[1] = { id: 'x', format: 'jwt_vc_json' };
    const query: DcqlQuery = { credentials: [{ id: 'q1', format: 'jwt_vc_json' }] };
    expect(findMatchingCredentialIndexes(query, [CREDENTIAL])).toEqual([0]);
    expect(evaluateDcql(query, [CREDENTIAL]).map((m) => m.queryId)).toEqual(['q1']);
  });
});
