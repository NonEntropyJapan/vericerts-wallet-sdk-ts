/**
 * DCQL の `claim_sets` と、整数・`null` を含む Claims Path Pointer（HAIP §5 / OID4VP §6.4.1・§7）。
 *
 * 検証内容:
 * - 解析: `claims[].id`・`claim_sets` の形式不正は 8030（`invalid_claim_id` / `invalid_claim_sets` /
 *   `invalid_claim_path`）、上限超過は `dcql_too_large`。`context` に値を含めない。
 * - 評価: 先頭から最初に満たせる組を採る。どの組も満たせなければ「マッチしない」（エラーではない）。
 *   採った組のクレームだけが `matchedClaims` / `matchedClaimPaths` に載る（選ばれなかったクレームは開示対象外）。
 * - パス: 整数は配列の添字、`null` は配列の全要素。`values` は選ばれた全要素が一致する必要がある。
 * - 組み合わせ爆発しても停止する（予算超過は 8030）。
 */

import { describe, expect, it } from 'bun:test';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { createDcqlWorkBudget } from '../../dcql/budget.js';
import {
  type DcqlQuery,
  evaluateDcql,
  findMatchingCredentialIndexes,
  parseDcqlQuery,
  type QueryableCredential,
} from '../../dcql/dcql.js';
import {
  MAX_DCQL_CLAIM_SET_LENGTH,
  MAX_DCQL_CLAIM_SETS,
  MAX_DCQL_CLAIMS_PER_CREDENTIAL,
  MAX_DCQL_PATH_LENGTH,
} from '../../dcql/limits.js';

const FORMAT = 'dc+sd-jwt';

function credential(claims: Record<string, unknown>, id = 'cred-1'): QueryableCredential {
  return { id, format: FORMAT, claims };
}

function requirement(extra: Record<string, unknown>): Record<string, unknown> {
  return { credentials: [{ id: 'pid', format: FORMAT, ...extra }] };
}

function parseError(raw: Record<string, unknown>): VericertsError {
  try {
    parseDcqlQuery(raw);
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    return error as VericertsError;
  }
  throw new Error('parseDcqlQuery が拒否しなかった');
}

function expectReason(raw: Record<string, unknown>, reason: string): void {
  const error = parseError(raw);
  expect(error.code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
  expect(error.context).toEqual({ reason });
}

describe('claims[].id と claim_sets の解析', () => {
  it('claim_sets を使う要件を解析できる', () => {
    const query = parseDcqlQuery(
      requirement({
        claims: [
          { id: 'a', path: ['given_name'] },
          { id: 'b', path: ['family_name'] },
          { id: 'c', path: ['address', 'country'] },
        ],
        claim_sets: [['a', 'b'], ['c']],
      }),
    );
    expect(query.credentials[0]?.claim_sets).toEqual([['a', 'b'], ['c']]);
    expect(query.credentials[0]?.claims?.map((claim) => claim.id)).toEqual(['a', 'b', 'c']);
  });

  it('claim_sets を使わないときは id は任意（既存クエリは変わらない）', () => {
    const query = parseDcqlQuery(
      requirement({ claims: [{ path: ['a'] }, { id: 'x', path: ['b'] }] }),
    );
    expect(Object.hasOwn(query.credentials[0] as object, 'claim_sets')).toBe(false);
    expect(Object.hasOwn(query.credentials[0]?.claims?.[0] as object, 'id')).toBe(false);
    expect(query.credentials[0]?.claims?.[1]?.id).toBe('x');
  });

  it.each<[string, unknown]>([
    ['id が空文字列', ''],
    ['id が数値', 1],
    ['id が null', null],
    ['id が配列', ['a']],
  ])('claims[].id の不正（%s）は invalid_claim_id', (_label, id) => {
    expectReason(requirement({ claims: [{ id, path: ['a'] }] }), 'invalid_claim_id');
  });

  it('claims[].id の重複は invalid_claim_id', () => {
    expectReason(
      requirement({
        claims: [
          { id: 'a', path: ['x'] },
          { id: 'a', path: ['y'] },
        ],
      }),
      'invalid_claim_id',
    );
  });

  it('claim_sets を使うのに id を持たないクレームがあれば invalid_claim_id', () => {
    expectReason(
      requirement({ claims: [{ id: 'a', path: ['x'] }, { path: ['y'] }], claim_sets: [['a']] }),
      'invalid_claim_id',
    );
  });

  it('claim_sets が claims に無い id を参照すれば invalid_claim_id', () => {
    expectReason(
      requirement({ claims: [{ id: 'a', path: ['x'] }], claim_sets: [['a'], ['zzz']] }),
      'invalid_claim_id',
    );
  });

  it('claims が無いのに claim_sets があれば invalid_claim_sets', () => {
    expectReason(requirement({ claim_sets: [['a']] }), 'invalid_claim_sets');
  });

  it.each<[string, unknown]>([
    ['配列でない', { 0: ['a'] }],
    ['文字列', 'a'],
    ['空配列', []],
    ['選択肢が配列でない', ['a']],
    ['選択肢が空配列', [[]]],
    ['選択肢に非文字列', [['a', 1]]],
    ['選択肢に空文字列', [['a', '']]],
    ['null', null],
    // biome-ignore lint/suspicious/noSparseArray: 穴あき配列そのものが検証対象。
    ['claim_sets が穴あき配列', [, ['a']]],
    // biome-ignore lint/suspicious/noSparseArray: 穴あき配列そのものが検証対象。
    ['選択肢が穴あき配列', [[, 'a']]],
  ])('claim_sets の形式不正（%s）は invalid_claim_sets', (_label, claimSets) => {
    expectReason(
      requirement({ claims: [{ id: 'a', path: ['x'] }], claim_sets: claimSets }),
      'invalid_claim_sets',
    );
  });

  it.each<[string, unknown]>([
    ['空配列', []],
    ['配列でない', 'a'],
    ['オブジェクト要素', ['a', {}]],
    ['真偽値要素', [true]],
    ['負の整数', ['a', -1]],
    ['小数', ['a', 1.5]],
    ['NaN', ['a', Number.NaN]],
    ['安全でない整数', ['a', 2 ** 53]],
    ['undefined 要素', ['a', undefined]],
    // biome-ignore lint/suspicious/noSparseArray: 穴あき配列そのものが検証対象。
    ['穴あき', ['a', , 'b']],
  ])('クレームパスの不正（%s）は invalid_claim_path', (_label, path) => {
    expectReason(requirement({ claims: [{ path }] }), 'invalid_claim_path');
  });

  it('整数・null・文字列を混ぜたクレームパスを受理する', () => {
    const query = parseDcqlQuery(requirement({ claims: [{ path: ['degrees', null, 0, 'type'] }] }));
    expect(query.credentials[0]?.claims?.[0]?.path).toEqual(['degrees', null, 0, 'type']);
  });

  it('claim_sets の件数が上限を超えると dcql_too_large、ちょうど上限なら受理する', () => {
    const claims = [{ id: 'a', path: ['x'] }];
    const sets = (n: number): string[][] => Array.from({ length: n }, () => ['a']);
    expectReason(
      requirement({ claims, claim_sets: sets(MAX_DCQL_CLAIM_SETS + 1) }),
      'dcql_too_large',
    );
    expect(() =>
      parseDcqlQuery(requirement({ claims, claim_sets: sets(MAX_DCQL_CLAIM_SETS) })),
    ).not.toThrow();
  });

  it('1 つの選択肢の長さが上限を超えると dcql_too_large', () => {
    const claims = Array.from({ length: MAX_DCQL_CLAIMS_PER_CREDENTIAL }, (_, i) => ({
      id: `c${i}`,
      path: ['x'],
    }));
    const tooLong = Array.from({ length: MAX_DCQL_CLAIM_SET_LENGTH + 1 }, () => 'c0');
    expectReason(requirement({ claims, claim_sets: [tooLong] }), 'dcql_too_large');
    const exact = claims.map((claim) => claim.id);
    expect(() => parseDcqlQuery(requirement({ claims, claim_sets: [exact] }))).not.toThrow();
  });

  it('クレームパスの長さが上限を超えると dcql_too_large', () => {
    const path = Array.from({ length: MAX_DCQL_PATH_LENGTH + 1 }, () => null);
    expectReason(requirement({ claims: [{ path }] }), 'dcql_too_large');
  });

  it('例外の context に id・パス・値を含めない', () => {
    const secret = 'secret-claim-id';
    const error = parseError(
      requirement({ claims: [{ id: secret, path: ['a'] }], claim_sets: [[secret], ['missing']] }),
    );
    expect(JSON.stringify(error.context)).not.toContain(secret);
    expect(JSON.stringify(error.context)).not.toContain('missing');
  });
});

describe('claim_sets の評価（OID4VP §6.4.1）', () => {
  const query = (): DcqlQuery =>
    parseDcqlQuery(
      requirement({
        claims: [
          { id: 'given', path: ['given_name'] },
          { id: 'family', path: ['family_name'] },
          { id: 'birth', path: ['birthdate'] },
          { id: 'country', path: ['address', 'country'] },
        ],
        claim_sets: [['given', 'family', 'birth'], ['given', 'family'], ['country']],
      }),
    );

  it('複数の組を満たせるときは先頭の組が採られる', () => {
    const held = credential({
      given_name: 'Ali',
      family_name: 'Baba',
      birthdate: '2000-01-01',
      address: { country: 'JP' },
    });
    const [match] = evaluateDcql(query(), [held]);
    expect(match?.claimSetIndex).toBe(0);
    expect(match?.matchedClaims).toEqual(['given_name', 'family_name', 'birthdate']);
  });

  it('先頭の組を満たせなければ次の組を採る（選ばれなかったクレームは matchedClaims に載らない）', () => {
    const held = credential({ given_name: 'Ali', family_name: 'Baba', address: { country: 'JP' } });
    const [match] = evaluateDcql(query(), [held]);
    expect(match?.claimSetIndex).toBe(1);
    expect(match?.matchedClaims).toEqual(['given_name', 'family_name']);
    expect(match?.matchedClaims).not.toContain('address.country');
    expect(match?.matchedClaimPaths).toEqual([['given_name'], ['family_name']]);
  });

  it('後ろの組しか満たせなくてもその組を採る', () => {
    const held = credential({ address: { country: 'JP' } });
    const [match] = evaluateDcql(query(), [held]);
    expect(match?.claimSetIndex).toBe(2);
    expect(match?.matchedClaims).toEqual(['address.country']);
  });

  it('どの組も満たせなければ「マッチしない」（エラーではない）', () => {
    const held = credential({ given_name: 'Ali' });
    expect(evaluateDcql(query(), [held])).toEqual([]);
    expect(findMatchingCredentialIndexes(query(), [held])).toEqual([]);
  });

  it('保持 VC ごとに別の組が採られ、同じ組の一致は matchedClaims を共有する', () => {
    const first = credential({ given_name: 'A', family_name: 'B' }, 'c1');
    const second = credential({ address: { country: 'JP' } }, 'c2');
    const third = credential({ given_name: 'C', family_name: 'D' }, 'c3');
    const matches = evaluateDcql(query(), [first, second, third]);
    expect(matches.map((m) => [m.credentialId, m.claimSetIndex])).toEqual([
      ['c1', 1],
      ['c2', 2],
      ['c3', 1],
    ]);
    expect(matches[0]?.matchedClaims).toBe(matches[2]?.matchedClaims as readonly string[]);
    expect(Object.isFrozen(matches[0]?.matchedClaims)).toBe(true);
  });

  it('claim_sets を持たない要件は claims 全件の AND で、claimSetIndex を持たない', () => {
    const plain = parseDcqlQuery(
      requirement({ claims: [{ path: ['given_name'] }, { path: ['family_name'] }] }),
    );
    const held = credential({ given_name: 'A', family_name: 'B' });
    const [match] = evaluateDcql(plain, [held]);
    expect(match?.matchedClaims).toEqual(['given_name', 'family_name']);
    expect(Object.hasOwn(match as object, 'claimSetIndex')).toBe(false);
    expect(evaluateDcql(plain, [credential({ given_name: 'A' })])).toEqual([]);
  });

  it('組の中のクレームは values も満たす必要がある（満たさなければ次の組へ）', () => {
    const valued = parseDcqlQuery(
      requirement({
        claims: [
          { id: 'adult', path: ['age_over_18'], values: [true] },
          { id: 'name', path: ['name'] },
        ],
        claim_sets: [['adult'], ['name']],
      }),
    );
    const [match] = evaluateDcql(valued, [credential({ age_over_18: false, name: 'x' })]);
    expect(match?.claimSetIndex).toBe(1);
    expect(match?.matchedClaims).toEqual(['name']);
  });

  it('同じクレームを複数の組が共有しても組ごとに正しく評価する', () => {
    const shared = parseDcqlQuery(
      requirement({
        claims: [
          { id: 'a', path: ['a'] },
          { id: 'b', path: ['b'] },
        ],
        claim_sets: [['a', 'b'], ['a']],
      }),
    );
    const [match] = evaluateDcql(shared, [credential({ a: 1 })]);
    expect(match?.claimSetIndex).toBe(1);
  });

  it('手組みのクエリで未知の id・空の組・穴あきの組は、その組を満たせないものとして飛ばす', () => {
    const handBuilt = {
      credentials: [
        {
          id: 'pid',
          format: FORMAT,
          claims: [{ id: 'a', path: ['a'] }],
          // biome-ignore lint/suspicious/noSparseArray: 穴あき配列そのものが検証対象。
          claim_sets: [['zzz'], [], [, 'a'], 'a', ['a']],
        },
      ],
    } as unknown as DcqlQuery;
    const [match] = evaluateDcql(handBuilt, [credential({ a: 1 })]);
    expect(match?.claimSetIndex).toBe(4);
    const onlyBad = {
      credentials: [
        {
          id: 'pid',
          format: FORMAT,
          claims: [{ id: 'a', path: ['a'] }],
          // biome-ignore lint/suspicious/noSparseArray: 穴あき配列そのものが検証対象。
          claim_sets: [['zzz'], [], [, 'a']],
        },
      ],
    } as unknown as DcqlQuery;
    expect(evaluateDcql(onlyBad, [credential({ a: 1 })])).toEqual([]);
  });

  it('手組みのクエリで id が重複するクレームは参照できない（曖昧なので満たせない）', () => {
    const duplicated = {
      credentials: [
        {
          id: 'pid',
          format: FORMAT,
          claims: [
            { id: 'a', path: ['a'] },
            { id: 'a', path: ['b'] },
          ],
          claim_sets: [['a']],
        },
      ],
    } as unknown as DcqlQuery;
    expect(evaluateDcql(duplicated, [credential({ a: 1, b: 2 })])).toEqual([]);
  });
});

describe('整数・null を含むクレームパスの評価（OID4VP §7）', () => {
  const held = credential({
    degrees: [
      { type: 'BSc', year: 2010 },
      { type: 'MSc', year: 2012 },
    ],
    nationalities: ['JP', 'FR'],
    empty: [],
    name: 'Ali',
  });

  const match = (path: unknown[], values?: unknown[]): boolean =>
    findMatchingCredentialIndexes(
      parseDcqlQuery(requirement({ claims: [{ path, ...(values ? { values } : {}) }] })),
      [held],
    ).length === 1;

  it('整数は配列の添字を指す', () => {
    expect(match(['nationalities', 0], ['JP'])).toBe(true);
    expect(match(['nationalities', 1], ['FR'])).toBe(true);
    expect(match(['nationalities', 0], ['FR'])).toBe(false);
    expect(match(['degrees', 1, 'type'], ['MSc'])).toBe(true);
  });

  it('範囲外の添字は存在しない（マッチしない）', () => {
    expect(match(['nationalities', 2])).toBe(false);
    expect(match(['degrees', 5, 'type'])).toBe(false);
  });

  it('null は配列の全要素を指す', () => {
    expect(match(['nationalities', null])).toBe(true);
    expect(match(['degrees', null, 'type'])).toBe(true);
  });

  it('null の values は選ばれた全要素が values のいずれかに一致する必要がある', () => {
    expect(match(['degrees', null, 'type'], ['BSc', 'MSc'])).toBe(true);
    expect(match(['degrees', null, 'type'], ['BSc'])).toBe(false);
  });

  it('null で選んだ要素のうちキーを持たないものは選択から外れ、残りが無ければマッチしない', () => {
    const mixed = credential({ items: [{ a: 1 }, { b: 2 }, { a: 3 }] });
    const query = parseDcqlQuery(
      requirement({ claims: [{ path: ['items', null, 'a'], values: [1, 3] }] }),
    );
    expect(findMatchingCredentialIndexes(query, [mixed])).toEqual([0]);
    expect(match(['degrees', null, 'missing'])).toBe(false);
  });

  it('空配列に対する null は選択が空なのでマッチしない', () => {
    expect(match(['empty', null])).toBe(false);
  });

  it('型が合わない要素は辿れない（整数・null は配列、文字列はオブジェクト）', () => {
    expect(match(['name', 0])).toBe(false);
    expect(match(['name', null])).toBe(false);
    expect(match(['nationalities', 'length'])).toBe(false);
    expect(match(['degrees', 'type'])).toBe(false);
  });

  it('文字列は own のキーだけを読む（Object.prototype / Array.prototype の汚染を拾わない）', () => {
    const proto = Object.prototype as unknown as Record<string, unknown>;
    const arrayProto = Array.prototype as unknown as Record<number, unknown>;
    proto.polluted = 'x';
    arrayProto[7] = 'y';
    try {
      expect(match(['polluted'])).toBe(false);
      expect(match(['nationalities', 7])).toBe(false);
      expect(match(['nationalities', null], ['JP', 'FR'])).toBe(true);
    } finally {
      delete proto.polluted;
      delete arrayProto[7];
    }
  });

  it('claim_sets と組み合わせると、整数・null のパスが matchedClaimPaths に型のまま載る', () => {
    const query = parseDcqlQuery(
      requirement({
        claims: [
          { id: 'first', path: ['degrees', 0, 'type'] },
          { id: 'all', path: ['degrees', null, 'year'] },
          { id: 'name', path: ['name'] },
        ],
        claim_sets: [['first', 'all'], ['name']],
      }),
    );
    const [hit] = evaluateDcql(query, [held]);
    expect(hit?.claimSetIndex).toBe(0);
    expect(hit?.matchedClaims).toEqual(['degrees.0.type', 'degrees.*.year']);
    expect(hit?.matchedClaimPaths).toEqual([
      ['degrees', 0, 'type'],
      ['degrees', null, 'year'],
    ]);
  });

  it('手組みのクエリで文字列・整数・null 以外のパス要素は一致させない（fail-closed）', () => {
    const handBuilt = {
      credentials: [{ id: 'pid', format: FORMAT, claims: [{ path: ['name', {}] }] }],
    } as unknown as DcqlQuery;
    expect(findMatchingCredentialIndexes(handBuilt, [held])).toEqual([]);
  });
});

describe('claim_sets の予算（組み合わせ爆発しても停止する）', () => {
  it('上限いっぱいの組 × 長さでも、クレームの評価は 1 回ずつで終わり予算内に収まる', () => {
    const claims = Array.from({ length: MAX_DCQL_CLAIMS_PER_CREDENTIAL }, (_, i) => ({
      id: `c${i}`,
      path: ['k', i % 4],
    }));
    const claimSets = Array.from({ length: MAX_DCQL_CLAIM_SETS }, () =>
      claims.map((claim) => claim.id),
    );
    const query = parseDcqlQuery(requirement({ claims, claim_sets: claimSets }));
    // どの組も満たせない VC（`k` が無い）。全組を走査して「マッチしない」で終わる。
    const budget = createDcqlWorkBudget();
    expect(findMatchingCredentialIndexes(query, [credential({})], budget)).toEqual([]);
  });

  it('保持 VC が多いと予算超過は 8030（dcql_work_budget_exceeded）で止まる', () => {
    const claims = Array.from({ length: MAX_DCQL_CLAIMS_PER_CREDENTIAL }, (_, i) => ({
      id: `c${i}`,
      path: ['items', null, null, null],
    }));
    const claimSets = Array.from({ length: MAX_DCQL_CLAIM_SETS }, () =>
      claims.map((claim) => claim.id),
    );
    const query = parseDcqlQuery(requirement({ claims, claim_sets: claimSets }));
    // 3 段の null で要素数が積み上がる巨大な入れ子配列（各段 40 要素 → 末端 64,000 件）。
    const level = Array.from({ length: 40 }, () =>
      Array.from({ length: 40 }, () => Array.from({ length: 40 }, () => 1)),
    );
    const heavy = credential({ items: level });
    const many = Array.from({ length: 400 }, () => heavy);
    try {
      findMatchingCredentialIndexes(query, many);
      throw new Error('予算超過で止まらなかった');
    } catch (error) {
      expect(error).toBeInstanceOf(VericertsError);
      expect((error as VericertsError).code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
      expect((error as VericertsError).context).toEqual({
        reason: 'dcql_work_budget_exceeded',
      });
    }
  });
});
