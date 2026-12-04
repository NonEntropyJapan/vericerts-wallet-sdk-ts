/**
 * `evaluateDcql` / `findMatchingCredentialIndexes` のクエリ形状検査。
 *
 * クエリがオブジェクトでない、または `credentials` が own の配列でないとき、偶発的な TypeError や
 * 「要件の無いクエリ」としての空結果ではなく、`parseDcqlQuery` と同じ 8030（context なし）で拒否する。
 * 空配列 `{ credentials: [] }` は従来どおり空結果を返す。
 */

import { describe, expect, it } from 'bun:test';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { type DcqlQuery, evaluateDcql, findMatchingCredentialIndexes } from '../../dcql/dcql.js';

const MALFORMED_QUERIES: readonly (readonly [string, unknown])[] = [
  ['undefined', undefined],
  ['null', null],
  ['文字列', 'x'],
  ['credentials の無いオブジェクト', {}],
  ['credentials が文字列', { credentials: 'x' }],
  ['credentials が配列風オブジェクト', { credentials: { length: 1 } }],
  [
    'credentials が継承のみ',
    Object.create({ credentials: [{ id: 'inherited', format: 'dc+sd-jwt' }] }),
  ],
];

const EVALUATORS = [
  ['evaluateDcql', evaluateDcql],
  ['findMatchingCredentialIndexes', findMatchingCredentialIndexes],
] as const;

function expectParseFailed(run: () => unknown): void {
  let caught: unknown;
  try {
    run();
  } catch (err) {
    caught = err;
  }
  expect(caught).toBeInstanceOf(VericertsError);
  expect((caught as VericertsError).code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
  expect((caught as VericertsError).context).toBeUndefined();
}

for (const [name, evaluate] of EVALUATORS) {
  describe(`${name} のクエリ形状検査`, () => {
    for (const [label, query] of MALFORMED_QUERIES) {
      it(`クエリが${label}なら 8030 で拒否する`, () => {
        expectParseFailed(() => evaluate(query as DcqlQuery, []));
      });
    }

    it('credentials が空配列なら空結果を返す', () => {
      expect(evaluate({ credentials: [] }, [])).toEqual([]);
    });
  });
}
