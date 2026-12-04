/**
 * `evaluateDcql` / `findMatchingCredentialIndexes` の要件配列の読み方。
 *
 * - 要件数上限（`MAX_DCQL_CREDENTIALS`）の検査とループが同じ件数を見ること。`length` と iterator を
 *   食い違わせた配列（own の `Symbol.iterator`・読むたびに `length` が変わる Proxy）でも、
 *   上限を超える件数の要件を評価しない。
 * - 要件配列の要素がオブジェクトでない（`null`・プリミティブ・配列）とき、偶発的な `TypeError` を漏らさず
 *   `parseDcqlQuery` と同じ 8030 で拒否する。
 * - 要件配列が配列でない（array-like・関数・文字列）、`length` が非負の安全な整数でないときも 8030 で拒否する。
 *   上限を超える巨大な `length` は `context.reason: 'dcql_too_large'` 付きの 8030 にする。
 */

import { describe, expect, it } from 'bun:test';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { type DcqlQuery, evaluateDcql, findMatchingCredentialIndexes } from '../../dcql/dcql.js';
import { MAX_DCQL_CREDENTIALS } from '../../dcql/limits.js';

const EVALUATORS = [
  ['evaluateDcql', evaluateDcql],
  ['findMatchingCredentialIndexes', findMatchingCredentialIndexes],
] as const;

/** 評価のために `format` が読まれた要件の数を数える要件を作る。 */
function countingRequirements(total: number) {
  const counter = { gated: 0 };
  const requirements = Array.from({ length: total }, (_, i) => ({
    id: `q${i}`,
    get format() {
      counter.gated += 1;
      return 'jwt_vc_json';
    },
  }));
  return { requirements, counter };
}

function expectParseFailed(run: () => unknown, reason?: string): void {
  let caught: unknown;
  try {
    run();
  } catch (err) {
    caught = err;
  }
  expect(caught).toBeInstanceOf(VericertsError);
  expect((caught as VericertsError).code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
  expect((caught as VericertsError).context?.reason).toBe(reason);
}

const OVER_LIMIT = MAX_DCQL_CREDENTIALS * 4;

/** 非負の安全な整数でない `length`。上限を超える巨大値だけ `dcql_too_large` が付く。 */
const LENGTHS: readonly (readonly [string, unknown, string | undefined])[] = [
  ['NaN', Number.NaN, undefined],
  ['負数', -1, undefined],
  ['小数', 1.5, undefined],
  ['数値文字列', '1', undefined],
  ['Infinity', Number.POSITIVE_INFINITY, 'dcql_too_large'],
  ['2 ** 53', 2 ** 53, 'dcql_too_large'],
];

const NON_ARRAYS: readonly (readonly [string, unknown])[] = [
  ['array-like', { length: 1, 0: { id: 'q0', format: 'jwt_vc_json' } }],
  ['空の array-like', { length: 0 }],
  ['関数', () => undefined],
  ['文字列', ''],
];

for (const [name, evaluate] of EVALUATORS) {
  describe(`${name}: 要件数上限の検査とループが同じ件数を見る`, () => {
    it('length は 1 だが own の Symbol.iterator が上限超の要件を返す配列でも、上限を超えて評価しない', () => {
      const { requirements, counter } = countingRequirements(OVER_LIMIT);
      const list = [requirements[0]];
      Object.defineProperty(list, Symbol.iterator, {
        value: function* () {
          yield* requirements;
        },
      });
      evaluate({ credentials: list } as unknown as DcqlQuery, []);
      expect(counter.gated).toBe(1);
    });

    it('読むたびに length が増える Proxy でも、上限を超えて評価しない', () => {
      const { requirements, counter } = countingRequirements(OVER_LIMIT);
      let lengthReads = 0;
      const list = new Proxy(requirements, {
        get(target, key, receiver) {
          if (key === 'length') {
            lengthReads += 1;
            return lengthReads === 1 ? 1 : OVER_LIMIT;
          }
          return Reflect.get(target, key, receiver);
        },
      });
      evaluate({ credentials: list } as unknown as DcqlQuery, []);
      expect(lengthReads).toBe(1);
      expect(counter.gated).toBe(1);
    });

    it('length が変換のたびに値を変える valueOf 付きオブジェクトなら、評価せず 8030', () => {
      const { requirements, counter } = countingRequirements(OVER_LIMIT);
      let conversions = 0;
      const length = {
        valueOf() {
          conversions += 1;
          return conversions === 1 ? 1 : OVER_LIMIT;
        },
      };
      const list = new Proxy(requirements, {
        get(target, key, receiver) {
          return key === 'length' ? length : Reflect.get(target, key, receiver);
        },
      });
      expectParseFailed(() => evaluate({ credentials: list } as unknown as DcqlQuery, []));
      expect(counter.gated).toBe(0);
    });

    for (const [label, length, reason] of LENGTHS) {
      it(`length が${label}なら評価せず 8030`, () => {
        const { requirements, counter } = countingRequirements(1);
        const list = new Proxy(requirements, {
          get(target, key, receiver) {
            return key === 'length' ? length : Reflect.get(target, key, receiver);
          },
        });
        expectParseFailed(
          () => evaluate({ credentials: list } as unknown as DcqlQuery, []),
          reason,
        );
        expect(counter.gated).toBe(0);
      });
    }

    for (const [label, credentials] of NON_ARRAYS) {
      it(`credentials が${label}なら 8030 で拒否する`, () => {
        expectParseFailed(() => evaluate({ credentials } as unknown as DcqlQuery, []));
      });
    }
  });
}

const NON_OBJECT_REQUIREMENTS: readonly (readonly [string, unknown])[] = [
  ['null', null],
  ['undefined', undefined],
  ['文字列', 'jwt_vc_json'],
  ['数値', 1],
  ['真偽値', true],
  ['配列', []],
  ['関数', () => undefined],
];

for (const [name, evaluate] of EVALUATORS) {
  describe(`${name}: 要件配列の要素の形状検査`, () => {
    for (const [label, element] of NON_OBJECT_REQUIREMENTS) {
      it(`要素が${label}なら TypeError ではなく 8030 で拒否する`, () => {
        const query = { credentials: [{ id: 'q0', format: 'jwt_vc_json' }, element] };
        expectParseFailed(() => evaluate(query as unknown as DcqlQuery, []));
      });
    }
  });
}
