/**
 * `metadata_policy` の解決・適用（OpenID Federation §6.1）のテスト。
 *
 * 演算子ごとの表は「Trust Anchor の policy / Intermediate の policy / Leaf の値 / 期待」で、
 * 解決（マージ・衝突検知）と適用（正常・違反・欠落・型不一致）を固定する。末尾は `buildTrustChain`
 * を通した結合テスト。
 */

import { describe, expect, it } from 'bun:test';
import { ErrorCodes } from '../../../../errors.js';
import type { EntityStatement } from '../../federation-types.js';
import { resolveSubjectMetadata } from '../../metadata-policy/resolve.js';
import { verifyTrustAnchor } from '../../trust-anchor-verify.js';
import { buildTrustChain } from '../../trust-chain.js';
import {
  ANCHOR_KEY,
  buildValidTopology,
  INTERMEDIATE_KEY,
  LEAF_KEY,
  makeFetchMock,
  nowFn,
  signStatement,
  toJwk,
  validPeriod,
} from '../federation-fixtures.js';

const TYPE = 'openid_relying_party';
/** 表で「解決・適用が失敗する」を表す。 */
const ERROR = Symbol('policy error');
/** 表で「パラメータが無い」を表す。 */
const ABSENT = Symbol('absent');

type Row = readonly [label: string, ta: object, int: object, input: unknown, expected: unknown];

const statement = (claims: Record<string, unknown>) => claims as unknown as EntityStatement;

/** 1 パラメータ `p` の policy と値で解決・適用する。 */
function run(parameter: string, ta: object, int: object, input: unknown): unknown {
  const resolved = resolveSubjectMetadata(
    statement({ metadata: { [TYPE]: input === ABSENT ? {} : { [parameter]: input } } }),
    [
      statement({ metadata_policy: { [TYPE]: { [parameter]: int } } }),
      statement({ metadata_policy: { [TYPE]: { [parameter]: ta } } }),
    ],
  )[TYPE] as Record<string, unknown>;
  return Object.hasOwn(resolved, parameter) ? resolved[parameter] : ABSENT;
}

function check(parameter: string, [, ta, int, input, expected]: Row): void {
  if (expected === ERROR) {
    expect(() => run(parameter, ta, int, input)).toThrow(
      expect.objectContaining({ code: ErrorCodes.TRUST_CHAIN_INVALID }),
    );
    return;
  }
  expect(run(parameter, ta, int, input)).toEqual(expected);
}

const TABLES: Record<string, readonly Row[]> = {
  value: [
    ['上書きする', { value: 'a' }, {}, 'b', 'a'],
    ['欠落を補う', { value: 'a' }, {}, ABSENT, 'a'],
    ['null は削除する', { value: null }, {}, 'b', ABSENT],
    ['下位の等しい値はマージできる', { value: ['a'] }, { value: ['a'] }, ABSENT, ['a']],
    ['下位の異なる値は衝突', { value: 'a' }, { value: 'b' }, 'a', ERROR],
    ['null と essential: true は衝突', { value: null }, { essential: true }, 'a', ERROR],
    ['null と default は衝突', { value: null }, { default: 'a' }, ABSENT, ERROR],
    ['one_of 外の value は衝突', { one_of: ['a'] }, { value: 'b' }, ABSENT, ERROR],
    ['subset_of 外の value は衝突', { subset_of: ['a'] }, { value: ['b'] }, ABSENT, ERROR],
    ['superset_of を欠く value は衝突', { superset_of: ['a'] }, { value: ['b'] }, ABSENT, ERROR],
    ['add を含まない value は衝突', { value: ['a'] }, { add: ['b'] }, ABSENT, ERROR],
    ['null の metadata 値は型不一致', { value: 'a' }, {}, null, ERROR],
  ],
  add: [
    ['追加し重複させない', { add: ['b'] }, {}, ['a', 'b'], ['a', 'b']],
    ['欠落なら初期化する', { add: ['b', 'b'] }, {}, ABSENT, ['b']],
    ['マージは和集合', { add: ['a'] }, { add: ['b'] }, ABSENT, ['a', 'b']],
    ['subset_of 外の add は衝突', { subset_of: ['a'] }, { add: ['b'] }, ['a'], ERROR],
    ['one_of とは組み合わせ不可', { add: ['a'] }, { one_of: ['a'] }, ABSENT, ERROR],
    ['配列でない値は型不一致', { add: ['a'] }, {}, 'a', ERROR],
    ['配列でない設定は型不一致', { add: 'a' }, {}, ['a'], ERROR],
  ],
  default: [
    ['欠落を補う', { default: 'a' }, {}, ABSENT, 'a'],
    ['値があれば何もしない', { default: 'a' }, {}, 'b', 'b'],
    ['下位の等しい値はマージできる', { default: 'a' }, { default: 'a' }, ABSENT, 'a'],
    ['下位の異なる値は衝突', { default: 'a' }, { default: 'b' }, ABSENT, ERROR],
    ['null の設定は型不一致', { default: null }, {}, 'a', ERROR],
    ['補った値も one_of の検査を受ける', { default: 'a' }, { one_of: ['b'] }, ABSENT, ERROR],
  ],
  one_of: [
    ['含まれれば通る', { one_of: ['a', 'b'] }, {}, 'b', 'b'],
    ['含まれなければ違反', { one_of: ['a'] }, {}, 'b', ERROR],
    ['欠落は検査しない', { one_of: ['a'] }, {}, ABSENT, ABSENT],
    ['マージは共通部分', { one_of: ['a', 'b'] }, { one_of: ['b', 'c'] }, 'a', ERROR],
    ['共通部分が空なら衝突', { one_of: ['a'] }, { one_of: ['b'] }, ABSENT, ERROR],
    ['下位は上位の候補を広げられない', { one_of: ['a'] }, { one_of: ['a', 'b'] }, 'b', ERROR],
    ['配列の値は型不一致', { one_of: ['a'] }, {}, ['a'], ERROR],
  ],
  subset_of: [
    ['共通部分に絞る', { subset_of: ['a', 'b'] }, {}, ['a', 'c'], ['a']],
    ['共通部分が無ければ空配列', { subset_of: ['a'] }, {}, ['c'], []],
    ['マージは共通部分', { subset_of: ['a', 'b'] }, { subset_of: ['b', 'c'] }, ['a', 'b'], ['b']],
    ['欠落は検査しない', { subset_of: ['a'] }, {}, ABSENT, ABSENT],
    ['superset_of を含まないと衝突', { subset_of: ['a'] }, { superset_of: ['b'] }, ['a'], ERROR],
    ['配列でない値は型不一致', { subset_of: ['a'] }, {}, 'a', ERROR],
    ['真偽値の要素は型不一致', { subset_of: ['a'] }, {}, [true], ERROR],
  ],
  superset_of: [
    ['全て含めば通る', { superset_of: ['a'] }, {}, ['a', 'b'], ['a', 'b']],
    ['欠けていれば違反', { superset_of: ['a', 'b'] }, {}, ['a'], ERROR],
    ['マージは和集合', { superset_of: ['a'] }, { superset_of: ['b'] }, ['a'], ERROR],
    ['欠落は検査しない', { superset_of: ['a'] }, {}, ABSENT, ABSENT],
    ['配列でない値は型不一致', { superset_of: ['a'] }, {}, 'a', ERROR],
  ],
  essential: [
    ['true は存在を要求する', { essential: true }, {}, ABSENT, ERROR],
    ['true でも存在すれば通る', { essential: true }, {}, { any: 'object' }, { any: 'object' }],
    ['false は欠落を許す', { essential: false }, {}, ABSENT, ABSENT],
    [
      '下位の false は上位の true を緩めない',
      { essential: true },
      { essential: false },
      ABSENT,
      ERROR,
    ],
    [
      '下位の true は上位の false を強める',
      { essential: false },
      { essential: true },
      ABSENT,
      ERROR,
    ],
    ['真偽値でない設定は型不一致', { essential: 'true' }, {}, 'a', ERROR],
  ],
};

for (const [operator, rows] of Object.entries(TABLES)) {
  describe(`metadata_policy: ${operator}`, () => {
    it.each(rows.map((row) => [row[0], row] as const))('%s', (_label, row) => {
      check('p', row);
    });
  });
}

describe('metadata_policy: 構造・型・scope', () => {
  const rows: readonly Row[] = [
    ['標準外の演算子は無視する', { regexp: '^x$' }, {}, 'y', 'y'],
    [
      'オブジェクト値はキー順によらず一致する',
      { one_of: [{ a: 1, b: 2 }] },
      {},
      { b: 2, a: 1 },
      { b: 2, a: 1 },
    ],
    ['演算子群がオブジェクトでなければ拒否', [] as object, {}, 'a', ERROR],
  ];
  it.each(rows.map((row) => [row[0], row] as const))('%s', (_label, row) => {
    check('p', row);
  });

  it('scope は空白区切りの配列として扱い、文字列で返す', () => {
    expect(run('scope', { subset_of: ['openid', 'email'] }, {}, 'openid phone email')).toBe(
      'openid email',
    );
    expect(run('scope', { default: 'openid email' }, { superset_of: ['openid'] }, ABSENT)).toBe(
      'openid email',
    );
    expect(() => run('scope', { superset_of: ['openid'] }, {}, 'email')).toThrow();
  });

  it.each([
    ['Leaf の値が配列', { essential: true }, ['a', 'b']],
    ['Leaf の値が文字列化できないオブジェクトを含む配列', { essential: true }, [{ toString: 1 }]],
    ['policy の value が数値', { value: 1 }, 'a'],
    ['policy の add が数値', { add: [1] }, 'a'],
  ])('scope は %s なら TRUST_CHAIN_INVALID', (_label, policy, input) => {
    expect(() => run('scope', policy, {}, input)).toThrow(
      expect.objectContaining({ code: ErrorCodes.TRUST_CHAIN_INVALID }),
    );
  });

  it.each([
    ['metadata_policy が配列', []],
    ['Entity Type の policy がオブジェクトでない', { [TYPE]: 'x' }],
    ['主体が持たない Entity Type の不正な policy も拒否', { other: { p: { one_of: 'a' } } }],
  ])('%s は TRUST_CHAIN_INVALID', (_label, policy) => {
    expect(() =>
      resolveSubjectMetadata(statement({ metadata: { [TYPE]: {} } }), [
        statement({ metadata_policy: policy }),
      ]),
    ).toThrow(expect.objectContaining({ code: ErrorCodes.TRUST_CHAIN_INVALID }));
  });

  it('主体が持たない Entity Type には policy も上位の metadata も適用しない', () => {
    const resolved = resolveSubjectMetadata(statement({ metadata: { [TYPE]: {} } }), [
      statement({
        metadata: { openid_provider: { issuer: 'x' } },
        metadata_policy: { openid_provider: { issuer: { essential: true } } },
      }),
    ]);
    expect(resolved).toEqual({ [TYPE]: {} });
  });

  it('比較できないほど深い値は TRUST_CHAIN_INVALID に正規化する', () => {
    let deep: unknown = 'x';
    for (let i = 0; i < 200_000; i++) {
      deep = { d: deep };
    }
    expect(() => run('p', { one_of: [deep] }, {}, deep)).toThrow(
      expect.objectContaining({ code: ErrorCodes.TRUST_CHAIN_INVALID }),
    );
  });
});

/** 標準トポロジの Subordinate Statement と Leaf の metadata を差し替えた鎖。 */
function topologyWith(claims: {
  readonly leaf?: object;
  readonly aboutLeaf?: object;
  readonly aboutIntermediate?: object;
}) {
  const topo = buildValidTopology();
  const { leafId, intermediateId, anchorId, responses } = topo;
  const leafJwks = { keys: [toJwk(LEAF_KEY, 'leaf-1')] };
  responses.set(
    `${leafId}/.well-known/openid-federation`,
    signStatement(LEAF_KEY, {
      iss: leafId,
      sub: leafId,
      ...validPeriod(),
      jwks: leafJwks,
      authority_hints: [intermediateId],
      metadata: claims.leaf,
    }),
  );
  responses.set(
    `${intermediateId}/fetch?sub=${encodeURIComponent(leafId)}`,
    signStatement(INTERMEDIATE_KEY, {
      iss: intermediateId,
      sub: leafId,
      ...validPeriod(),
      jwks: leafJwks,
      ...claims.aboutLeaf,
    }),
  );
  responses.set(
    `${anchorId}/fetch?sub=${encodeURIComponent(intermediateId)}`,
    signStatement(ANCHOR_KEY, {
      iss: anchorId,
      sub: intermediateId,
      ...validPeriod(),
      jwks: { keys: [toJwk(INTERMEDIATE_KEY, 'int-1')] },
      ...claims.aboutIntermediate,
    }),
  );
  return { ...topo, deps: { fetchFn: makeFetchMock(responses), now: nowFn } };
}

describe('buildTrustChain の metadata_policy', () => {
  it('上位の metadata を重ねてから、全段の policy を合成して適用する', async () => {
    const topo = topologyWith({
      leaf: { [TYPE]: { grant_types: ['authorization_code', 'implicit'], client_name: 'leaf' } },
      aboutLeaf: {
        metadata: { [TYPE]: { client_name: 'by superior' } },
        metadata_policy: { [TYPE]: { grant_types: { add: ['refresh_token'] } } },
      },
      aboutIntermediate: {
        metadata_policy: {
          [TYPE]: {
            grant_types: { subset_of: ['authorization_code', 'refresh_token'] },
            client_name: { essential: true },
            token_endpoint_auth_method: { default: 'private_key_jwt' },
          },
        },
      },
    });
    const chain = await buildTrustChain(topo.leafId, topo.anchorId, topo.deps);
    expect(chain.resolvedMetadata).toEqual({
      [TYPE]: {
        grant_types: ['authorization_code', 'refresh_token'],
        client_name: 'by superior',
        token_endpoint_auth_method: 'private_key_jwt',
      },
    });
  });

  it.each([
    [
      'Leaf の値が違反',
      {
        leaf: { [TYPE]: { p: 'b' } },
        aboutIntermediate: { metadata_policy: { [TYPE]: { p: { one_of: ['a'] } } } },
      },
    ],
    [
      'Intermediate の policy が上位と衝突',
      {
        leaf: { [TYPE]: {} },
        aboutLeaf: { metadata_policy: { [TYPE]: { p: { value: 'b' } } } },
        aboutIntermediate: { metadata_policy: { [TYPE]: { p: { value: 'a' } } } },
      },
    ],
    [
      '理解必須の標準外演算子',
      {
        leaf: { [TYPE]: { p: 'a' } },
        aboutIntermediate: {
          metadata_policy: { [TYPE]: { p: { regexp: '^a$' } } },
          metadata_policy_crit: ['regexp'],
        },
      },
    ],
  ])('%s ならチェーン不成立', async (_label, claims) => {
    const topo = topologyWith(claims);
    await expect(buildTrustChain(topo.leafId, topo.anchorId, topo.deps)).rejects.toMatchObject({
      code: ErrorCodes.TRUST_CHAIN_INVALID,
    });
    expect(await verifyTrustAnchor(topo.leafId, topo.anchorId, topo.deps)).toBe(false);
  });
});
