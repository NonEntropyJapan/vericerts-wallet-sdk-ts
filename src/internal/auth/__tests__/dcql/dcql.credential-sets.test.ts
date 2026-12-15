/**
 * DCQL の `credential_sets` と `multiple: true`（HAIP §5 / OID4VP §6.4.2）と、提示計画
 * （`planDcqlPresentation`）・選択の検証（`resolveDcqlSelection`）。
 *
 * 検証内容:
 * - 解析: `credential_sets` / `multiple` の形式不正は 8030（`invalid_credential_sets` /
 *   `invalid_credential_query_id`）、上限超過は `dcql_too_large`。`context` に値・id を含めない。
 * - 計画: Credential Query ごとの候補（`multiple: true` も `false` も一致した全件）、満たせる選択肢
 *   （Verifier の優先順のまま）、任意集合、必須集合を満たせないときの `satisfiable: false`（拒否ではない）。
 * - 選択: 既定（必須集合は先頭・各 Query は先頭 1 件・任意集合なし・multiple でも 1 件）と、範囲外の選択の 8035。
 * - 既存の `evaluateDcql` / `findMatchingCredentialIndexes` の戻り値は変わらない。
 * - 組み合わせ爆発しても停止する。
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
  MAX_DCQL_CREDENTIAL_SET_OPTIONS,
  MAX_DCQL_CREDENTIAL_SETS,
  MAX_DCQL_CREDENTIALS,
  MAX_DCQL_OPTION_LENGTH,
} from '../../dcql/limits.js';
import { type DcqlSelection, planDcqlPresentation, resolveDcqlSelection } from '../../dcql/plan.js';

const SD = 'dc+sd-jwt';

/** vct と claims を持つ SD-JWT VC 相当の保持クレデンシャル。 */
function held(id: string, vct: string, claims: Record<string, unknown> = {}): QueryableCredential {
  return { id, format: SD, vct, claims };
}

const PID = 'urn:eudi:pid:1';
const MDL = 'urn:eudi:mdl:1';
const DIPLOMA = 'urn:eudi:diploma:1';

/** `vct` ごとの Credential Query（`id` は vct の短縮名）。 */
const queryFor = (id: string, vct: string, extra: Record<string, unknown> = {}) => ({
  id,
  format: SD,
  meta: { vct_values: [vct] },
  ...extra,
});

function parseError(raw: Record<string, unknown>): VericertsError {
  try {
    parseDcqlQuery(raw);
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    return error as VericertsError;
  }
  throw new Error('parseDcqlQuery が拒否しなかった');
}

async function failure(run: () => unknown): Promise<VericertsError> {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    return error as VericertsError;
  }
  throw new Error('拒否されなかった');
}

describe('credential_sets / multiple の解析', () => {
  const credentials = [queryFor('pid', PID), queryFor('mdl', MDL), queryFor('dip', DIPLOMA)];

  it('credential_sets（options / required / purpose）を解析し、required は既定 true に正規化する', () => {
    const query = parseDcqlQuery({
      credentials,
      credential_sets: [
        { options: [['pid'], ['mdl']] },
        { options: [['dip']], required: false, purpose: 'To verify the degree' },
      ],
    });
    expect(query.credential_sets).toEqual([
      { options: [['pid'], ['mdl']], required: true },
      { options: [['dip']], required: false, purpose: 'To verify the degree' },
    ]);
  });

  it('credential_sets を持たないクエリは従来どおり（メンバを生やさない）', () => {
    const query = parseDcqlQuery({ credentials });
    expect(Object.hasOwn(query, 'credential_sets')).toBe(false);
  });

  it('multiple: true / false を受理して保持する。省略時はメンバを生やさない', () => {
    const query = parseDcqlQuery({
      credentials: [
        { id: 'a', format: SD, multiple: true },
        { id: 'b', format: SD, multiple: false },
        { id: 'c', format: SD },
      ],
    });
    expect(query.credentials.map((c) => c.multiple)).toEqual([true, false, undefined]);
    expect(Object.hasOwn(query.credentials[2] as object, 'multiple')).toBe(false);
  });

  it.each<[string, unknown, string]>([
    ['配列でない', { options: [['pid']] }, 'invalid_credential_sets'],
    ['空配列', [], 'invalid_credential_sets'],
    ['要素がオブジェクトでない', ['pid'], 'invalid_credential_sets'],
    ['要素が配列', [[['pid']]], 'invalid_credential_sets'],
    ['options 欠落', [{}], 'invalid_credential_sets'],
    ['options が空配列', [{ options: [] }], 'invalid_credential_sets'],
    ['options の要素が配列でない', [{ options: ['pid'] }], 'invalid_credential_sets'],
    ['options の要素が空配列', [{ options: [[]] }], 'invalid_credential_sets'],
    ['options の id が非文字列', [{ options: [['pid', 1]] }], 'invalid_credential_sets'],
    ['options の id が空文字列', [{ options: [['']] }], 'invalid_credential_sets'],
    [
      'required が boolean でない',
      [{ options: [['pid']], required: 'yes' }],
      'invalid_credential_sets',
    ],
    ['required が null', [{ options: [['pid']], required: null }], 'invalid_credential_sets'],
    ['purpose が真偽値', [{ options: [['pid']], purpose: true }], 'invalid_credential_sets'],
    ['purpose が配列', [{ options: [['pid']], purpose: ['x'] }], 'invalid_credential_sets'],
    ['未知の id', [{ options: [['pid'], ['nope']] }], 'invalid_credential_query_id'],
    ['id の大文字小文字違い', [{ options: [['PID']] }], 'invalid_credential_query_id'],
    // biome-ignore lint/suspicious/noSparseArray: 穴あき配列そのものが検証対象。
    ['credential_sets が穴あき', [, { options: [['pid']] }], 'invalid_credential_sets'],
    // biome-ignore lint/suspicious/noSparseArray: 穴あき配列そのものが検証対象。
    ['options が穴あき', [{ options: [, ['pid']] }], 'invalid_credential_sets'],
    // biome-ignore lint/suspicious/noSparseArray: 穴あき配列そのものが検証対象。
    ['option が穴あき', [{ options: [[, 'pid']] }], 'invalid_credential_sets'],
  ])('形式の不正（%s）は 8030 %s', (_label, credentialSets, reason) => {
    const error = parseError({ credentials, credential_sets: credentialSets });
    expect(error.code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
    expect(error.context).toEqual({ reason });
  });

  it('credentials[*].id の重複は 8030（invalid_credential_query_id。#31 の決定）', () => {
    const error = parseError({
      credentials: [queryFor('pid', PID), queryFor('pid', MDL)],
      credential_sets: [{ options: [['pid']] }],
    });
    expect(error.context).toEqual({ reason: 'invalid_credential_query_id' });
  });

  it('例外の context に id・purpose を含めない', () => {
    const secret = 'secret-query-id';
    const error = parseError({ credentials, credential_sets: [{ options: [[secret]] }] });
    expect(JSON.stringify(error.context)).not.toContain(secret);
  });

  it('件数の上限: credential_sets・options・1 選択肢の長さ（超過は dcql_too_large、ちょうどは受理）', () => {
    const many = Array.from({ length: MAX_DCQL_CREDENTIALS }, (_, i) => queryFor(`q${i}`, PID));
    const base = { credentials: many };
    const set = (options: string[][]) => ({ options });
    expect(
      parseError({
        ...base,
        credential_sets: Array.from({ length: MAX_DCQL_CREDENTIAL_SETS + 1 }, () => set([['q0']])),
      }).context,
    ).toEqual({ reason: 'dcql_too_large' });
    expect(() =>
      parseDcqlQuery({
        ...base,
        credential_sets: Array.from({ length: MAX_DCQL_CREDENTIAL_SETS }, () => set([['q0']])),
      }),
    ).not.toThrow();
    expect(
      parseError({
        ...base,
        credential_sets: [
          set(Array.from({ length: MAX_DCQL_CREDENTIAL_SET_OPTIONS + 1 }, () => ['q0'])),
        ],
      }).context,
    ).toEqual({ reason: 'dcql_too_large' });
    expect(() =>
      parseDcqlQuery({
        ...base,
        credential_sets: [
          set(Array.from({ length: MAX_DCQL_CREDENTIAL_SET_OPTIONS }, () => ['q0'])),
        ],
      }),
    ).not.toThrow();
    expect(
      parseError({
        ...base,
        credential_sets: [set([many.map((q) => q.id).concat(['q0'])])],
      }).context,
    ).toEqual({ reason: 'dcql_too_large' });
    expect(MAX_DCQL_OPTION_LENGTH).toBe(MAX_DCQL_CREDENTIALS);
    expect(() =>
      parseDcqlQuery({ ...base, credential_sets: [set([many.map((q) => q.id)])] }),
    ).not.toThrow();
  });
});

describe('planDcqlPresentation: 候補・満たせる選択肢・任意集合', () => {
  const query = (): DcqlQuery =>
    parseDcqlQuery({
      credentials: [
        queryFor('pid', PID),
        queryFor('mdl', MDL, { multiple: true }),
        queryFor('dip', DIPLOMA),
      ],
      credential_sets: [
        { options: [['pid'], ['mdl']], purpose: 'identity' },
        { options: [['dip']], required: false },
      ],
    });

  const wallet = [
    held('pid-1', PID),
    held('mdl-1', MDL),
    held('mdl-2', MDL),
    held('dip-1', DIPLOMA),
    held('pid-2', PID),
  ];

  it('Query ごとの候補は一致した全件（multiple の true / false どちらも）で、保持順・添字つき', () => {
    const plan = planDcqlPresentation(query(), wallet);
    expect(
      plan.queries.map((q) => [q.queryId, q.multiple, q.candidates.map((c) => c.credentialIndex)]),
    ).toEqual([
      ['pid', false, [0, 4]],
      ['mdl', true, [1, 2]],
      ['dip', false, [3]],
    ]);
    expect(plan.queries[1]?.candidates.map((c) => c.credentialId)).toEqual(['mdl-1', 'mdl-2']);
  });

  it('満たせる選択肢を Verifier の優先順のまま返す（optionIndex は元の位置）', () => {
    const plan = planDcqlPresentation(query(), wallet);
    expect(plan.satisfiable).toBe(true);
    expect(plan.requiredSets).toEqual([
      {
        setIndex: 0,
        required: true,
        purpose: 'identity',
        options: [
          { optionIndex: 0, queryIds: ['pid'] },
          { optionIndex: 1, queryIds: ['mdl'] },
        ],
      },
    ]);
  });

  it('満たせない選択肢は除き、残りの optionIndex は元の位置を保つ', () => {
    const plan = planDcqlPresentation(query(), [held('mdl-1', MDL)]);
    expect(plan.requiredSets[0]?.options).toEqual([{ optionIndex: 1, queryIds: ['mdl'] }]);
  });

  it('任意集合（required: false）は満たせるときだけ optionalSets に載り、requiredSets には載らない', () => {
    const plan = planDcqlPresentation(query(), wallet);
    expect(plan.optionalSets).toEqual([
      { setIndex: 1, required: false, options: [{ optionIndex: 0, queryIds: ['dip'] }] },
    ]);
    const without = planDcqlPresentation(
      query(),
      wallet.filter((c) => c.vct !== DIPLOMA),
    );
    expect(without.satisfiable).toBe(true);
    expect(without.optionalSets).toEqual([]);
  });

  it('必須集合を満たせなければ satisfiable: false（拒否ではなく「マッチしない」）', () => {
    const plan = planDcqlPresentation(query(), [held('dip-1', DIPLOMA)]);
    expect(plan.satisfiable).toBe(false);
    expect(plan.requiredSets[0]?.options).toEqual([]);
    expect(plan.optionalSets).toHaveLength(1);
    expect(planDcqlPresentation(query(), []).satisfiable).toBe(false);
  });

  it('1 つの選択肢に複数の Query があれば、そのすべてに候補が要る（AND）', () => {
    const both = parseDcqlQuery({
      credentials: [queryFor('pid', PID), queryFor('mdl', MDL)],
      credential_sets: [{ options: [['pid', 'mdl'], ['pid']] }],
    });
    expect(planDcqlPresentation(both, [held('a', PID)]).requiredSets[0]?.options).toEqual([
      { optionIndex: 1, queryIds: ['pid'] },
    ]);
    expect(
      planDcqlPresentation(both, [held('a', PID), held('b', MDL)]).requiredSets[0]?.options.map(
        (o) => o.optionIndex,
      ),
    ).toEqual([0, 1]);
  });

  it('credential_sets が無ければ、すべての Credential Query が必須（暗黙の 1 集合）', () => {
    const plain = parseDcqlQuery({ credentials: [queryFor('pid', PID), queryFor('mdl', MDL)] });
    const plan = planDcqlPresentation(plain, [held('a', PID), held('b', MDL)]);
    expect(plan.requiredSets).toEqual([
      { setIndex: 0, required: true, options: [{ optionIndex: 0, queryIds: ['pid', 'mdl'] }] },
    ]);
    expect(plan.satisfiable).toBe(true);
    expect(planDcqlPresentation(plain, [held('a', PID)]).satisfiable).toBe(false);
  });

  it('候補は採った claim_sets の番号を示す（選ぶ対象ではない）', () => {
    const withClaimSets = parseDcqlQuery({
      credentials: [
        {
          id: 'pid',
          format: SD,
          claims: [
            { id: 'a', path: ['a'] },
            { id: 'b', path: ['b'] },
          ],
          claim_sets: [['a', 'b'], ['a']],
        },
      ],
    });
    const plan = planDcqlPresentation(withClaimSets, [
      held('x', PID, { a: 1 }),
      held('y', PID, { a: 1, b: 2 }),
    ]);
    expect(
      plan.queries[0]?.candidates.map((c) => [c.credentialIndex, c.claimSetIndex, c.matchedClaims]),
    ).toEqual([
      [0, 1, ['a']],
      [1, 0, ['a', 'b']],
    ]);
  });

  it('既存の evaluateDcql / findMatchingCredentialIndexes は credential_sets を持つクエリでも要件ごとの一致のまま', () => {
    const q = query();
    expect(findMatchingCredentialIndexes(q, wallet)).toEqual([0, 1, 2, 3, 4]);
    expect(evaluateDcql(q, wallet).map((m) => `${m.queryId}:${m.credentialId}`)).toEqual([
      'pid:pid-1',
      'pid:pid-2',
      'mdl:mdl-1',
      'mdl:mdl-2',
      'dip:dip-1',
    ]);
  });

  it('手組みのクエリの不正な credential_sets は 8030（Array.prototype の汚染値を拾わない）', async () => {
    const handBuilt = {
      credentials: [{ id: 'pid', format: SD }],
      // biome-ignore lint/suspicious/noSparseArray: 穴あき配列そのものが検証対象。
      credential_sets: [, { options: [['pid']] }],
    } as unknown as DcqlQuery;
    const proto = Array.prototype as unknown as Record<number, unknown>;
    proto[0] = { options: [['pid']] };
    try {
      const error = await failure(() => planDcqlPresentation(handBuilt, [held('a', PID)]));
      expect(error.code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
    } finally {
      delete proto[0];
    }
    const unknownId = {
      credentials: [{ id: 'pid', format: SD }],
      credential_sets: [{ options: [['zzz']] }],
    } as unknown as DcqlQuery;
    expect((await failure(() => planDcqlPresentation(unknownId, []))).context).toEqual({
      reason: 'invalid_credential_query_id',
    });
  });

  it('要件に id が無い手組みのクエリは 8030', async () => {
    const noId = { credentials: [{ format: SD }] } as unknown as DcqlQuery;
    expect((await failure(() => planDcqlPresentation(noId, []))).code).toBe(
      ErrorCodes.OID4VP_REQUEST_PARSE_FAILED,
    );
  });
});

describe('resolveDcqlSelection: 既定と選択の検証', () => {
  const query = (): DcqlQuery =>
    parseDcqlQuery({
      credentials: [
        queryFor('pid', PID),
        queryFor('mdl', MDL, { multiple: true }),
        queryFor('dip', DIPLOMA),
      ],
      credential_sets: [{ options: [['pid'], ['mdl']] }, { options: [['dip']], required: false }],
    });
  const wallet = [
    held('pid-1', PID),
    held('mdl-1', MDL),
    held('mdl-2', MDL),
    held('dip-1', DIPLOMA),
    held('pid-2', PID),
  ];
  const plan = () => planDcqlPresentation(query(), wallet);

  it('選択が無ければ既定: 必須集合は先頭の選択肢・各 Query は先頭 1 件・任意集合なし', () => {
    expect(resolveDcqlSelection(plan())).toEqual({
      presentations: [{ queryId: 'pid', multiple: false, credentialIndexes: [0] }],
    });
    // 空の選択も同じ。
    expect(resolveDcqlSelection(plan(), {})).toEqual(resolveDcqlSelection(plan()));
    expect(resolveDcqlSelection(plan(), { sets: [], credentials: [] })).toEqual(
      resolveDcqlSelection(plan()),
    );
  });

  it('既定の先頭の選択肢は「満たせる最初の選択肢」（先頭が満たせなければ次）', () => {
    const onlyMdl = planDcqlPresentation(query(), [held('m1', MDL), held('m2', MDL)]);
    // multiple: true でも既定は先頭 1 件だけ。
    expect(resolveDcqlSelection(onlyMdl)).toEqual({
      presentations: [{ queryId: 'mdl', multiple: true, credentialIndexes: [0] }],
    });
  });

  it('選択肢を選べる（満たせる選択肢のうちから）', () => {
    expect(resolveDcqlSelection(plan(), { sets: [{ setIndex: 0, optionIndex: 1 }] })).toEqual({
      presentations: [{ queryId: 'mdl', multiple: true, credentialIndexes: [1] }],
    });
  });

  it('任意集合は選択に載せたときだけ含める', () => {
    expect(
      resolveDcqlSelection(plan(), { sets: [{ setIndex: 1, optionIndex: 0 }] }).presentations.map(
        (p) => p.queryId,
      ),
    ).toEqual(['pid', 'dip']);
  });

  it('Query ごとの保持クレデンシャルを選べる。multiple: true は複数件、false は 1 件', () => {
    const selection: DcqlSelection = {
      sets: [{ setIndex: 0, optionIndex: 1 }],
      credentials: [{ queryId: 'mdl', credentialIndexes: [2, 1] }],
    };
    expect(resolveDcqlSelection(plan(), selection).presentations).toEqual([
      { queryId: 'mdl', multiple: true, credentialIndexes: [2, 1] },
    ]);
    expect(
      resolveDcqlSelection(plan(), { credentials: [{ queryId: 'pid', credentialIndexes: [4] }] })
        .presentations,
    ).toEqual([{ queryId: 'pid', multiple: false, credentialIndexes: [4] }]);
  });

  it('同じ保持クレデンシャルを複数の Query に使える（提示は Query ごと）', () => {
    const q = parseDcqlQuery({
      credentials: [queryFor('a', PID), queryFor('b', PID)],
    });
    const p = planDcqlPresentation(q, [held('x', PID)]);
    expect(
      resolveDcqlSelection(p).presentations.map((c) => [c.queryId, c.credentialIndexes]),
    ).toEqual([
      ['a', [0]],
      ['b', [0]],
    ]);
  });

  it('必須集合を満たせない計画は 8035 no_matching_credential（署名の前）', async () => {
    const unsatisfiable = planDcqlPresentation(query(), []);
    const error = await failure(() => resolveDcqlSelection(unsatisfiable));
    expect(error.code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect(error.context).toEqual({ reason: 'no_matching_credential' });
    // 選び方・計画が原因なので、同じ入力で再試行しても通らない。
    expect(error.retriable).toBe(false);
  });

  it.each<[string, DcqlSelection]>([
    ['存在しない setIndex', { sets: [{ setIndex: 9, optionIndex: 0 }] }],
    ['存在しない optionIndex', { sets: [{ setIndex: 0, optionIndex: 9 }] }],
    ['満たせない選択肢', { sets: [{ setIndex: 1, optionIndex: 1 }] }],
    [
      '同じ集合の重複指定',
      {
        sets: [
          { setIndex: 0, optionIndex: 0 },
          { setIndex: 0, optionIndex: 1 },
        ],
      },
    ],
    ['採っていない Query への指定', { credentials: [{ queryId: 'mdl', credentialIndexes: [1] }] }],
    ['存在しない Query', { credentials: [{ queryId: 'zzz', credentialIndexes: [0] }] }],
    [
      '候補に無い保持クレデンシャル（別 Query の候補）',
      { credentials: [{ queryId: 'pid', credentialIndexes: [1] }] },
    ],
    ['範囲外の添字', { credentials: [{ queryId: 'pid', credentialIndexes: [99] }] }],
    ['空の credentialIndexes', { credentials: [{ queryId: 'pid', credentialIndexes: [] }] }],
    ['multiple: false に複数件', { credentials: [{ queryId: 'pid', credentialIndexes: [0, 4] }] }],
    [
      'multiple: true でも重複した添字',
      {
        sets: [{ setIndex: 0, optionIndex: 1 }],
        credentials: [{ queryId: 'mdl', credentialIndexes: [1, 1] }],
      },
    ],
    [
      '同じ Query の重複指定',
      {
        credentials: [
          { queryId: 'pid', credentialIndexes: [0] },
          { queryId: 'pid', credentialIndexes: [4] },
        ],
      },
    ],
  ])('範囲外の選択（%s）は 8035 selection_out_of_range', async (_label, selection) => {
    const error = await failure(() => resolveDcqlSelection(plan(), selection));
    expect(error.code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect(error.context).toEqual({ reason: 'selection_out_of_range' });
    // 選び方・計画が原因なので、同じ入力で再試行しても通らない。
    expect(error.retriable).toBe(false);
  });

  it.each<[string, unknown]>([
    ['選択が配列', []],
    ['選択が文字列', 'x'],
    ['sets が配列でない', { sets: { setIndex: 0 } }],
    ['sets の要素が非オブジェクト', { sets: [0] }],
    ['setIndex が非整数', { sets: [{ setIndex: 0.5, optionIndex: 0 }] }],
    ['setIndex が負', { sets: [{ setIndex: -1, optionIndex: 0 }] }],
    ['optionIndex が文字列', { sets: [{ setIndex: 0, optionIndex: '0' }] }],
    ['credentials が配列でない', { credentials: 'x' }],
    ['queryId が非文字列', { credentials: [{ queryId: 1, credentialIndexes: [0] }] }],
    ['credentialIndexes が配列でない', { credentials: [{ queryId: 'pid', credentialIndexes: 0 }] }],
    ['credentialIndexes が非整数', { credentials: [{ queryId: 'pid', credentialIndexes: ['0'] }] }],
    // biome-ignore lint/suspicious/noSparseArray: 穴あき配列そのものが検証対象。
    ['sets が穴あき', { sets: [, { setIndex: 0, optionIndex: 0 }] }],
    // biome-ignore lint/suspicious/noSparseArray: 穴あき配列そのものが検証対象。
    ['credentialIndexes が穴あき', { credentials: [{ queryId: 'pid', credentialIndexes: [, 0] }] }],
  ])('形の不正な選択（%s）は 8035 invalid_selection', async (_label, selection) => {
    const error = await failure(() => resolveDcqlSelection(plan(), selection as DcqlSelection));
    expect(error.code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect(error.context).toEqual({ reason: 'invalid_selection' });
    // 選び方・計画が原因なので、同じ入力で再試行しても通らない。
    expect(error.retriable).toBe(false);
  });

  it('選択は own 限定で読む（Object.prototype の汚染で sets / credentials を拾わない）', () => {
    const proto = Object.prototype as unknown as Record<string, unknown>;
    proto.sets = [{ setIndex: 0, optionIndex: 1 }];
    proto.credentials = [{ queryId: 'pid', credentialIndexes: [4] }];
    try {
      expect(resolveDcqlSelection(plan(), {})).toEqual({
        presentations: [{ queryId: 'pid', multiple: false, credentialIndexes: [0] }],
      });
    } finally {
      delete proto.sets;
      delete proto.credentials;
    }
  });

  it('例外の context に queryId・添字・クレーム値を含めない', async () => {
    const error = await failure(() =>
      resolveDcqlSelection(plan(), {
        credentials: [{ queryId: 'secret-query', credentialIndexes: [424242] }],
      }),
    );
    expect(JSON.stringify(error.context)).not.toContain('secret-query');
    expect(JSON.stringify(error.context)).not.toContain('424242');
  });
});

describe('credential_sets の予算（組み合わせ爆発しても停止する）', () => {
  it('上限いっぱいの集合 × 選択肢 × 長さでも、候補は 1 回の評価で使い回して予算内に収まる', () => {
    const credentials = Array.from({ length: MAX_DCQL_CREDENTIALS }, (_, i) =>
      queryFor(`q${i}`, PID),
    );
    const ids = credentials.map((c) => c.id);
    const query = parseDcqlQuery({
      credentials,
      credential_sets: Array.from({ length: MAX_DCQL_CREDENTIAL_SETS }, () => ({
        options: Array.from({ length: MAX_DCQL_CREDENTIAL_SET_OPTIONS }, () => ids),
        required: false,
      })),
    });
    const plan = planDcqlPresentation(query, [held('a', PID)], createDcqlWorkBudget());
    expect(plan.satisfiable).toBe(true);
    expect(plan.optionalSets).toHaveLength(MAX_DCQL_CREDENTIAL_SETS);
  });

  it('保持クレデンシャルが多いと、予算超過は 8030（dcql_work_budget_exceeded）で止まる', async () => {
    const credentials = Array.from({ length: MAX_DCQL_CREDENTIALS }, (_, i) =>
      queryFor(`q${i}`, PID),
    );
    const query = parseDcqlQuery({ credentials });
    const many = Array.from({ length: 20_000 }, (_, i) => held(`c${i}`, PID));
    const error = await failure(() => planDcqlPresentation(query, many));
    expect(error.code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
    expect(error.context).toMatchObject({
      reason: expect.stringMatching(/dcql_work_budget_exceeded|too_many_matches/),
    });
  });
});
