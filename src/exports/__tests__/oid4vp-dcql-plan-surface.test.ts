/**
 * 公開 `./oid4vp` から DCQL 提示計画 API（`planDcqlPresentation` / `resolveDcqlSelection` と型
 * `DcqlPresentationPlan` / `DcqlSelection`）を取れることの回帰テスト（Issue #137）。
 *
 * 値は実行して、型は変数の注釈で実際に使う（型は `bun run typecheck` が `TS2305` で欠落を検知する）。
 */

import { describe, expect, test } from 'bun:test';
import { ErrorCodes, VericertsError } from '../common.js';
import {
  createDcqlWorkBudget,
  type DcqlPresentationPlan,
  type DcqlQuery,
  type DcqlSelection,
  planDcqlPresentation,
  type QueryableCredential,
  resolveDcqlSelection,
} from '../oid4vp.js';

const query: DcqlQuery = {
  credentials: [{ id: 'degree', format: 'jwt_vc_json' }],
};

const credentials: QueryableCredential[] = [
  { id: 'other', format: 'dc+sd-jwt', vct: 'urn:other', claims: {} },
  { id: 'vc-a', format: 'jwt_vc_json', claims: {} },
  { id: 'vc-b', format: 'jwt_vc_json', claims: {} },
];

describe('./oid4vp DCQL presentation plan', () => {
  test('planDcqlPresentation returns the candidates by credentialIndex', () => {
    const plan: DcqlPresentationPlan = planDcqlPresentation(query, credentials);
    expect(plan.satisfiable).toBe(true);
    expect(plan.queries).toHaveLength(1);
    expect(plan.queries[0]?.queryId).toBe('degree');
    expect(plan.queries[0]?.candidates.map((c) => c.credentialIndex)).toEqual([1, 2]);
  });

  test('resolveDcqlSelection fills the default and honours an explicit selection', () => {
    const plan = planDcqlPresentation(query, credentials, createDcqlWorkBudget());
    expect(resolveDcqlSelection(plan).presentations).toEqual([
      { queryId: 'degree', multiple: false, credentialIndexes: [1] },
    ]);
    const selection: DcqlSelection = {
      credentials: [{ queryId: 'degree', credentialIndexes: [2] }],
    };
    expect(resolveDcqlSelection(plan, selection).presentations[0]?.credentialIndexes).toEqual([2]);
  });

  test('resolveDcqlSelection rejects an out-of-range selection with 8035', () => {
    const plan = planDcqlPresentation(query, credentials);
    const selection: DcqlSelection = {
      credentials: [{ queryId: 'degree', credentialIndexes: [0] }],
    };
    try {
      resolveDcqlSelection(plan, selection);
      throw new Error('expected resolveDcqlSelection to throw');
    } catch (error) {
      expect(error).toBeInstanceOf(VericertsError);
      expect((error as VericertsError).code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    }
  });
});
