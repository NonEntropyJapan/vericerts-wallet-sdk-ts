/**
 * `dcql_query` に答える提示の `vp_token`（DCQL 形）と選択（`selection`）の検証（HAIP §5 / OID4VP §6.4・§8.1）。
 *
 * 検証内容:
 * - `vp_token` は Credential Query の `id` をキーとするオブジェクト（`multiple: true` は配列）だけで、旧形（文字列・
 *   文字列配列）を送る経路が無い。`direct_post` と `direct_post.jwt` の両方。
 * - `selection` が無いときの既定（必須集合は先頭・各 Query は先頭 1 件・任意集合なし・multiple でも 1 件）。
 * - 範囲外の `selection` は 8035 で、署名も送信もしない。
 * - 提示の時点で取り直した要求に対して `selection` を確かめ直す（承認後に要求が差し替わっても、承認していない
 *   選択で署名しない）。
 * - `presentation_definition` と `dcql_query` の無い要求の `vp_token` は変わらない。
 */

import { describe, expect, test } from 'bun:test';
import { parseSdJwt } from '../../../../credential/sdjwt/sdjwt.js';
import { ErrorCodes, VericertsError } from '../../../../errors.js';
import {
  clientMetadata,
  decryptJwe,
  RECIPIENT_SECRET,
} from '../../../__tests__/oid4vp/direct-post-jwt/direct-post-jwt.fixtures.js';
import { type DcqlQuery, parseDcqlQuery } from '../../../dcql/dcql.js';
import { planDcqlPresentation, resolveDcqlSelection } from '../../../dcql/plan.js';
import { toQueryableFromSdJwt } from '../../../matcher.js';
import { presentEAACredential, presentPIDCredential } from '../present.js';
import {
  buildRequestURI,
  buildSdJwtVc,
  createSubmitStub,
  EAA_VCT,
  eaaCredential,
  pidCredential,
  presentDeps,
  RESPONSE_URI,
  submittedVpTokenObject,
  submittedVpTokenParam,
  VERIFIER_CLIENT_ID,
} from './presentation-fixtures.js';

const OTHER_VCT = 'urn:eudi:eaa:other:1';

function eaaOf(vct: string, claims: Record<string, unknown>) {
  return { vct, claims, raw: buildSdJwtVc(vct, claims) };
}

/** `dcql_query` つきの要求 URI（`direct_post` / `direct_post.jwt`）。 */
function dcqlRequestURI(
  dcql: Record<string, unknown>,
  overrides: Record<string, string> = {},
): string {
  const params = new URLSearchParams({
    response_type: 'vp_token',
    client_id: VERIFIER_CLIENT_ID,
    response_mode: 'direct_post',
    response_uri: RESPONSE_URI,
    nonce: 'n-0S6_WzA2Mj-0123456789',
    state: 'state-123',
    dcql_query: JSON.stringify(dcql),
    ...overrides,
  });
  return `openid4vp://?${params.toString()}`;
}

const SD = 'dc+sd-jwt';
const q = (id: string, vct: string, extra: Record<string, unknown> = {}) => ({
  id,
  format: SD,
  meta: { vct_values: [vct] },
  ...extra,
});

async function codeAndReason(run: () => Promise<unknown>): Promise<[string, unknown, boolean]> {
  try {
    await run();
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    return [
      (error as VericertsError).code,
      (error as VericertsError).context,
      (error as VericertsError).retriable,
    ];
  }
  throw new Error('should throw');
}

describe('DCQL 形の vp_token（direct_post）', () => {
  test('単一の Credential Query: id をキーとするオブジェクトで、値は提示 1 件の文字列', async () => {
    const stub = createSubmitStub();
    const vp = await presentEAACredential(
      dcqlRequestURI({ credentials: [q('diploma', EAA_VCT)] }),
      EAA_VCT,
      [eaaCredential()],
      presentDeps(stub.fetchImpl),
    );
    const token = submittedVpTokenObject(stub.calls[0]);
    expect(Object.keys(token)).toEqual(['diploma']);
    expect(typeof token.diploma).toBe('string');
    expect(parseSdJwt(token.diploma as string).keyBinding).toBeString();
    // 旧形（素の文字列）ではない。
    expect(submittedVpTokenParam(stub.calls[0]).startsWith('{')).toBe(true);
    // 提示記録は送信した提示を保持する。
    expect(vp.verifiableCredential).toEqual([token.diploma as string]);
  });

  test('multiple: true の Query は配列（既定では先頭 1 件でも配列）', async () => {
    const stub = createSubmitStub();
    await presentEAACredential(
      dcqlRequestURI({ credentials: [q('diploma', EAA_VCT, { multiple: true })] }),
      EAA_VCT,
      [eaaCredential(), eaaOf(EAA_VCT, { degree: 'PhD' })],
      presentDeps(stub.fetchImpl),
    );
    const token = submittedVpTokenObject(stub.calls[0]);
    expect(Array.isArray(token.diploma)).toBe(true);
    expect(token.diploma).toHaveLength(1);
  });

  test('selection で multiple: true の複数件を選ぶと、その全件が配列に入る（選んだ順）', async () => {
    const stub = createSubmitStub();
    const credentials = [eaaCredential(), eaaOf(EAA_VCT, { degree: 'PhD' })];
    const vp = await presentEAACredential(
      dcqlRequestURI({ credentials: [q('diploma', EAA_VCT, { multiple: true })] }),
      EAA_VCT,
      credentials,
      {
        ...presentDeps(stub.fetchImpl),
        selection: { credentials: [{ queryId: 'diploma', credentialIndexes: [1, 0] }] },
      },
    );
    const token = submittedVpTokenObject(stub.calls[0]);
    expect(token.diploma).toHaveLength(2);
    const disclosed = (token.diploma as string[]).map((t) =>
      parseSdJwt(t)
        .disclosures.map((d) => d.claimName)
        .sort(),
    );
    expect(disclosed).toEqual([['degree'], ['degree', 'institution']]);
    expect(vp.verifiableCredential).toEqual(token.diploma as string[]);
  });

  test('複数の Query は id ごとのキーになる（必須集合を満たす全 Query）', async () => {
    const stub = createSubmitStub();
    await presentEAACredential(
      dcqlRequestURI({ credentials: [q('a', EAA_VCT), q('b', EAA_VCT)] }),
      EAA_VCT,
      [eaaCredential()],
      presentDeps(stub.fetchImpl),
    );
    expect(Object.keys(submittedVpTokenObject(stub.calls[0])).sort()).toEqual(['a', 'b']);
  });

  test('presentPID も DCQL 形で答える', async () => {
    const stub = createSubmitStub();
    await presentPIDCredential(
      dcqlRequestURI({ credentials: [q('pid', 'urn:eudi:pid:1')] }),
      ['family_name'],
      pidCredential(),
      presentDeps(stub.fetchImpl),
    );
    expect(Object.keys(submittedVpTokenObject(stub.calls[0]))).toEqual(['pid']);
  });

  test('キーが __proto__ でも通常のキーとして載る（Object.prototype を触らない）', async () => {
    const stub = createSubmitStub();
    await presentEAACredential(
      dcqlRequestURI({ credentials: [q('__proto__', EAA_VCT)] }),
      EAA_VCT,
      [eaaCredential()],
      presentDeps(stub.fetchImpl),
    );
    const token = JSON.parse(submittedVpTokenParam(stub.calls[0])) as object;
    expect(Object.hasOwn(token, '__proto__')).toBe(true);
    expect(Object.getPrototypeOf({})).toBe(Object.prototype);
    expect(({} as Record<string, unknown>).diploma).toBeUndefined();
  });
});

describe('DCQL 形の vp_token（direct_post.jwt）', () => {
  test('復号した vp_token も DCQL 形（multiple は配列）で、平文の vp_token パラメータは送らない', async () => {
    const metadata = JSON.stringify(clientMetadata('ECDH-ES'));
    const ok = createSubmitStub();
    await presentEAACredential(
      dcqlRequestURI(
        { credentials: [q('d', EAA_VCT, { multiple: true })] },
        { response_mode: 'direct_post.jwt', client_metadata: metadata },
      ),
      EAA_VCT,
      [eaaCredential()],
      presentDeps(ok.fetchImpl),
    );
    const response = new URLSearchParams(ok.calls[0]?.body ?? '').get('response') as string;
    const payload = JSON.parse(await decryptJwe(response, RECIPIENT_SECRET)) as {
      vp_token: Record<string, unknown>;
    };
    expect(Object.keys(payload.vp_token)).toEqual(['d']);
    expect(Array.isArray(payload.vp_token.d)).toBe(true);
    expect(new URLSearchParams(ok.calls[0]?.body ?? '').has('vp_token')).toBe(false);
  });
});

describe('credential_sets と selection', () => {
  const dcql = {
    credentials: [q('pid', 'urn:eudi:pid:1'), q('dip', EAA_VCT), q('oth', OTHER_VCT)],
    credential_sets: [{ options: [['dip'], ['oth']] }, { options: [['pid']], required: false }],
  };
  const held = () => [eaaOf(OTHER_VCT, { x: 1 }), eaaCredential()];

  /** presentEAA は vctFilter に一致する保持分だけを使うため、複数 vct を使うテストは presentSources 経由の PID で行う。 */
  test('既定: 必須集合は先頭の満たせる選択肢・任意集合なし。署名・送信は 1 回', async () => {
    const stub = createSubmitStub();
    await presentEAACredential(dcqlRequestURI(dcql), EAA_VCT, held(), presentDeps(stub.fetchImpl));
    expect(stub.calls).toHaveLength(1);
    expect(Object.keys(submittedVpTokenObject(stub.calls[0]))).toEqual(['dip']);
  });

  test('先頭の選択肢が満たせなければ、満たせる次の選択肢を既定にする', async () => {
    const stub = createSubmitStub();
    // 保持分に EAA_VCT が無い → vctFilter を OTHER_VCT にして 'oth' だけ満たす。
    await presentEAACredential(
      dcqlRequestURI(dcql),
      OTHER_VCT,
      [eaaOf(OTHER_VCT, { x: 1 })],
      presentDeps(stub.fetchImpl),
    );
    expect(Object.keys(submittedVpTokenObject(stub.calls[0]))).toEqual(['oth']);
  });

  test('選択した任意集合・選択肢が反映される', async () => {
    const stub = createSubmitStub();
    // PID と EAA の両方を使う提示は 1 回の presentPID / presentEAA では作れないので、
    // 任意集合 'pid' を選ぶと PID が無い保持分では範囲外（8035）になることを確かめる。
    const [code, context] = await codeAndReason(() =>
      presentEAACredential(dcqlRequestURI(dcql), EAA_VCT, held(), {
        ...presentDeps(stub.fetchImpl),
        selection: { sets: [{ setIndex: 1, optionIndex: 0 }] },
      }),
    );
    expect(code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect(context).toEqual({ reason: 'selection_out_of_range' });
    expect(stub.calls).toHaveLength(0);
  });

  test('範囲外の selection は 8035 selection_out_of_range で、署名も送信もしない', async () => {
    for (const selection of [
      { sets: [{ setIndex: 7, optionIndex: 0 }] },
      { credentials: [{ queryId: 'dip', credentialIndexes: [9] }] },
      { credentials: [{ queryId: 'ghost', credentialIndexes: [0] }] },
    ]) {
      const stub = createSubmitStub();
      const [code, context] = await codeAndReason(() =>
        presentEAACredential(dcqlRequestURI(dcql), EAA_VCT, held(), {
          ...presentDeps(stub.fetchImpl),
          selection,
        }),
      );
      expect(code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
      expect(context).toEqual({ reason: 'selection_out_of_range' });
      expect(stub.calls).toHaveLength(0);
    }
  });

  test('形の不正な selection は 8035 invalid_selection で、署名も送信もしない', async () => {
    const stub = createSubmitStub();
    const [code, context] = await codeAndReason(() =>
      presentEAACredential(dcqlRequestURI(dcql), EAA_VCT, held(), {
        ...presentDeps(stub.fetchImpl),
        selection: { sets: 'x' } as never,
      }),
    );
    expect(code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect(context).toEqual({ reason: 'invalid_selection' });
    expect(stub.calls).toHaveLength(0);
  });

  test('提示の時点で要求を取り直した結果で selection を確かめ直す（承認後に要求が差し替わっても署名しない）', async () => {
    // 承認時の要求 A: 'dip' / 'oth' のどちらでもよい。ユーザーは 'oth'（optionIndex 1）を選んだ。
    const approvedQuery: DcqlQuery = parseDcqlQuery({
      credentials: [q('dip', EAA_VCT), q('oth', OTHER_VCT)],
      credential_sets: [{ options: [['dip'], ['oth']] }],
    });
    const heldAll = [eaaCredential(), eaaOf(OTHER_VCT, { x: 1 })];
    const approvedPlan = planDcqlPresentation(
      approvedQuery,
      heldAll.map((c) => toQueryableFromSdJwt(c.raw as string)),
    );
    const approved = { sets: [{ setIndex: 0, optionIndex: 1 }] };
    // 承認した選択は要求 A に対して有効。
    expect(resolveDcqlSelection(approvedPlan, approved).presentations[0]?.queryId).toBe('oth');

    // 提示時に取り直した要求 B は選択肢が 1 つだけ（optionIndex 1 は存在しない）。
    const stub = createSubmitStub();
    const [code, context] = await codeAndReason(() =>
      presentEAACredential(
        dcqlRequestURI({
          credentials: [q('dip', EAA_VCT), q('oth', OTHER_VCT)],
          credential_sets: [{ options: [['dip']] }],
        }),
        EAA_VCT,
        heldAll,
        { ...presentDeps(stub.fetchImpl), selection: approved },
      ),
    );
    expect(code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect(context).toEqual({ reason: 'selection_out_of_range' });
    expect(stub.calls).toHaveLength(0);
  });

  test('必須集合を満たせない要求は 8035 no_matching_credential（署名・送信なし。拒否ではなく「マッチしない」の表れ）', async () => {
    const stub = createSubmitStub();
    const [code, context, retriable] = await codeAndReason(() =>
      presentEAACredential(
        dcqlRequestURI({ credentials: [q('oth', OTHER_VCT)] }),
        EAA_VCT,
        [eaaCredential()],
        presentDeps(stub.fetchImpl),
      ),
    );
    expect(code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect(context).toEqual({ reason: 'no_matching_credential' });
    expect(retriable).toBe(false);
    expect(stub.calls).toHaveLength(0);
  });
});

describe('dcql_query を持たない要求の vp_token は変わらない', () => {
  test('どちらも持たない要求: 1 件は素の文字列、selection なしならそのまま', async () => {
    const stub = createSubmitStub();
    await presentEAACredential(
      buildRequestURI(),
      EAA_VCT,
      [eaaCredential()],
      presentDeps(stub.fetchImpl),
    );
    const param = submittedVpTokenParam(stub.calls[0]);
    expect(param.startsWith('{')).toBe(false);
    expect(parseSdJwt(param).keyBinding).toBeString();
  });

  test('どちらも持たない要求: 複数件は JSON の文字列配列', async () => {
    const stub = createSubmitStub();
    await presentEAACredential(
      buildRequestURI(),
      EAA_VCT,
      [eaaCredential(), eaaOf(EAA_VCT, { degree: 'PhD' })],
      presentDeps(stub.fetchImpl),
    );
    const tokens = JSON.parse(submittedVpTokenParam(stub.calls[0])) as unknown;
    expect(Array.isArray(tokens)).toBe(true);
    expect(tokens).toHaveLength(2);
  });

  test('指す先が無い selection は 8035 で拒否する（署名・送信なし。再試行不可）', async () => {
    const stub = createSubmitStub();
    const [code, context, retriable] = await codeAndReason(() =>
      presentEAACredential(buildRequestURI(), EAA_VCT, [eaaCredential()], {
        ...presentDeps(stub.fetchImpl),
        selection: { sets: [{ setIndex: 0, optionIndex: 0 }] },
      }),
    );
    expect(code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect(context).toEqual({ reason: 'selection_out_of_range' });
    expect(retriable).toBe(false);
    expect(stub.calls).toHaveLength(0);
  });

  test('vctFilter に合う保持クレデンシャルが無ければ 8035 no_matching_credential（再試行不可。署名・送信なし）', async () => {
    const stub = createSubmitStub();
    const [code, context, retriable] = await codeAndReason(() =>
      presentEAACredential(
        buildRequestURI(),
        OTHER_VCT,
        [eaaCredential()],
        presentDeps(stub.fetchImpl),
      ),
    );
    expect(code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect(context).toEqual({ reason: 'no_matching_credential' });
    expect(retriable).toBe(false);
    expect(stub.calls).toHaveLength(0);
  });
});

describe('claim_sets で採られなかったクレームは開示されない（#30）', () => {
  const claimSetQuery = (sets: string[][]) => ({
    credentials: [
      {
        ...q('diploma', EAA_VCT),
        claims: [
          { id: 'deg', path: ['degree'] },
          { id: 'inst', path: ['institution'] },
        ],
        claim_sets: sets,
      },
    ],
  });
  const disclosed = (token: string) =>
    parseSdJwt(token)
      .disclosures.map((d) => d.claimName)
      .sort();

  test('同意範囲（全クレーム）に入っていても、採った組に含まれないクレームは Disclosure から外れる', async () => {
    const stub = createSubmitStub();
    // 先頭の組 ['deg'] が満たせるので採られ、'institution' は同意範囲内でも開示されない。
    await presentEAACredential(
      dcqlRequestURI(claimSetQuery([['deg'], ['inst']])),
      EAA_VCT,
      [eaaCredential()],
      presentDeps(stub.fetchImpl),
    );
    expect(disclosed(submittedVpTokenObject(stub.calls[0]).diploma as string)).toEqual(['degree']);
  });

  test('先頭の組を満たせなければ次の組のクレームだけを開示する', async () => {
    const stub = createSubmitStub();
    const onlyInstitution = eaaOf(EAA_VCT, { institution: 'UniRoma' });
    await presentEAACredential(
      dcqlRequestURI(claimSetQuery([['deg'], ['inst']])),
      EAA_VCT,
      [onlyInstitution],
      presentDeps(stub.fetchImpl),
    );
    expect(disclosed(submittedVpTokenObject(stub.calls[0]).diploma as string)).toEqual([
      'institution',
    ]);
  });

  test('claim_sets を持たない要件は従来どおり同意範囲をそのまま開示する', async () => {
    const stub = createSubmitStub();
    await presentEAACredential(
      dcqlRequestURI({
        credentials: [
          {
            ...q('diploma', EAA_VCT),
            claims: [{ path: ['degree'] }],
          },
        ],
      }),
      EAA_VCT,
      [eaaCredential()],
      presentDeps(stub.fetchImpl),
    );
    expect(disclosed(submittedVpTokenObject(stub.calls[0]).diploma as string)).toEqual([
      'degree',
      'institution',
    ]);
  });
});
