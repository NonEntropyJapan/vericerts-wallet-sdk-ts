/**
 * `matchCredentialsAgainstRequest` の `credential_sets` 分岐（OID4VP §6.4.2）。
 *
 * 検証内容:
 * - 必須集合を満たせなければ、他の Query に一致する VC があっても空配列。
 * - 必須集合は満たせる選択肢に含まれる Query の候補だけを返す（満たせない選択肢にしか現れない Query の候補は返さない）。
 * - 任意集合は、満たせる選択肢を持つときだけ候補に加わる。満たせなくても全体を空にしない。任意集合のみでも成立する。
 * - どの集合の選択肢からも参照されない Query の候補は返さない。
 * - 返す候補は保持順（重複なし）で、同じ Query に複数の VC が一致すれば全件返す。
 * - `selectMatchingCredentials` も同じ要求で同じ VC を選び、`matches` は選んだ Query のものだけを返す。
 */

import { describe, expect, it } from 'bun:test';
import type { VerifiableCredential } from '../../../credential/index.js';
import { parseDcqlQuery } from '../../dcql/dcql.js';
import { matchCredentialsAgainstRequest } from '../../match-credentials/index.js';
import { selectMatchingCredentials, toQueryableFromVc } from '../../matcher.js';
import type { PresentationRequest } from '../../request.js';

function makeVc(id: string, name: string): VerifiableCredential {
  return {
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    type: ['VerifiableCredential'],
    issuer: 'did:example:issuer',
    credentialSubject: { name },
    issuanceDate: '2025-01-01T00:00:00Z',
    id,
  };
}

/** `name` が一致する VC だけに当たる Credential Query。 */
const queryFor = (id: string, name: string) => ({
  id,
  format: 'jwt_vc_json',
  claims: [{ path: ['credentialSubject', 'name'], values: [name] }],
});

const credentials = [
  queryFor('a', 'Alice'),
  queryFor('b', 'Bob'),
  queryFor('c', 'Carol'),
  queryFor('z', 'Zed'),
];

const alice = makeVc('urn:vc:alice', 'Alice');
const bob = makeVc('urn:vc:bob', 'Bob');
const carol = makeVc('urn:vc:carol', 'Carol');

function request(credentialSets: readonly Record<string, unknown>[]): PresentationRequest {
  return {
    responseType: 'vp_token',
    clientId: 'https://verifier.example.com',
    responseMode: 'direct_post',
    responseUri: 'https://verifier.example.com/cb',
    nonce: 'n-0S6_WzA2Mj-0123456789',
    state: 'st',
    dcqlQuery: parseDcqlQuery({ credentials, credential_sets: credentialSets }),
  };
}

const ids = (vcs: readonly VerifiableCredential[]): (string | undefined)[] =>
  vcs.map((vc) => vc.id);

describe('matchCredentialsAgainstRequest: credential_sets', () => {
  it('必須集合を満たせなければ、他の Query に一致する VC があっても空配列', async () => {
    // 唯一の選択肢が a と z を要求し、z に一致する VC が無い。
    const result = await matchCredentialsAgainstRequest(request([{ options: [['a', 'z']] }]), [
      alice,
      bob,
    ]);
    expect(result).toEqual([]);
  });

  it('必須集合の 1 つが満たせなければ、満たせる別の必須集合があっても空配列', async () => {
    const result = await matchCredentialsAgainstRequest(
      request([{ options: [['a']] }, { options: [['z']] }]),
      [alice, bob],
    );
    expect(result).toEqual([]);
  });

  it('満たせる選択肢に含まれる Query の候補だけを返す（満たせない選択肢にだけ現れる Query は返さない）', async () => {
    // 選択肢 0（a + z）は満たせず、選択肢 1（b）は満たせる。Alice は満たせない選択肢にしか現れない。
    const result = await matchCredentialsAgainstRequest(
      request([{ options: [['a', 'z'], ['b']] }]),
      [alice, bob, carol],
    );
    expect(ids(result)).toEqual(['urn:vc:bob']);
  });

  it('満たせる選択肢が複数あれば、そのすべての Query の候補を保持順で返す', async () => {
    const result = await matchCredentialsAgainstRequest(request([{ options: [['c'], ['a']] }]), [
      alice,
      bob,
      carol,
    ]);
    expect(ids(result)).toEqual(['urn:vc:alice', 'urn:vc:carol']);
  });

  it('同じ Query に複数の VC が一致すれば全件を重複なく返す', async () => {
    const alice2 = makeVc('urn:vc:alice2', 'Alice');
    const result = await matchCredentialsAgainstRequest(
      request([{ options: [['a'], ['a', 'b']] }]),
      [alice, alice2, bob],
    );
    expect(ids(result)).toEqual(['urn:vc:alice', 'urn:vc:alice2', 'urn:vc:bob']);
  });

  it('満たせる任意集合の候補は加わる', async () => {
    const result = await matchCredentialsAgainstRequest(
      request([{ options: [['a']] }, { options: [['b']], required: false }]),
      [alice, bob, carol],
    );
    expect(ids(result)).toEqual(['urn:vc:alice', 'urn:vc:bob']);
  });

  it('満たせない任意集合は全体を空にせず、その候補も加わらない', async () => {
    const result = await matchCredentialsAgainstRequest(
      request([{ options: [['a']] }, { options: [['z']], required: false }]),
      [alice, bob],
    );
    expect(ids(result)).toEqual(['urn:vc:alice']);
  });

  it('任意集合のみのクエリは、満たせる選択肢の候補を返す', async () => {
    const result = await matchCredentialsAgainstRequest(
      request([{ options: [['b']], required: false }]),
      [alice, bob],
    );
    expect(ids(result)).toEqual(['urn:vc:bob']);
  });

  it('任意集合のみで何も満たせなければ空配列', async () => {
    const result = await matchCredentialsAgainstRequest(
      request([{ options: [['z']], required: false }]),
      [alice, bob],
    );
    expect(result).toEqual([]);
  });

  it('どの集合の選択肢にも参照されない Query の候補は返さない', async () => {
    // b・c の Query は定義されていて Bob・Carol も一致するが、credential_sets は a だけを参照する。
    const result = await matchCredentialsAgainstRequest(request([{ options: [['a']] }]), [
      alice,
      bob,
      carol,
    ]);
    expect(ids(result)).toEqual(['urn:vc:alice']);
  });
});

describe('selectMatchingCredentials: credential_sets（matchCredentialsAgainstRequest と同じ結果）', () => {
  const held = [alice, bob, carol, makeVc('urn:vc:alice2', 'Alice')];

  const scenarios: readonly [string, readonly Record<string, unknown>[]][] = [
    ['必須集合を満たせない', [{ options: [['a', 'z']] }]],
    ['満たせない選択肢と満たせる選択肢', [{ options: [['a', 'z'], ['b']] }]],
    ['満たせる選択肢が複数', [{ options: [['c'], ['a']] }]],
    ['必須集合 + 満たせる任意集合', [{ options: [['a']] }, { options: [['b']], required: false }]],
    [
      '必須集合 + 満たせない任意集合',
      [{ options: [['a']] }, { options: [['z']], required: false }],
    ],
    ['任意集合のみで満たせない', [{ options: [['z']], required: false }]],
    ['参照されない Query は返さない', [{ options: [['a']] }]],
  ];

  for (const [name, sets] of scenarios) {
    it(`${name}: 選ぶ VC が一致する`, async () => {
      const req = request(sets);
      const expected = await matchCredentialsAgainstRequest(req, held);
      const selected = selectMatchingCredentials(
        req.dcqlQuery as NonNullable<PresentationRequest['dcqlQuery']>,
        held.map((vc) => toQueryableFromVc(vc)),
      );
      expect(selected.matchedIndexes.map((index) => held[index]?.id)).toEqual(ids(expected));
    });
  }

  it('matches は満たせる選択肢に含まれる Query のものだけで、claim の path も載る', () => {
    const req = request([{ options: [['a', 'z'], ['b']] }]);
    const { matches, matchedIndexes } = selectMatchingCredentials(
      req.dcqlQuery as NonNullable<PresentationRequest['dcqlQuery']>,
      held.map((vc) => toQueryableFromVc(vc)),
    );
    expect(matches.map((match) => [match.queryId, match.credentialId])).toEqual([
      ['b', 'urn:vc:bob'],
    ]);
    expect(matches[0]?.matchedClaims).toEqual(['credentialSubject.name']);
    expect(matches[0]?.matchedClaimPaths).toEqual([['credentialSubject', 'name']]);
    expect(matchedIndexes).toEqual([1]);
  });

  it('必須集合を満たせなければ matches も空（他の Query に一致する VC があっても）', () => {
    const req = request([{ options: [['a', 'z']] }]);
    expect(
      selectMatchingCredentials(
        req.dcqlQuery as NonNullable<PresentationRequest['dcqlQuery']>,
        held.map((vc) => toQueryableFromVc(vc)),
      ),
    ).toEqual({ matches: [], matchedIndexes: [] });
  });
});
