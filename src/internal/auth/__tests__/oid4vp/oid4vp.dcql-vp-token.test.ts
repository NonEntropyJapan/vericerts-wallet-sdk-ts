/**
 * `buildVPToken` / `submitPresentation` の DCQL 形 `vp_token`（OID4VP 1.0 §8.1）と、
 * `matchCredentialsAgainstRequest` の `credential_sets` 対応。
 *
 * 検証内容:
 * - `dcql_query` を持つ要求は Credential Query の `id` をキーとするオブジェクトで答える。`multiple: true` は配列、
 *   `multiple: false` は文字列。旧形（文字列・文字列配列）は返さない。
 * - `credentialQueryId` を決められない / クエリに無い / `multiple: false` に複数 → 8035 で、1 件も署名しない。
 * - `dcql_query` を持たない要求（PEx・どちらも無い）は従来どおり。
 * - `submitPresentation` は DCQL 形を `direct_post` の `vp_token` と `direct_post.jwt` の JWE ペイロードに載せる。
 * - `matchCredentialsAgainstRequest` は `credential_sets` を持つクエリで必須集合を満たせなければ空を返し、
 *   シグネチャ・戻り値は変わらない。
 */

import { describe, expect, it } from 'bun:test';
import type { VerifiableCredential } from '../../../credential/vc/vc.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { parseDcqlQuery } from '../../dcql/dcql.js';
import {
  buildSdJwtVc,
  holderSigner,
} from '../../eudi/presentation/__tests__/presentation-fixtures.js';
import { matchCredentialsAgainstRequest } from '../../match-credentials/index.js';
import { buildVPToken, type SdJwtPresentationInput } from '../../oid4vp/oid4vp.js';
import {
  RESPONSE_MODE_DIRECT_POST,
  RESPONSE_MODE_DIRECT_POST_JWT,
  submitPresentation,
} from '../../oid4vp/oid4vp-submit.js';
import type { DcqlVpToken } from '../../oid4vp/vp-token.js';
import type { PresentationRequest } from '../../request.js';
import {
  clientMetadata,
  decryptJwe,
  RECIPIENT_SECRET,
} from './direct-post-jwt/direct-post-jwt.fixtures.js';

const SD = 'dc+sd-jwt';
const VCT_A = 'urn:test:a:1';
const VCT_B = 'urn:test:b:1';

const query = (extra: Record<string, unknown> = {}) =>
  parseDcqlQuery({
    credentials: [
      { id: 'one', format: SD, meta: { vct_values: [VCT_A] } },
      { id: 'many', format: SD, multiple: true, meta: { vct_values: [VCT_B] } },
    ],
    ...extra,
  });

function request(overrides: Partial<PresentationRequest> = {}): PresentationRequest {
  return {
    responseType: 'vp_token',
    clientId: 'https://verifier.example.com',
    responseMode: RESPONSE_MODE_DIRECT_POST,
    responseUri: 'https://verifier.example.com/callback',
    nonce: 'n-0S6_WzA2Mj-0123456789',
    state: 'state-1',
    dcqlQuery: query(),
    ...overrides,
  };
}

function input(vct: string, credentialQueryId?: string): SdJwtPresentationInput {
  return {
    format: SD,
    sdJwt: buildSdJwtVc(vct, { n: 1 }),
    disclosedClaims: ['n'],
    signer: holderSigner(),
    ...(credentialQueryId !== undefined ? { credentialQueryId } : {}),
  };
}

function expectReason(run: () => unknown, reason: string): void {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    expect((error as VericertsError).code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect((error as VericertsError).context).toEqual({ reason });
    // 要求と入力の食い違いが原因で、同じ入力で再試行しても通らない。
    expect((error as VericertsError).retriable).toBe(false);
    return;
  }
  throw new Error('should throw');
}

describe('buildVPToken: dcql_query には DCQL 形で答える', () => {
  it('Credential Query の id をキーにし、multiple: true は配列・false は文字列', () => {
    const token = buildVPToken(request(), [
      input(VCT_A, 'one'),
      input(VCT_B, 'many'),
      input(VCT_B, 'many'),
    ]) as DcqlVpToken;
    expect(Object.keys(token)).toEqual(['one', 'many']);
    expect(typeof token.one).toBe('string');
    expect(Array.isArray(token.many)).toBe(true);
    expect(token.many).toHaveLength(2);
  });

  it('multiple: true は 1 件でも配列', () => {
    const token = buildVPToken(request(), [input(VCT_B, 'many')]) as DcqlVpToken;
    expect(token.many).toHaveLength(1);
    expect(Array.isArray(token.many)).toBe(true);
  });

  it('要件が 1 件のクエリでは credentialQueryId を省略でき、その id がキーになる', () => {
    const single = request({
      dcqlQuery: parseDcqlQuery({ credentials: [{ id: 'only', format: SD }] }),
    });
    const token = buildVPToken(single, [input(VCT_A)]) as DcqlVpToken;
    expect(Object.keys(token)).toEqual(['only']);
  });

  it('決められない id（複数要件で省略）・クエリに無い id・multiple: false に複数 → 8035、署名は 1 件もしない', () => {
    expectReason(() => buildVPToken(request(), [input(VCT_A)]), 'credential_query_unresolved');
    expectReason(
      () => buildVPToken(request(), [input(VCT_A, 'ghost')]),
      'credential_query_unknown',
    );
    expectReason(
      () => buildVPToken(request(), [input(VCT_A, 'one'), input(VCT_A, 'one')]),
      'multiple_not_allowed',
    );
  });

  it('dcql_query を持たない要求は従来どおり（1 件は文字列、複数は文字列配列）', () => {
    const plain = request({ dcqlQuery: undefined });
    delete (plain as { dcqlQuery?: unknown }).dcqlQuery;
    expect(typeof buildVPToken(plain, [input(VCT_A)])).toBe('string');
    const many = buildVPToken(plain, [input(VCT_A), input(VCT_B)]);
    expect(Array.isArray(many)).toBe(true);
    expect(many).toHaveLength(2);
  });

  it('presentation_definition の要求は従来どおり', () => {
    const pex = request({ presentationDefinition: { id: 'pd', input_descriptors: [] } });
    delete (pex as { dcqlQuery?: unknown }).dcqlQuery;
    expect(typeof buildVPToken(pex, [input(VCT_A)])).toBe('string');
  });

  it('dcqlQuery を継承で持つだけの要求（Object.prototype 汚染）では DCQL 形にならない', () => {
    const proto = Object.prototype as unknown as Record<string, unknown>;
    proto.dcqlQuery = query();
    try {
      const plain = request();
      delete (plain as { dcqlQuery?: unknown }).dcqlQuery;
      expect(typeof buildVPToken(plain, [input(VCT_A)])).toBe('string');
    } finally {
      delete proto.dcqlQuery;
    }
  });
});

describe('submitPresentation: DCQL 形の vp_token を送る', () => {
  const token: DcqlVpToken = { one: 'tok-1', many: ['tok-2', 'tok-3'] };

  it('direct_post: vp_token は JSON オブジェクトの文字列', async () => {
    let body = '';
    await submitPresentation(request(), token, {
      fetchImpl: async (_url, init) => {
        body = init.body;
        return new Response('', { status: 200 });
      },
    });
    expect(JSON.parse(new URLSearchParams(body).get('vp_token') as string)).toEqual(token);
  });

  it('direct_post.jwt: JWE ペイロードの vp_token が JSON オブジェクト（旧形ではない）', async () => {
    let body = '';
    await submitPresentation(
      request({
        responseMode: RESPONSE_MODE_DIRECT_POST_JWT,
        clientMetadata: clientMetadata('ECDH-ES'),
      }),
      token,
      {
        fetchImpl: async (_url, init) => {
          body = init.body;
          return new Response('', { status: 200 });
        },
      },
    );
    const response = new URLSearchParams(body).get('response') as string;
    const payload = JSON.parse(await decryptJwe(response, RECIPIENT_SECRET)) as {
      vp_token: unknown;
    };
    expect(payload.vp_token).toEqual(token);
  });

  it('既存の形（文字列・文字列配列）の送信は変わらない', async () => {
    const bodies: string[] = [];
    const fetchImpl = async (_url: string, init: { body: string }) => {
      bodies.push(init.body);
      return new Response('', { status: 200 });
    };
    await submitPresentation(request(), 'single', { fetchImpl });
    await submitPresentation(request(), ['a', 'b'], { fetchImpl });
    expect(new URLSearchParams(bodies[0]).get('vp_token')).toBe('single');
    expect(new URLSearchParams(bodies[1]).get('vp_token')).toBe('["a","b"]');
  });
});

describe('matchCredentialsAgainstRequest: credential_sets', () => {
  const vc = (type: string): VerifiableCredential =>
    ({
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      id: `urn:vc:${type}`,
      type: ['VerifiableCredential', type],
      issuer: 'did:example:issuer',
      credentialSubject: { id: 'did:example:holder' },
    }) as unknown as VerifiableCredential;

  const sets = (required: boolean) =>
    parseDcqlQuery({
      credentials: [
        { id: 'a', format: 'jwt_vc_json', meta: { type_values: [['A']] } },
        { id: 'b', format: 'jwt_vc_json', meta: { type_values: [['B']] } },
      ],
      credential_sets: [
        { options: [['a']], required },
        { options: [['b']], required: false },
      ],
    });

  it('必須集合を満たせなければ空（拒否ではなく「マッチしない」）', async () => {
    const result = await matchCredentialsAgainstRequest(request({ dcqlQuery: sets(true) }), [
      vc('B'),
    ]);
    expect(result).toEqual([]);
  });

  it('満たせれば、提示に使い得る Credential Query の候補を返す（任意集合の候補も含む）', async () => {
    const held = [vc('A'), vc('B'), vc('C')];
    const result = await matchCredentialsAgainstRequest(request({ dcqlQuery: sets(true) }), held);
    expect(result).toEqual([held[0] as VerifiableCredential, held[1] as VerifiableCredential]);
  });

  it('credential_sets を持たないクエリは従来どおり（いずれかの要件を満たす VC）', async () => {
    const plain = parseDcqlQuery({
      credentials: [{ id: 'a', format: 'jwt_vc_json', meta: { type_values: [['A']] } }],
    });
    const held = [vc('C'), vc('A')];
    expect(await matchCredentialsAgainstRequest(request({ dcqlQuery: plain }), held)).toEqual([
      held[1] as VerifiableCredential,
    ]);
  });
});
