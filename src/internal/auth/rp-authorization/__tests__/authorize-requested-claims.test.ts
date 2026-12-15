/**
 * `authorizeRequestedClaims` / `requestedClaimsOf` の単体テスト。
 *
 * 固定するのは次の 4 点。
 * 1. 認可スコープを持たない要求は判定せず（`applied: false`）、拒否もしない。
 * 2. 認可スコープを持つ要求は fail-closed。空スコープは「スコープ無し」ではなく「全属性が未認可」。
 * 3. 拒否コードは属性 / category が 10310、purpose のみが 10311。
 * 4. 要求 claim の命名（`<vct>:<path[0]>`）・purpose・category の既定。
 */

import { describe, expect, it } from 'bun:test';
import { withPollutedPrototype } from '../../../__tests__/prototype-pollution.fixtures.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import type { RpAuthorizedScope } from '../../../trust/rp-access/index.js';
import type { DcqlQuery } from '../../dcql/dcql.js';
import type { PresentationRequest } from '../../request-common.js';
import {
  authorizeRequestedClaims,
  DEFAULT_REQUESTED_CLAIM_CATEGORY,
  requestedClaimsOf,
} from '../authorize-requested-claims.js';

const PID = 'urn:eudi:pid:1';

function dcql(
  claims: readonly (readonly (string | number | null)[])[],
  vcts: readonly string[] | null = [PID],
): DcqlQuery {
  return {
    credentials: [
      {
        id: 'pid',
        format: 'dc+sd-jwt',
        ...(vcts !== null ? { meta: { vct_values: vcts } } : {}),
        claims: claims.map((path) => ({ path })),
      },
    ],
  };
}

function requestOf(
  dcqlQuery: DcqlQuery | undefined,
  extra: Partial<PresentationRequest> = {},
): PresentationRequest {
  return {
    responseType: 'vp_token',
    clientId: 'https://verifier.example.com',
    responseMode: 'direct_post',
    responseUri: 'https://verifier.example.com/cb',
    nonce: 'n-0S6_WzA2Mj-0123456789',
    state: 'state',
    ...(dcqlQuery !== undefined ? { dcqlQuery } : {}),
    ...extra,
  };
}

function scopeOf(partial: Partial<RpAuthorizedScope>): RpAuthorizedScope {
  return { attributes: [], purposes: [], categories: [], ...partial };
}

function codeOf(run: () => unknown): { code: string; context: unknown } {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    return {
      code: (error as VericertsError).code,
      context: (error as VericertsError).context,
    };
  }
  throw new Error('should have thrown');
}

describe('authorizeRequestedClaims: 認可スコープが無い要求', () => {
  it('どんな claim を要求しても判定せず（applied: false）、拒否しない', () => {
    const request = requestOf(dcql([['family_name'], ['anything_else']]));
    expect(authorizeRequestedClaims(request)).toEqual({ applied: false });
  });

  it('dcql_query を持たない要求も applied: false', () => {
    expect(authorizeRequestedClaims(requestOf(undefined))).toEqual({
      applied: false,
    });
  });

  it('Object.prototype.rpAuthorizedScope の汚染値を認可スコープに採らない', () => {
    const request = requestOf(dcql([['family_name']]));
    const result = withPollutedPrototype({ rpAuthorizedScope: scopeOf({ attributes: [] }) }, () =>
      authorizeRequestedClaims(request),
    );
    expect(result).toEqual({ applied: false });
  });
});

describe('authorizeRequestedClaims: 認可スコープを持つ要求（fail-closed）', () => {
  it('要求 claim がすべてスコープ内なら applied: true で通る', () => {
    const request = requestOf(dcql([['family_name'], ['birth_date']]), {
      rpAuthorizedScope: scopeOf({
        attributes: [`${PID}:family_name`, `${PID}:birth_date`],
      }),
    });
    expect(authorizeRequestedClaims(request)).toEqual({ applied: true });
  });

  it('スコープ外の claim が 1 つでもあれば 10310 で拒否し、context には claim 名だけを載せる', () => {
    const request = requestOf(dcql([['family_name'], ['birth_date']]), {
      rpAuthorizedScope: scopeOf({ attributes: [`${PID}:family_name`] }),
    });
    const failure = codeOf(() => authorizeRequestedClaims(request));
    expect(failure.code).toBe(ErrorCodes.RP_ACCESS_SCOPE_VIOLATION);
    expect(failure.context).toEqual({ claimPaths: [`${PID}:birth_date`] });
  });

  it('空スコープ（attributes ゼロ）は「スコープ無し」ではなく全 claim 未認可で拒否する', () => {
    const request = requestOf(dcql([['family_name']]), {
      rpAuthorizedScope: scopeOf({}),
    });
    expect(codeOf(() => authorizeRequestedClaims(request)).code).toBe(
      ErrorCodes.RP_ACCESS_SCOPE_VIOLATION,
    );
  });

  it('vct が違えば同名 claim も未認可（修飾名で突き合わせる）', () => {
    const request = requestOf(dcql([['family_name']], ['urn:eudi:other:1']), {
      rpAuthorizedScope: scopeOf({ attributes: [`${PID}:family_name`] }),
    });
    expect(codeOf(() => authorizeRequestedClaims(request)).code).toBe(
      ErrorCodes.RP_ACCESS_SCOPE_VIOLATION,
    );
  });

  it('vct_values が複数なら全件が認可されている必要がある', () => {
    const scope = scopeOf({ attributes: [`${PID}:family_name`] });
    const both = requestOf(dcql([['family_name']], [PID, 'urn:eudi:other:1']), {
      rpAuthorizedScope: scope,
    });
    expect(codeOf(() => authorizeRequestedClaims(both)).context).toEqual({
      claimPaths: ['urn:eudi:other:1:family_name'],
    });
  });

  it('purpose 不一致のみなら 10311', () => {
    const request = requestOf(dcql([['family_name']]), {
      purpose: 'marketing',
      rpAuthorizedScope: scopeOf({
        attributes: [`${PID}:family_name`],
        purposes: ['identification'],
        categories: [DEFAULT_REQUESTED_CLAIM_CATEGORY],
      }),
    });
    expect(codeOf(() => authorizeRequestedClaims(request)).code).toBe(
      ErrorCodes.RP_ACCESS_PURPOSE_VIOLATION,
    );
  });

  it('証明書が purposes を宣言していて要求に purpose が無ければ拒否（10311）', () => {
    const request = requestOf(dcql([['family_name']]), {
      rpAuthorizedScope: scopeOf({
        attributes: [`${PID}:family_name`],
        purposes: ['identification'],
      }),
    });
    expect(codeOf(() => authorizeRequestedClaims(request)).code).toBe(
      ErrorCodes.RP_ACCESS_PURPOSE_VIOLATION,
    );
  });

  it('証明書が purposes を宣言していなければ purpose 無しでも通る（無制約）', () => {
    const request = requestOf(dcql([['family_name']]), {
      rpAuthorizedScope: scopeOf({ attributes: [`${PID}:family_name`] }),
    });
    expect(authorizeRequestedClaims(request)).toEqual({ applied: true });
  });

  it('宣言された purpose と一致すれば通る', () => {
    const request = requestOf(dcql([['family_name']]), {
      purpose: 'identification',
      rpAuthorizedScope: scopeOf({
        attributes: [`${PID}:family_name`],
        purposes: ['identification'],
      }),
    });
    expect(authorizeRequestedClaims(request)).toEqual({ applied: true });
  });

  it('category は既定 other。証明書が categories を宣言して other を含まなければ 10310', () => {
    const attributes = [`${PID}:family_name`];
    const denied = requestOf(dcql([['family_name']]), {
      rpAuthorizedScope: scopeOf({
        attributes,
        categories: ['identification'],
      }),
    });
    expect(codeOf(() => authorizeRequestedClaims(denied)).code).toBe(
      ErrorCodes.RP_ACCESS_SCOPE_VIOLATION,
    );
    const allowed = requestOf(dcql([['family_name']]), {
      rpAuthorizedScope: scopeOf({
        attributes,
        categories: ['identification', 'other'],
      }),
    });
    expect(authorizeRequestedClaims(allowed)).toEqual({ applied: true });
  });

  it('属性と purpose の両方が違えば 10310 を優先する', () => {
    const request = requestOf(dcql([['birth_date']]), {
      purpose: 'marketing',
      rpAuthorizedScope: scopeOf({
        attributes: [`${PID}:family_name`],
        purposes: ['identification'],
      }),
    });
    expect(codeOf(() => authorizeRequestedClaims(request)).code).toBe(
      ErrorCodes.RP_ACCESS_SCOPE_VIOLATION,
    );
  });
});

describe('requestedClaimsOf', () => {
  it('path[0] を vct で修飾し、purpose 未宣言は空文字・category は other・重複は 1 件', () => {
    const request = requestOf(dcql([['address', 'street_address'], ['address'], ['family_name']]));
    expect(requestedClaimsOf(request)).toEqual([
      { claimPath: `${PID}:address`, purpose: '', category: 'other' },
      { claimPath: `${PID}:family_name`, purpose: '', category: 'other' },
    ]);
  });

  it('vct_values が無い要求は path[0] のみ。文字列でない path[0] は対象にしない', () => {
    const request = requestOf(dcql([['family_name'], [null], [0]], null), {
      purpose: 'identification',
    });
    expect(requestedClaimsOf(request)).toEqual([
      {
        claimPath: 'family_name',
        purpose: 'identification',
        category: 'other',
      },
    ]);
  });

  it('W3C VC の path は credentialSubject の次の要素を属性名にする', () => {
    const request = requestOf(dcql([['credentialSubject', 'name'], ['credentialSubject']], null));
    expect(requestedClaimsOf(request)).toEqual([
      { claimPath: 'name', purpose: '', category: 'other' },
    ]);
  });

  it('dcql_query を持たない要求は空', () => {
    expect(requestedClaimsOf(requestOf(undefined))).toEqual([]);
  });
});
