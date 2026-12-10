/**
 * 鍵解決（`resolveIssuerVerifierKey` / `resolveSdJwtIssuerKey`）への `verificationTime` の伝達と、
 * `readVerificationTime` の読み取り規則の検証。
 *
 * 構造互換の `DidResolverLike`（`resolveAt` を持たない実装を含む）で、どちらの解決が呼ばれるかを確かめる。
 */

import { describe, expect, it } from 'bun:test';
import { withPollutedPrototypeAsync } from '../../internal/__tests__/prototype-pollution.fixtures.js';
import { ErrorCodes, VericertsError } from '../../internal/errors.js';
import type { DidResolverLike } from '../../internal/identity/bounded-resolver.js';
import type { DIDDocument } from '../../internal/identity/did.js';
import { MethodKey } from '../../internal/identity/method-key.js';
import { readVerificationTime, resolveIssuerVerifierKey } from '../issuer-key.js';

const KEY_DID = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
const AT = '2026-03-01T00:00:00Z';

/** 署名なしの最小 JWT（`iss` だけを持つ。鍵解決は署名を検証しない）。 */
function jwtWithIss(iss: string): string {
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  return `${encode({ alg: 'EdDSA', typ: 'JWT' })}.${encode({ iss })}.AA`;
}

/** 呼び出しを記録する resolver。`withResolveAt` のときだけ `resolveAt` を持つ。 */
function spyResolver(withResolveAt: boolean): { resolver: DidResolverLike; calls: string[] } {
  const calls: string[] = [];
  const key = new MethodKey();
  const resolver: DidResolverLike = {
    resolve: async (did: string): Promise<DIDDocument> => {
      calls.push('resolve');
      return key.resolve(did);
    },
    ...(withResolveAt
      ? {
          resolveAt: async (did: string, validAt: string): Promise<DIDDocument> => {
            calls.push(`resolveAt:${validAt}`);
            return key.resolve(did);
          },
        }
      : {}),
  };
  return { resolver, calls };
}

describe('resolveIssuerVerifierKey: verificationTime の伝達', () => {
  it('verificationTime があり resolveAt を持つ resolver では、iss の解決を resolveAt（その時点）で行う', async () => {
    const { resolver, calls } = spyResolver(true);
    await resolveIssuerVerifierKey(resolver, jwtWithIss(KEY_DID), 'assertionMethod', {
      verificationTime: AT,
    });
    expect(calls).toEqual([`resolveAt:${AT}`]);
  });

  it('verificationTime が無いときは resolveAt を持つ resolver でも resolve（現在時点）で解決する', async () => {
    const { resolver, calls } = spyResolver(true);
    await resolveIssuerVerifierKey(resolver, jwtWithIss(KEY_DID));
    await resolveIssuerVerifierKey(resolver, jwtWithIss(KEY_DID), 'assertionMethod', {});
    expect(calls).toEqual(['resolve', 'resolve']);
  });

  it('resolveAt を持たない構造互換の resolver は、verificationTime があっても従来どおり resolve で動く', async () => {
    const { resolver, calls } = spyResolver(false);
    await resolveIssuerVerifierKey(resolver, jwtWithIss(KEY_DID), 'assertionMethod', {
      verificationTime: AT,
    });
    expect(calls).toEqual(['resolve']);
  });

  it('Object.prototype に resolveAt を汚染しても、持たない resolver は resolve に倒れる', async () => {
    const { resolver, calls } = spyResolver(false);
    const hijacked: string[] = [];

    await withPollutedPrototypeAsync(
      {
        resolveAt: async (did: string) => {
          hijacked.push(did);
          throw new Error('汚染された resolveAt は呼ばれてはならない');
        },
      },
      () =>
        resolveIssuerVerifierKey(resolver, jwtWithIss(KEY_DID), 'assertionMethod', {
          verificationTime: AT,
        }),
    );

    expect(hijacked).toEqual([]);
    expect(calls).toEqual(['resolve']);
  });
});

describe('readVerificationTime', () => {
  it('未指定は undefined、有効な ISO 8601（Z / ±hh:mm）はそのまま返す', () => {
    expect(readVerificationTime({})).toBeUndefined();
    expect(readVerificationTime({ verificationTime: AT })).toBe(AT);
    expect(readVerificationTime({ verificationTime: '2026-03-01T09:00:00+09:00' })).toBe(
      '2026-03-01T09:00:00+09:00',
    );
  });

  it.each([
    '2026-03-01T00:00:00',
    '2026-03-01',
    'yesterday',
    '',
    1,
    null,
  ])('不正な値 %p は 2001 invalid_verification_time', (bad) => {
    let caught: unknown;
    try {
      readVerificationTime({ verificationTime: bad });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(VericertsError);
    expect((caught as VericertsError).code).toBe(ErrorCodes.INVALID_DID);
    expect((caught as VericertsError).context?.reason).toBe('invalid_verification_time');
  });

  it('継承した verificationTime は読まない（own 限定）', async () => {
    const value = await withPollutedPrototypeAsync({ verificationTime: AT }, async () =>
      readVerificationTime({}),
    );
    expect(value).toBeUndefined();
  });
});
