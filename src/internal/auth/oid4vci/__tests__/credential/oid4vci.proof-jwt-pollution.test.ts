/**
 * `requestCredential` が `proofJwt` を省略した呼び出しで、`Object.prototype.proofJwt` の汚染値を署名済み proof として
 * 送らないこと（送信層を `send.ts` へ分けても own 限定読みを保つ回帰テスト）。
 */

import { describe, expect, test } from 'bun:test';
import { withPollutedPrototypeAsync } from '../../../../__tests__/prototype-pollution.fixtures.js';
import type { FetchLike } from '../../../../fetch-di.js';
import { type RequestCredentialOptions, requestCredential } from '../../oid4vci.js';

describe('requestCredential / proofJwt の汚染', () => {
  test('proofJwt を省略すると、汚染値を送らず 8020（invalid_proof）で拒否する（通信しない）', async () => {
    let calls = 0;
    const fetchImpl: FetchLike = async () => {
      calls += 1;
      return new Response('{}', { status: 200 });
    };
    const omitted = {
      credentialEndpoint: 'https://issuer.example.com/credential',
      accessToken: 'token',
      format: 'dc+sd-jwt',
      credentialDefinition: { type: ['T'] },
      fetchImpl,
    } as unknown as RequestCredentialOptions;

    const error = await withPollutedPrototypeAsync({ proofJwt: 'attacker.proof.jwt' }, async () =>
      requestCredential(omitted).then(
        () => undefined,
        (e: { code?: string; context?: { reason?: string } }) => e,
      ),
    );

    expect(error?.code).toBe('8020');
    expect(error?.context?.reason).toBe('invalid_proof');
    expect(calls).toBe(0);
  });
});
