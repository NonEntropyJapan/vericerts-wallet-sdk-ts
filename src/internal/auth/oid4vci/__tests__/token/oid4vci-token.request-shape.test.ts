/**
 * Token Request の `request` 引数の形状検査。
 *
 * `request` がオブジェクトでない呼び出しは呼び出し側のプログラミング誤りなので、8010
 * （`VericertsError`）ではなく原因の分かる `TypeError` で拒否し、送信前に止めることを固定する。
 */

import { afterEach, describe, expect, it } from 'bun:test';
import { VericertsError } from '../../../../errors.js';
import {
  requestTokenAuthorizationCode,
  requestTokenPreAuthorized,
} from '../../token/oid4vci-token.js';
import { type FetchCall, stubFetchOk } from './token-fixtures.js';

const TOKEN_ENDPOINT = 'https://issuer.example.com/token';

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
});

const CASES = [
  ['requestTokenPreAuthorized', requestTokenPreAuthorized],
  ['requestTokenAuthorizationCode', requestTokenAuthorizationCode],
] as const;

describe('Token Request の request 形状検査', () => {
  for (const [name, fn] of CASES) {
    it(`${name}: request がオブジェクトでなければ関数名入りの TypeError で reject し送信しない`, async () => {
      const calls: FetchCall[] = [];
      stubFetchOk(calls);
      for (const request of [undefined, null, 1]) {
        const error = await fn(TOKEN_ENDPOINT, request as never).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(TypeError);
        expect(error).not.toBeInstanceOf(VericertsError);
        expect((error as Error).message).toContain(name);
      }
      expect(calls).toHaveLength(0);
    });
  }
});
