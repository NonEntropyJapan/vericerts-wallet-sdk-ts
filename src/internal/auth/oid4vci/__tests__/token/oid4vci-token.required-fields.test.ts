/**
 * Token Request の必須フィールド検査。
 *
 * pre-authorized_code 経路の `preAuthorizedCode`、authorization_code 経路の `code` /
 * `codeVerifier` が own の非空文字列でない `request` は、`pre-authorized_code=undefined` /
 * `code=undefined` のような値を AS へ送らず、送信前に 8010（`TOKEN_REQUEST_FAILED`）で拒否する。
 * pre-authorized_code は Credential Offer、認可コードは認可応答（いずれも Issuer / AS 由来の外部入力）を
 * そのまま渡す引数なので、外部入力の不正として `TypeError` ではなく `VericertsError` とする。
 * `Object.prototype` に仕込まれた継承値も必須フィールドとして採用しない（own 限定で読む）。
 *
 * 既存の token テストに足さず新ファイルにしているのは、`.linterly.yml` の 1 ファイル 300 行上限のため。
 */

import { afterEach, describe, expect, it } from 'bun:test';
import { withPollutedPrototypeAsync } from '../../../../__tests__/prototype-pollution.fixtures.js';
import { ErrorCodes, VericertsError } from '../../../../errors.js';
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

/** 送信前に 8010 で拒否され、fetch が呼ばれないことを確かめる。 */
async function expectRejectedBeforeSend(call: () => Promise<unknown>): Promise<void> {
  const calls: FetchCall[] = [];
  stubFetchOk(calls);
  const error = await call().catch((e: unknown) => e);
  expect(error).toBeInstanceOf(VericertsError);
  expect((error as VericertsError).code).toBe(ErrorCodes.TOKEN_REQUEST_FAILED);
  expect(calls).toHaveLength(0);
}

const INVALID_PRE_AUTH_REQUESTS: ReadonlyArray<readonly [string, unknown]> = [
  ['空オブジェクト', {}],
  ['配列', []],
  ['空文字', { preAuthorizedCode: '' }],
  ['明示的な undefined', { preAuthorizedCode: undefined }],
  ['非文字列', { preAuthorizedCode: 1 }],
];

const INVALID_AUTH_CODE_REQUESTS: ReadonlyArray<readonly [string, unknown]> = [
  ['空オブジェクト', {}],
  ['配列', []],
  ['codeVerifier 欠落', { code: 'auth-code' }],
  ['code 欠落', { codeVerifier: 'verifier' }],
  ['code が空文字', { code: '', codeVerifier: 'verifier' }],
  ['codeVerifier が空文字', { code: 'auth-code', codeVerifier: '' }],
  ['code が非文字列', { code: 1, codeVerifier: 'verifier' }],
  ['codeVerifier が非文字列', { code: 'auth-code', codeVerifier: 1 }],
  ['codeVerifier が明示的な undefined', { code: 'auth-code', codeVerifier: undefined }],
];

describe('requestTokenPreAuthorized の必須フィールド検査', () => {
  for (const [label, request] of INVALID_PRE_AUTH_REQUESTS) {
    it(`preAuthorizedCode が不正（${label}）なら送信前に 8010 で拒否する`, async () => {
      await expectRejectedBeforeSend(() =>
        requestTokenPreAuthorized(TOKEN_ENDPOINT, request as never),
      );
    });
  }

  it('Object.prototype 由来の preAuthorizedCode を採用しない', async () => {
    await expectRejectedBeforeSend(() =>
      withPollutedPrototypeAsync({ preAuthorizedCode: 'attacker-code' }, () =>
        requestTokenPreAuthorized(TOKEN_ENDPOINT, {} as never),
      ),
    );
  });

  it('own の非空文字列なら pre-authorized_code として送る', async () => {
    const calls: FetchCall[] = [];
    stubFetchOk(calls);
    await requestTokenPreAuthorized(TOKEN_ENDPOINT, { preAuthorizedCode: 'pre-code' });
    expect(calls[0]?.body.get('pre-authorized_code')).toBe('pre-code');
  });
});

describe('requestTokenAuthorizationCode の必須フィールド検査', () => {
  for (const [label, request] of INVALID_AUTH_CODE_REQUESTS) {
    it(`code / codeVerifier が不正（${label}）なら送信前に 8010 で拒否する`, async () => {
      await expectRejectedBeforeSend(() =>
        requestTokenAuthorizationCode(TOKEN_ENDPOINT, request as never),
      );
    });
  }

  it('Object.prototype 由来の code を採用しない（codeVerifier は own で渡す）', async () => {
    await expectRejectedBeforeSend(() =>
      withPollutedPrototypeAsync({ code: 'attacker-code' }, () =>
        requestTokenAuthorizationCode(TOKEN_ENDPOINT, { codeVerifier: 'verifier' } as never),
      ),
    );
  });

  it('Object.prototype 由来の codeVerifier を採用しない（code は own で渡す）', async () => {
    await expectRejectedBeforeSend(() =>
      withPollutedPrototypeAsync({ codeVerifier: 'attacker-verifier' }, () =>
        requestTokenAuthorizationCode(TOKEN_ENDPOINT, { code: 'auth-code' } as never),
      ),
    );
  });

  it('own の非空文字列なら code / code_verifier として送る', async () => {
    const calls: FetchCall[] = [];
    stubFetchOk(calls);
    await requestTokenAuthorizationCode(TOKEN_ENDPOINT, {
      code: 'auth-code',
      codeVerifier: 'verifier',
    });
    expect(calls[0]?.body.get('code')).toBe('auth-code');
    expect(calls[0]?.body.get('code_verifier')).toBe('verifier');
  });
});
