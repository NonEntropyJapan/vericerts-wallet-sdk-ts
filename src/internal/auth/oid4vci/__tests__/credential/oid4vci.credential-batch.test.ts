/**
 * Batch Credential Request / Response（`requestBatchCredentials` / `parseBatchCredentialResponse`）と、
 * 単一・Batch が共有する送信層（`credential-wire/send.ts`）の回帰テスト。
 *
 * - 応答: `credentials` が 1 要素以上の配列だけを受理し、旧 `credential` / `transaction_id`（遅延発行）との併存・空配列・
 *   不正要素は 8020。並びは応答のまま返す。
 * - 送信: HTTPS 以外は通信せず 8020、HTTP エラー・リダイレクトは 8020、通信失敗は 3004、DPoP 束縛トークンで
 *   proof が無ければ通信しない（単一発行と同じ規則）。
 * - 本文は呼び出し側が組み立てた文字列をそのまま送る。
 */

import { describe, expect, test } from 'bun:test';
import { ErrorCodes } from '../../../../errors.js';
import type { FetchLike } from '../../../../fetch-di.js';
import { requestBatchCredentials } from '../../credential-wire/request-batch.js';
import { parseBatchCredentialResponse } from '../../oid4vci-credential-response.js';

const CREDENTIAL_URL = 'https://issuer.example.com/credential';

function code(run: () => unknown): string | undefined {
  try {
    run();
  } catch (error) {
    return (error as { code?: string }).code;
  }
  return undefined;
}

async function asyncCode(run: () => Promise<unknown>): Promise<string | undefined> {
  try {
    await run();
  } catch (error) {
    return (error as { code?: string }).code;
  }
  return undefined;
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('parseBatchCredentialResponse', () => {
  test('credentials の全要素を応答の並びのまま返し、c_nonce も読む', () => {
    const parsed = parseBatchCredentialResponse(
      JSON.stringify({ credentials: [{ credential: 'b' }, { credential: 'a' }], c_nonce: 'n' }),
    );
    expect(parsed).toEqual({ credentials: ['b', 'a'], c_nonce: 'n' });
  });

  test('1 要素の配列も受理する（件数の検査は呼び出し側）', () => {
    expect(
      parseBatchCredentialResponse(JSON.stringify({ credentials: [{ credential: 'a' }] }))
        .credentials,
    ).toEqual(['a']);
  });

  test.each([
    ['空配列', { credentials: [] }],
    ['配列でない', { credentials: { credential: 'a' } }],
    ['credentials が無い', {}],
    ['要素が object でない', { credentials: ['a'] }],
    ['要素の credential が空', { credentials: [{ credential: '' }] }],
    ['要素の credential が非文字列', { credentials: [{ credential: 1 }] }],
    ['旧 credential との併存', { credentials: [{ credential: 'a' }], credential: 'x' }],
    [
      '遅延発行 transaction_id との併存',
      { credentials: [{ credential: 'a' }], transaction_id: 't' },
    ],
    ['遅延発行のみ', { transaction_id: 't' }],
  ])('%s は 8020', (_name, body) => {
    expect(code(() => parseBatchCredentialResponse(JSON.stringify(body)))).toBe(
      ErrorCodes.CREDENTIAL_REQUEST_FAILED,
    );
  });

  test('JSON でない・object でない本文は 8020', () => {
    expect(code(() => parseBatchCredentialResponse('not json'))).toBe(
      ErrorCodes.CREDENTIAL_REQUEST_FAILED,
    );
    expect(code(() => parseBatchCredentialResponse('[1]'))).toBe(
      ErrorCodes.CREDENTIAL_REQUEST_FAILED,
    );
  });
});

describe('requestBatchCredentials（共有の送信層）', () => {
  const base = { credentialEndpoint: CREDENTIAL_URL, accessToken: 'token-value' };

  test('本文はそのまま送り、Bearer で POST し、リダイレクトに追従しない', async () => {
    const seen: { url: string; init: Parameters<FetchLike>[1] }[] = [];
    const fetchImpl: FetchLike = async (url, init) => {
      seen.push({ url, init });
      return json({ credentials: [{ credential: 'a' }, { credential: 'b' }] });
    };
    const body = JSON.stringify({
      credential_configuration_id: 'c',
      proofs: { jwt: ['p1', 'p2'] },
    });

    const result = await requestBatchCredentials({ ...base, fetchImpl }, body);

    expect(result.credentials).toEqual(['a', 'b']);
    expect(seen).toHaveLength(1);
    expect(seen[0]?.url).toBe(CREDENTIAL_URL);
    expect(seen[0]?.init.body).toBe(body);
    expect(seen[0]?.init.headers.Authorization).toBe('Bearer token-value');
    expect(seen[0]?.init.redirect).toBe('manual');
  });

  test('HTTPS でないエンドポイントは通信せず 8020', async () => {
    let calls = 0;
    const fetchImpl: FetchLike = async () => {
      calls += 1;
      return json({});
    };
    expect(
      await asyncCode(() =>
        requestBatchCredentials(
          { ...base, credentialEndpoint: 'http://issuer.example.com/credential', fetchImpl },
          '{}',
        ),
      ),
    ).toBe(ErrorCodes.CREDENTIAL_REQUEST_FAILED);
    expect(calls).toBe(0);
  });

  test('DPoP 束縛トークンで proof が無ければ通信せず 8020（Bearer で送らない）', async () => {
    let calls = 0;
    const fetchImpl: FetchLike = async () => {
      calls += 1;
      return json({});
    };
    expect(
      await asyncCode(() =>
        requestBatchCredentials({ ...base, tokenType: 'DPoP', fetchImpl }, '{}'),
      ),
    ).toBe(ErrorCodes.CREDENTIAL_REQUEST_FAILED);
    expect(calls).toBe(0);
  });

  test('HTTP エラーとリダイレクトは 8020、通信失敗は 3004', async () => {
    const respond =
      (response: Response | Error): FetchLike =>
      async () => {
        if (response instanceof Error) {
          throw response;
        }
        return response;
      };
    expect(
      await asyncCode(() =>
        requestBatchCredentials(
          { ...base, fetchImpl: respond(json({ error: 'invalid_proof' }, 400)) },
          '{}',
        ),
      ),
    ).toBe(ErrorCodes.CREDENTIAL_REQUEST_FAILED);
    expect(
      await asyncCode(() =>
        requestBatchCredentials(
          {
            ...base,
            fetchImpl: respond(
              new Response('', { status: 302, headers: { Location: 'http://evil/' } }),
            ),
          },
          '{}',
        ),
      ),
    ).toBe(ErrorCodes.CREDENTIAL_REQUEST_FAILED);
    expect(
      await asyncCode(() =>
        requestBatchCredentials({ ...base, fetchImpl: respond(new Error('reset')) }, '{}'),
      ),
    ).toBe(ErrorCodes.ISSUER_COMMUNICATION_FAILED);
  });
});
