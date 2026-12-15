/**
 * 提示フロー（`presentPID` / `presentEAA`）が、要求を拒否するとき Verifier へ OID4VP §8.5 のエラー応答を返す配線のテスト。
 *
 * 検証内容:
 * - 解析失敗（8030）: 元の 8030 を投げる前に、未検証の `response_uri` へ平文の `error` + `state` を 1 回送る
 *   （`direct_post.jwt` の要求でも平文）。VP Token は送らない。
 * - 検証済みの要求の `8050`（フォーマット未対応）: `vp_formats_not_supported`。`direct_post.jwt` は暗号化して送る。
 * - RP 認可の拒否（10310 / 10311）の `access_denied` は `present.rp-authorization.test.ts` で固定する。
 * - エラー応答の送信が失敗しても、呼び出し側が受け取る失敗は元のまま。
 * - 送れない失敗（`response_uri` が http）は何も送らない。
 */

import { describe, expect, test } from 'bun:test';
import { ErrorCodes, VericertsError } from '../../../../errors.js';
import {
  clientMetadata,
  decryptJwe,
  NONCE,
  RECIPIENT_SECRET,
} from '../../../__tests__/oid4vp/direct-post-jwt/direct-post-jwt.fixtures.js';
import { presentEAACredential, presentPIDCredential } from '../present.js';
import {
  createSubmitStub,
  EAA_VCT,
  eaaCredential,
  pidCredential,
  presentDeps,
  RESPONSE_URI,
  submittedErrors,
  submittedVpTokenCalls,
  VERIFIER_CLIENT_ID,
} from './presentation-fixtures.js';

function requestURI(overrides: Record<string, string | undefined> = {}): string {
  const params: Record<string, string | undefined> = {
    response_type: 'vp_token',
    client_id: VERIFIER_CLIENT_ID,
    response_mode: 'direct_post',
    response_uri: RESPONSE_URI,
    nonce: NONCE,
    state: 'state-123',
    ...overrides,
  };
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) {
      search.set(key, value);
    }
  }
  return `openid4vp://?${search.toString()}`;
}

async function failureOf(run: () => Promise<unknown>): Promise<VericertsError> {
  try {
    await run();
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    return error as VericertsError;
  }
  throw new Error('should throw');
}

describe('解析失敗（8030）→ 未検証の response_uri へ平文のエラー応答', () => {
  test('response_uri が client_id と別 origin → invalid_client を response_uri へ 1 回送り、元の 8030 を投げる', async () => {
    const stub = createSubmitStub();
    const failure = await failureOf(() =>
      presentPIDCredential(
        requestURI({ response_uri: 'https://attacker.example/cb' }),
        [],
        pidCredential(),
        presentDeps(stub.fetchImpl),
      ),
    );
    expect(failure.code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
    expect(failure.context).toEqual({ reason: 'response_uri_client_id_mismatch' });
    expect(stub.calls).toEqual([
      { url: 'https://attacker.example/cb', body: 'error=invalid_client&state=state-123' },
    ]);
  });

  test('direct_post.jwt の要求でも平文で送り、client_metadata を使わない', async () => {
    const stub = createSubmitStub();
    await failureOf(() =>
      presentPIDCredential(
        requestURI({
          response_mode: 'direct_post.jwt',
          nonce: 'short',
          client_metadata: JSON.stringify(clientMetadata('ECDH-ES')),
        }),
        [],
        pidCredential(),
        presentDeps(stub.fetchImpl),
      ),
    );
    expect(stub.calls).toEqual([
      { url: RESPONSE_URI, body: 'error=invalid_request&state=state-123' },
    ]);
  });

  test('state の無い要求には state を付けない', async () => {
    const stub = createSubmitStub();
    await failureOf(() =>
      presentPIDCredential(
        requestURI({ nonce: 'short', state: undefined }),
        [],
        pidCredential(),
        presentDeps(stub.fetchImpl),
      ),
    );
    expect(stub.calls).toEqual([{ url: RESPONSE_URI, body: 'error=invalid_request' }]);
  });

  test('エラー応答の送信が失敗（ネットワーク失敗）しても、投げる失敗は元の 8030 のまま', async () => {
    const failure = await failureOf(() =>
      presentPIDCredential(requestURI({ nonce: 'short' }), [], pidCredential(), {
        ...presentDeps(createSubmitStub().fetchImpl),
        fetchImpl: () => Promise.reject(new Error('connection refused')),
      }),
    );
    expect(failure.code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
    expect(failure.context).toEqual({ reason: 'nonce_too_short' });
  });

  test('response_uri が https でない要求は何も送らない', async () => {
    const stub = createSubmitStub();
    const failure = await failureOf(() =>
      presentPIDCredential(
        requestURI({ response_uri: 'http://verifier.example.eu/response' }),
        [],
        pidCredential(),
        presentDeps(stub.fetchImpl),
      ),
    );
    expect(failure.context).toEqual({ reason: 'insecure_response_uri' });
    expect(stub.calls).toHaveLength(0);
  });
});

describe('検証済みの要求の拒否 → エラー応答', () => {
  const UNSUPPORTED_FORMAT = JSON.stringify({
    credentials: [{ id: 'pid', format: 'x-unsupported-format' }],
  });

  test('8050（フォーマット未対応）→ vp_formats_not_supported（direct_post）', async () => {
    const stub = createSubmitStub();
    const failure = await failureOf(() =>
      presentEAACredential(
        requestURI({ dcql_query: UNSUPPORTED_FORMAT }),
        EAA_VCT,
        [eaaCredential()],
        presentDeps(stub.fetchImpl),
      ),
    );
    expect(failure.code).toBe(ErrorCodes.FORMAT_NEGOTIATION_FAILED);
    expect(submittedVpTokenCalls(stub.calls)).toHaveLength(0);
    expect(stub.calls).toEqual([
      { url: RESPONSE_URI, body: 'error=vp_formats_not_supported&state=state-123' },
    ]);
  });

  test('8050 の direct_post.jwt は JWE 暗号化で送り、本文は response のみ', async () => {
    const stub = createSubmitStub();
    await failureOf(() =>
      presentEAACredential(
        requestURI({
          response_mode: 'direct_post.jwt',
          dcql_query: UNSUPPORTED_FORMAT,
          client_metadata: JSON.stringify(clientMetadata('ECDH-ES')),
        }),
        EAA_VCT,
        [eaaCredential()],
        presentDeps(stub.fetchImpl),
      ),
    );
    expect(stub.calls).toHaveLength(1);
    const params = new URLSearchParams(stub.calls[0]?.body);
    expect([...params.keys()]).toEqual(['response']);
    expect(
      JSON.parse(await decryptJwe(params.get('response') as string, RECIPIENT_SECRET)),
    ).toEqual({
      error: 'vp_formats_not_supported',
      state: 'state-123',
    });
  });

  test('同意との不一致（10402）はエラー応答を送らない（改ざんの疑い）', async () => {
    const stub = createSubmitStub();
    const failure = await failureOf(() =>
      presentPIDCredential(requestURI(), [], pidCredential(), {
        ...presentDeps(stub.fetchImpl),
        consentedTransactionData: ['dGFtcGVyZWQ'],
      }),
    );
    expect(failure.code).toBe(ErrorCodes.TRANSACTION_DATA_HASH_MISMATCH);
    expect(stub.calls).toHaveLength(0);
    expect(submittedErrors(stub.calls)).toEqual([]);
  });
});
