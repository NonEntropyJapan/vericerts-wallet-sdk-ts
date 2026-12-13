/**
 * `submitPresentationError`（OID4VP §8.5 のエラー応答の送信）のテスト（実鍵・実 JWE）。
 *
 * 検証内容:
 * - `direct_post`: 本文は `error` + `state` のみ。`state` が無ければ付けない。`error_description` 等を載せない。
 * - `direct_post.jwt`（信頼確立後）: `{ error, state }` を JWE で暗号化し、本文は `response` のみ。
 *   暗号化できない（`8036` / `8037`）ときだけ平文の `error` + `state` へ落ちる。想定外の例外では落ちない。
 * - 信頼未確立の送信先（`clientMetadata` なし）は `direct_post.jwt` でも平文で、相関 ID ヘッダも付けない。
 * - 送信先の安全規則（https・公開ホスト・リダイレクト非追従・非 2xx・ネットワーク失敗）は `8035`。
 */

import { afterEach, describe, expect, it, spyOn } from 'bun:test';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { createCorrelationContext } from '../../../observability/correlation.js';
import type { PresentationErrorTarget } from '../../oid4vp/oid4vp-error-mapping.js';
import type { SubmitFetchLike } from '../../oid4vp/oid4vp-post-form.js';
import {
  RESPONSE_MODE_DIRECT_POST,
  RESPONSE_MODE_DIRECT_POST_JWT,
} from '../../oid4vp/oid4vp-submit.js';
import { submitPresentationError } from '../../oid4vp/oid4vp-submit-error.js';
import {
  clientMetadata,
  decryptJwe,
  headerOf,
  NONCE,
  RECIPIENT_SECRET,
  STATE,
  sampleRequest,
  WALLET_NONCE,
} from './direct-post-jwt/direct-post-jwt.fixtures.js';

interface Sent {
  readonly url: string;
  readonly headers: Record<string, string>;
  readonly params: URLSearchParams;
  readonly redirect: RequestRedirect;
}

/** 200 を返し、送信内容を記録する `fetchImpl`。 */
function recorder(respond: () => Response = () => new Response(null, { status: 200 })): {
  readonly fetchImpl: SubmitFetchLike;
  readonly sent: Sent[];
} {
  const sent: Sent[] = [];
  const fetchImpl: SubmitFetchLike = async (url, init) => {
    sent.push({
      url,
      headers: init.headers,
      params: new URLSearchParams(init.body),
      redirect: init.redirect,
    });
    return respond();
  };
  return { fetchImpl, sent };
}

const URL_OK = 'https://verifier.example.com/callback';

/** 信頼未確立の送信先（解析失敗で未検証の入力から作る形）。 */
function untrusted(overrides: Partial<PresentationErrorTarget> = {}): PresentationErrorTarget {
  return {
    responseUri: URL_OK,
    responseMode: RESPONSE_MODE_DIRECT_POST,
    state: STATE,
    ...overrides,
  };
}

async function reject(promise: Promise<unknown>): Promise<VericertsError> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    return error as VericertsError;
  }
  throw new Error('rejected を期待したが成功した');
}

let randomSpy: ReturnType<typeof spyOn> | undefined;

afterEach(() => {
  // `spyOn` の復元漏れを防ぐ。
  randomSpy?.mockRestore();
  randomSpy = undefined;
});

describe('submitPresentationError — direct_post（平文）', () => {
  it('本文は error + state のみで、redirect: manual の POST（Content-Type は x-www-form-urlencoded）', async () => {
    const { fetchImpl, sent } = recorder();
    await submitPresentationError(untrusted(), 'access_denied', { fetchImpl });
    expect(sent).toHaveLength(1);
    expect(sent[0]?.url).toBe(URL_OK);
    expect(sent[0]?.redirect).toBe('manual');
    expect(sent[0]?.headers).toEqual({
      'Content-Type': 'application/x-www-form-urlencoded',
    });
    expect([...(sent[0]?.params ?? [])]).toEqual([
      ['error', 'access_denied'],
      ['state', STATE],
    ]);
  });

  it('要求に state が無ければ state を付けない', async () => {
    const { fetchImpl, sent } = recorder();
    const { state: _omitted, ...withoutState } = untrusted();
    await submitPresentationError(withoutState, 'invalid_request', {
      fetchImpl,
    });
    expect([...(sent[0]?.params ?? [])]).toEqual([['error', 'invalid_request']]);
  });

  it('検証済みの PresentationRequest をそのまま渡せ、成功データ・error_description を載せない', async () => {
    const { fetchImpl, sent } = recorder();
    const request = sampleRequest({ responseMode: RESPONSE_MODE_DIRECT_POST });
    await submitPresentationError(request, 'access_denied', { fetchImpl });
    expect([...(sent[0]?.params.keys() ?? [])].sort()).toEqual(['error', 'state']);
  });

  it('全 5 種の error をそのまま送る', async () => {
    const { fetchImpl, sent } = recorder();
    for (const code of [
      'access_denied',
      'invalid_client',
      'invalid_request',
      'vp_formats_not_supported',
      'invalid_transaction_data',
    ] as const) {
      await submitPresentationError(untrusted(), code, { fetchImpl });
    }
    expect(sent.map((s) => s.params.get('error'))).toEqual([
      'access_denied',
      'invalid_client',
      'invalid_request',
      'vp_formats_not_supported',
      'invalid_transaction_data',
    ]);
  });
});

describe('submitPresentationError — direct_post.jwt（信頼確立後）', () => {
  it('{ error, state } を JWE に暗号化し、本文は response のみ（apv / apu は成功応答と同じ導出）', async () => {
    const { fetchImpl, sent } = recorder();
    await submitPresentationError(sampleRequest(), 'access_denied', {
      fetchImpl,
      walletNonce: WALLET_NONCE,
    });
    expect([...(sent[0]?.params.keys() ?? [])]).toEqual(['response']);
    const jwe = sent[0]?.params.get('response') as string;
    expect(JSON.parse(await decryptJwe(jwe, RECIPIENT_SECRET))).toEqual({
      error: 'access_denied',
      state: STATE,
    });
    expect(headerOf(jwe).apv).toBeString();
    expect(headerOf(jwe).apu).toBeString();
  });

  it('暗号化パラメータを解決できない（8036）ときだけ平文の error + state へ落ちる', async () => {
    const { fetchImpl, sent } = recorder();
    await submitPresentationError(
      sampleRequest({ clientMetadata: { jwks: { keys: [] } } }),
      'access_denied',
      { fetchImpl },
    );
    expect([...(sent[0]?.params ?? [])]).toEqual([
      ['error', 'access_denied'],
      ['state', STATE],
    ]);
  });

  it('JWE を構築できない（8037）ときも平文の error + state へ落ちる', async () => {
    const { fetchImpl, sent } = recorder();
    randomSpy = spyOn(globalThis.crypto, 'getRandomValues').mockImplementation(() => {
      throw new Error('no entropy');
    });
    await submitPresentationError(sampleRequest(), 'access_denied', {
      fetchImpl,
    });
    expect([...(sent[0]?.params ?? [])]).toEqual([
      ['error', 'access_denied'],
      ['state', STATE],
    ]);
  });

  it('8036 / 8037 以外の例外では平文へフォールバックせず、何も送らない', async () => {
    const { fetchImpl, sent } = recorder();
    // `clientMetadata` の getter が投げる = 想定外の例外。
    const target: PresentationErrorTarget = {
      responseUri: URL_OK,
      responseMode: RESPONSE_MODE_DIRECT_POST_JWT,
      nonce: NONCE,
      clientMetadata: Object.defineProperty(
        { ...clientMetadata('ECDH-ES') },
        'authorization_encrypted_response_alg',
        {
          enumerable: true,
          get() {
            throw new RangeError('unexpected');
          },
        },
      ),
    };
    await expect(submitPresentationError(target, 'access_denied', { fetchImpl })).rejects.toThrow(
      RangeError,
    );
    expect(sent).toHaveLength(0);
  });

  it('信頼確立後の送信先には相関 ID ヘッダを付ける', async () => {
    const { fetchImpl, sent } = recorder();
    const correlationContext = createCorrelationContext();
    await submitPresentationError(sampleRequest(), 'access_denied', {
      fetchImpl,
      correlationContext,
    });
    expect(sent[0]?.headers['X-Request-Id']).toBe(correlationContext.requestId);
    expect(sent[0]?.headers.traceparent).toBe(correlationContext.traceparent);
  });
});

describe('submitPresentationError — 信頼未確立の送信先', () => {
  it('direct_post.jwt でも常に平文の error + state で、未検証の client_metadata を使わない', async () => {
    const { fetchImpl, sent } = recorder();
    await submitPresentationError(
      untrusted({ responseMode: RESPONSE_MODE_DIRECT_POST_JWT }),
      'invalid_client',
      { fetchImpl, walletNonce: WALLET_NONCE },
    );
    expect([...(sent[0]?.params ?? [])]).toEqual([
      ['error', 'invalid_client'],
      ['state', STATE],
    ]);
  });

  it('相関 ID ヘッダを付けない（correlationContext を渡されても）', async () => {
    const { fetchImpl, sent } = recorder();
    await submitPresentationError(untrusted(), 'invalid_request', {
      fetchImpl,
      correlationContext: createCorrelationContext(),
    });
    expect(Object.keys(sent[0]?.headers ?? {})).toEqual(['Content-Type']);
  });
});

describe('submitPresentationError — 送信先の安全性（8035）', () => {
  async function expectSubmitFailed(
    target: PresentationErrorTarget,
    fetchImpl: SubmitFetchLike,
    reason?: string,
  ): Promise<void> {
    const error = await reject(submitPresentationError(target, 'access_denied', { fetchImpl }));
    expect(error.code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    if (reason !== undefined) {
      expect(error.context).toEqual({ reason });
    }
  }

  it('http:// / 非公開ホスト / 非 URL の response_uri は fetch せず 8035', async () => {
    const { fetchImpl, sent } = recorder();
    await expectSubmitFailed(
      untrusted({ responseUri: 'http://verifier.example.com/cb' }),
      fetchImpl,
      'insecure_response_uri',
    );
    await expectSubmitFailed(
      untrusted({ responseUri: 'https://127.0.0.1/cb' }),
      fetchImpl,
      'non_public_response_uri',
    );
    await expectSubmitFailed(
      untrusted({ responseUri: 'https://192.168.0.10/cb' }),
      fetchImpl,
      'non_public_response_uri',
    );
    await expectSubmitFailed(
      untrusted({ responseUri: 'not a url' }),
      fetchImpl,
      'invalid_response_uri',
    );
    expect(sent).toHaveLength(0);
  });

  it('response_mode が direct_post / direct_post.jwt 以外は fetch せず 8035', async () => {
    const { fetchImpl, sent } = recorder();
    await expectSubmitFailed(
      untrusted({ responseMode: 'query' }),
      fetchImpl,
      'unsupported_response_mode',
    );
    expect(sent).toHaveLength(0);
  });

  it('3xx は追従せず 8035（opaqueredirect も同様）', async () => {
    await expectSubmitFailed(
      untrusted(),
      recorder(
        () =>
          new Response(null, {
            status: 307,
            headers: { Location: 'https://evil.example/' },
          }),
      ).fetchImpl,
      'redirect_not_followed',
    );
    await expectSubmitFailed(
      untrusted(),
      recorder(() => {
        const response = new Response(null, { status: 200 });
        Object.defineProperty(response, 'type', { value: 'opaqueredirect' });
        return response;
      }).fetchImpl,
      'redirect_not_followed',
    );
  });

  it('非 2xx とネットワーク失敗は 8035（cause を渡さない）', async () => {
    await expectSubmitFailed(
      untrusted(),
      recorder(() => new Response('secret detail', { status: 400 })).fetchImpl,
    );
    const error = await reject(
      submitPresentationError(untrusted(), 'access_denied', {
        fetchImpl: async () => {
          throw new Error('connect ECONNREFUSED 10.0.0.1');
        },
      }),
    );
    expect(error.code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect(error.cause).toBeUndefined();
    expect(error.message).not.toContain('ECONNREFUSED');
  });

  it('応答本文は読まない（本文が不正でも成功する）', async () => {
    const { fetchImpl } = recorder(
      () =>
        new Response('{"redirect_uri":"http://evil/"}', {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    );
    await expect(
      submitPresentationError(untrusted(), 'access_denied', { fetchImpl }),
    ).resolves.toBeUndefined();
  });
});
