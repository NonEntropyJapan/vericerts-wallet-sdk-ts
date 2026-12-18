/**
 * 公開 `./oid4vp` から OID4VP §8.5 のエラー応答 API（`submitPresentationError` と、要求の解析失敗を知らせる
 * `onRequestRejected`、およびその引数・戻り値の型）を取れることの回帰テスト（Issue #140）。
 *
 * 値は実行して、型は変数の注釈で実際に使う（型は `bun run typecheck` が `TS2305` で欠落を検知する）。
 * `./oid4vp` だけを import する（メインバレル・内部パスは使わない）。
 */

import { describe, expect, test } from 'bun:test';
import { VericertsError } from '../common.js';
import {
  type OnRequestRejected,
  type PresentationErrorCode,
  type PresentationErrorTarget,
  parsePresentationRequest,
  type RequestRejection,
  type SubmitPresentationErrorOptions,
  submitPresentationError,
} from '../oid4vp.js';

const RESPONSE_URI = 'https://verifier.example.com/callback';

function recordingFetch() {
  const calls: { url: string; body: string }[] = [];
  const options: SubmitPresentationErrorOptions = {
    fetchImpl: async (url, init) => {
      calls.push({ url: String(url), body: String(init?.body) });
      return new Response(null, { status: 200 });
    },
  };
  return { calls, options };
}

describe('./oid4vp submitPresentationError', () => {
  test('error と state だけを direct_post で response_uri へ送る', async () => {
    const { calls, options } = recordingFetch();
    const target: PresentationErrorTarget = {
      responseUri: RESPONSE_URI,
      responseMode: 'direct_post',
      state: 'st-1',
    };
    const error: PresentationErrorCode = 'access_denied';

    await expect(submitPresentationError(target, error, options)).resolves.toBeUndefined();

    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(RESPONSE_URI);
    expect(Object.fromEntries(new URLSearchParams(calls[0]?.body))).toEqual({
      error: 'access_denied',
      state: 'st-1',
    });
  });

  test('非公開ホストの response_uri は送らず 8035 で拒否する', async () => {
    const { calls, options } = recordingFetch();
    const failure = await submitPresentationError(
      {
        responseUri: 'https://127.0.0.1/callback',
        responseMode: 'direct_post',
      },
      'invalid_request',
      options,
    ).catch((e: unknown) => e);
    expect(failure).toBeInstanceOf(VericertsError);
    expect((failure as VericertsError).code).toBe('8035');
    expect(calls).toHaveLength(0);
  });
});

describe('./oid4vp onRequestRejected', () => {
  test('解析失敗で 1 回だけ呼ばれ、渡された target をそのまま submitPresentationError へ渡せる', async () => {
    const rejections: RequestRejection[] = [];
    const onRequestRejected: OnRequestRejected = (rejection) => {
      rejections.push(rejection);
    };
    // 必須の `nonce` を欠く直接形式の要求（`client_id` と `response_uri` の origin は一致）。
    const uri =
      'openid4vp://?client_id=https%3A%2F%2Fverifier.example.com&response_type=vp_token' +
      `&response_mode=direct_post&response_uri=${encodeURIComponent(RESPONSE_URI)}&state=st-2`;

    const failure = await parsePresentationRequest(uri, {
      onRequestRejected,
    }).catch((e: unknown) => e);

    expect((failure as VericertsError).code).toBe('8030');
    expect(rejections).toHaveLength(1);
    const [rejection] = rejections;
    expect(rejection?.error).toBe('invalid_request');
    expect(rejection?.target.responseUri).toBe(RESPONSE_URI);
    expect(rejection?.target.state).toBe('st-2');

    const { calls, options } = recordingFetch();
    if (rejection === undefined) throw new Error('unreachable');
    await submitPresentationError(rejection.target, rejection.error, options);
    expect(Object.fromEntries(new URLSearchParams(calls[0]?.body))).toEqual({
      error: 'invalid_request',
      state: 'st-2',
    });
  });
});
