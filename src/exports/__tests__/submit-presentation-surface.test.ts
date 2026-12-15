/**
 * `submitPresentation` の公開型の契約（戻り値が `Promise<{ readonly redirectUri?: string }>`）と、
 * `presentEAA` の末尾の引数型 `PresentEAAOptions` の公開面を固定する。
 *
 * 戻り値が `Promise<void>` へ戻る・`redirectUri` の型が変わる・公開バレルから型が欠落すると、
 * 型検査（`bun run typecheck`）が落ちる。実行時の挙動は `oid4vp.submit-redirect-uri.test.ts` が担う。
 */

import { describe, expect, it } from 'bun:test';
import * as sdk from '../../index.js';
import type * as experimental from '../experimental.js';

type SubmitResult = Awaited<ReturnType<typeof sdk.submitPresentation>>;
type Equal<A, B> =
  (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false;

/** 戻り値の型が `{ readonly redirectUri?: string }` と同一でなければ代入できない。 */
const returnTypeIsRedirectResult: Equal<SubmitResult, { readonly redirectUri?: string }> = true;
/** 公開名 `SubmitPresentationResult` が戻り値型と同一。 */
const namedTypeIsReturnType: Equal<sdk.SubmitPresentationResult, SubmitResult> = true;

describe('公開エクスポート: submitPresentation の戻り値', () => {
  it('redirect_uri を含む応答では { redirectUri } を返す', async () => {
    const request: sdk.PresentationRequest = {
      responseType: 'vp_token',
      clientId: 'https://verifier.example.com',
      responseMode: sdk.RESPONSE_MODE_DIRECT_POST,
      responseUri: 'https://verifier.example.com/callback',
      nonce: 'n-0S6_WzA2Mj-0123456789',
      state: 's',
    };
    const result: sdk.SubmitPresentationResult = await sdk.submitPresentation(request, 'vp', {
      fetchImpl: async () =>
        new Response('{"redirect_uri":"https://verifier.example.com/done"}', {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    });
    expect(returnTypeIsRedirectResult && namedTypeIsReturnType).toBe(true);
    expect(result.redirectUri).toBe('https://verifier.example.com/done');
  });

  it('PresentEAAOptions / OnVerifierRedirect がメインバレルから型として名前で書ける', () => {
    const onVerifierRedirect: sdk.OnVerifierRedirect = () => undefined;
    const opts: sdk.PresentEAAOptions = { onVerifierRedirect };
    const pidOpts: sdk.PresentOptions = { onVerifierRedirect };
    expect(opts.onVerifierRedirect).toBe(pidOpts.onVerifierRedirect as sdk.OnVerifierRedirect);
  });
});

describe('公開エクスポート: submitPresentationError', () => {
  it('検証済みの PresentationRequest をそのまま target に渡せ、型がメインバレルから名前で書ける', async () => {
    const request: sdk.PresentationRequest = {
      responseType: 'vp_token',
      clientId: 'https://verifier.example.com',
      responseMode: sdk.RESPONSE_MODE_DIRECT_POST,
      responseUri: 'https://verifier.example.com/callback',
      nonce: 'n-0S6_WzA2Mj-0123456789',
      state: 's',
    };
    const target: sdk.PresentationErrorTarget = request;
    const error: sdk.PresentationErrorCode = 'access_denied';
    const options: sdk.SubmitPresentationErrorOptions = {
      fetchImpl: async () => new Response(null, { status: 200 }),
    };
    await expect(sdk.submitPresentationError(target, error, options)).resolves.toBeUndefined();
  });

  it('onRequestRejected は parsePresentationRequest のオプションとして書ける', () => {
    const onRequestRejected: sdk.OnRequestRejected = (rejection: sdk.RequestRejection) => {
      expect(rejection.target.responseUri).toBeString();
    };
    const options: experimental.PresentationRequestOptions = { onRequestRejected };
    expect(options.onRequestRejected).toBe(onRequestRejected);
  });
});
