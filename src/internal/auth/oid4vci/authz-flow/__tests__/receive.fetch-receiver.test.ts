/**
 * `deps.fetchImpl` のレシーバ。
 *
 * クラスの prototype メソッドとして渡した `fetchImpl` は、インスタンス状態を参照できるように
 * どの HTTP 経路でも `this === deps` で呼ばれなければならない。下流の `resolveInjectedFetch` は
 * 受け取ったオプションオブジェクトをレシーバにするため、`resolveFlowDeps` で束ねていないと壊れる。
 */

import { describe, expect, it } from 'bun:test';
import { resolveFlowDeps } from '../deps.js';
import { receiveCredentialViaAuthorizationCode } from '../receive.js';
import type { AuthorizationCodeFlowDeps } from '../types.js';
import {
  ACCESS_TOKEN,
  CREDENTIAL_URL,
  createStubFetch,
  credentialResponse,
  flowDeps,
  flowOptions,
  ISSUER,
  PAR_URL,
  parResponse,
  type StubFetch,
  TOKEN_URL,
} from './flow-fixtures.js';

const NONCE_URL = `${ISSUER}/nonce`;

const json = (body: unknown): Response =>
  new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });

/** `fetchImpl` を prototype メソッドとして持つクラスベースの依存。 */
class ClassFlowDeps implements AuthorizationCodeFlowDeps {
  readonly signer: AuthorizationCodeFlowDeps['signer'];
  readonly holderDid: string;
  readonly keyId: string;
  readonly authorize: AuthorizationCodeFlowDeps['authorize'];
  /** `fetchImpl` が呼ばれた URL と、そのときの `this` がこのインスタンスだったか。 */
  readonly receivers: [url: string, isDeps: boolean][] = [];
  readonly #stub: StubFetch;

  constructor(stub: StubFetch) {
    const base = flowDeps(stub);
    this.signer = base.signer;
    this.holderDid = base.holderDid;
    this.keyId = base.keyId;
    this.authorize = base.authorize;
    this.#stub = stub;
  }

  fetchImpl(...[url, init]: Parameters<StubFetch['fetchImpl']>): Promise<Response> {
    // レシーバを失うと `this.receivers` / `this.#stub` の参照で失敗する。
    this.receivers.push([url, this instanceof ClassFlowDeps]);
    return this.#stub.fetchImpl(url, init);
  }
}

describe('receiveCredentialViaAuthorizationCode: fetchImpl のレシーバ', () => {
  it('prototype メソッドの fetchImpl が PAR・Token・Nonce・Credential の全経路で deps を this に呼ばれる', async () => {
    const stub = createStubFetch({
      [PAR_URL]: parResponse,
      // `c_nonce` を返さないことで Nonce Endpoint の経路を通す。
      [TOKEN_URL]: () =>
        json({ access_token: ACCESS_TOKEN, token_type: 'Bearer', expires_in: 3600 }),
      [NONCE_URL]: () => json({ c_nonce: 'nonce-from-endpoint' }),
      [CREDENTIAL_URL]: credentialResponse,
    });
    const deps = new ClassFlowDeps(stub);
    const base = flowOptions();

    const result = await receiveCredentialViaAuthorizationCode(
      { ...base, endpoints: { ...base.endpoints, nonceEndpoint: NONCE_URL } },
      deps,
    );

    expect(result.status).toBe('issued');
    expect(deps.receivers).toEqual([
      [PAR_URL, true],
      [TOKEN_URL, true],
      [NONCE_URL, true],
      [CREDENTIAL_URL, true],
    ]);
  });
});

describe('resolveFlowDeps: fetchImpl', () => {
  const stub = createStubFetch({});

  it('未指定なら own プロパティのまま undefined', () => {
    const resolved = resolveFlowDeps(flowDeps(stub, { fetchImpl: undefined }));

    expect(Object.hasOwn(resolved, 'fetchImpl')).toBe(true);
    expect(resolved.fetchImpl).toBeUndefined();
  });

  it('グローバル fetch の明示注入は束ねずそのまま返す（ブラウザの Illegal invocation を避ける）', () => {
    const globalFetch = globalThis.fetch as unknown as AuthorizationCodeFlowDeps['fetchImpl'];

    const resolved = resolveFlowDeps(flowDeps(stub, { fetchImpl: globalFetch }));

    expect(resolved.fetchImpl).toBe(globalFetch);
  });
});
