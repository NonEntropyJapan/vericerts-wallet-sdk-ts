/**
 * ファサード `receiveCredential` の `deps.fetchImpl` のレシーバ。
 *
 * クラスの prototype メソッドとして渡した `fetchImpl` は、インスタンス状態を参照できるように
 * Offer・Metadata の初弾を含むどの HTTP 経路でも `this === deps` で呼ばれなければならない。
 * 下流の `resolveInjectedFetch` は受け取ったオプションオブジェクトをレシーバにするため、
 * `resolveReceiveCredentialDeps` で束ねていないと壊れる。
 */

import { describe, expect, test } from 'bun:test';
import type { FetchLike } from '../../../../fetch-di.js';
import { resolveReceiveCredentialDeps } from '../deps.js';
import { receiveCredential } from '../receive.js';
import type { ReceiveCredentialDeps } from '../types.js';
import {
  AS,
  AS_METADATA_URL,
  asMetadataResponse,
  authorizationCodeDeps,
  CONFIGURATION_ID,
  CREDENTIAL_URL,
  createStubFetch,
  credentialResponse,
  facadeDeps,
  ISSUER,
  ISSUER_METADATA_URL,
  issuerMetadataResponse,
  json,
  PAR_URL,
  parResponse,
  type StubFetch,
  TOKEN_URL,
} from './facade-fixtures.js';

const OFFER_URL = `${ISSUER}/offer`;
const NONCE_URL = `${ISSUER}/nonce`;

/** `credential_offer_uri`（参照渡し）の Offer URI。初弾の GET を `fetchImpl` に通す。 */
const OFFER_URI = `openid-credential-offer://?credential_offer_uri=${encodeURIComponent(OFFER_URL)}`;

/** `fetchImpl` を prototype メソッドとして持つクラスベースの依存。 */
class ClassReceiveDeps implements ReceiveCredentialDeps {
  readonly signer: ReceiveCredentialDeps['signer'];
  readonly holderDid: string;
  readonly keyId: string;
  readonly format: string | undefined;
  readonly clientId: string | undefined;
  readonly redirectUri: string | undefined;
  readonly authorize: ReceiveCredentialDeps['authorize'];
  /** `fetchImpl` が呼ばれた URL と、そのときの `this` がこのインスタンスだったか。 */
  readonly receivers: [url: string, isDeps: boolean][] = [];
  readonly #stub: StubFetch;

  constructor(stub: StubFetch) {
    const base = authorizationCodeDeps(stub);
    this.signer = base.signer;
    this.holderDid = base.holderDid;
    this.keyId = base.keyId;
    this.format = base.format;
    this.clientId = base.clientId;
    this.redirectUri = base.redirectUri;
    this.authorize = base.authorize;
    this.#stub = stub;
  }

  fetchImpl(...[url, init]: Parameters<FetchLike>): Promise<Response> {
    // レシーバを失うと `this.receivers` / `this.#stub` の参照で失敗する。
    this.receivers.push([url, this instanceof ClassReceiveDeps]);
    return this.#stub.fetchImpl(url, init);
  }
}

/** 参照渡し Offer と Nonce Endpoint を含む全経路のスタブ。 */
function stubFor(grants: Readonly<Record<string, unknown>>): StubFetch {
  return createStubFetch({
    [OFFER_URL]: () =>
      json({
        credential_issuer: ISSUER,
        credential_configuration_ids: [CONFIGURATION_ID],
        grants,
      }),
    [ISSUER_METADATA_URL]: () =>
      issuerMetadataResponse({ authorization_servers: [AS], nonce_endpoint: NONCE_URL }),
    [AS_METADATA_URL]: () => asMetadataResponse(),
    [PAR_URL]: parResponse,
    // `c_nonce` を返さないことで Nonce Endpoint の経路を通す。
    [TOKEN_URL]: () =>
      json({ access_token: 'access-token', token_type: 'Bearer', expires_in: 3600 }),
    [NONCE_URL]: () => json({ c_nonce: 'nonce-from-endpoint' }),
    [CREDENTIAL_URL]: credentialResponse,
  });
}

describe('receiveCredential: fetchImpl のレシーバ', () => {
  test('authorization_code 経路の全 HTTP で prototype メソッドの fetchImpl が deps を this に呼ばれる', async () => {
    const deps = new ClassReceiveDeps(stubFor({ authorization_code: {} }));

    await receiveCredential(OFFER_URI, deps);

    expect(deps.receivers).toEqual([
      [OFFER_URL, true],
      [ISSUER_METADATA_URL, true],
      [AS_METADATA_URL, true],
      [PAR_URL, true],
      [TOKEN_URL, true],
      [NONCE_URL, true],
      [CREDENTIAL_URL, true],
    ]);
  });

  test('pre-authorized_code 経路の全 HTTP で prototype メソッドの fetchImpl が deps を this に呼ばれる', async () => {
    const deps = new ClassReceiveDeps(
      stubFor({
        'urn:ietf:params:oauth:grant-type:pre-authorized_code': {
          'pre-authorized_code': 'pre-auth-code-123',
        },
      }),
    );

    await receiveCredential(OFFER_URI, deps);

    expect(deps.receivers).toEqual([
      [OFFER_URL, true],
      [ISSUER_METADATA_URL, true],
      [AS_METADATA_URL, true],
      [TOKEN_URL, true],
      [NONCE_URL, true],
      [CREDENTIAL_URL, true],
    ]);
  });
});

describe('resolveReceiveCredentialDeps: fetchImpl', () => {
  const stub = createStubFetch({});

  test('未指定なら undefined', () => {
    const resolved = resolveReceiveCredentialDeps(facadeDeps(stub, { fetchImpl: undefined }));

    expect(resolved.fetchImpl).toBeUndefined();
  });

  test('グローバル fetch の明示注入は束ねずそのまま返す（ブラウザの Illegal invocation を避ける）', () => {
    const globalFetch = globalThis.fetch as unknown as FetchLike;

    const resolved = resolveReceiveCredentialDeps(facadeDeps(stub, { fetchImpl: globalFetch }));

    expect(resolved.fetchImpl).toBe(globalFetch);
  });

  test('関数でない値は未指定と同じ undefined（resolveFlowDeps と同じ扱い）', () => {
    const resolved = resolveReceiveCredentialDeps(
      facadeDeps(stub, { fetchImpl: 'https://fetch.example' as unknown as FetchLike }),
    );

    expect(resolved.fetchImpl).toBeUndefined();
  });
});
