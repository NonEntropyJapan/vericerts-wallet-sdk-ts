/**
 * OpenID4VCI 1.1 Interactive Authorization PoC（SD-JWT VC + `ia_post` + Appendix A.3.5）。
 *
 * SD-JWT VC と鍵は実物を使い、差し替えるのは HTTP（`fetchImpl`）だけ。
 */

import { describe, expect, test } from 'bun:test';
import { createHash } from 'node:crypto';
import { requestTokenViaInteractiveAuthorization } from '../../../../../exports/experimental/oid4vci.js';
import { createSdJwt } from '../../../../credential/sdjwt/sdjwt.js';
import { verifySdJwt } from '../../../../credential/sdjwt/verify.js';
import { createPrivateKeySigner } from '../../../../credential/vc/signer.js';
import { ErrorCodes } from '../../../../errors.js';
import type { PublicKeyJwk } from '../../../../identity/did.js';
import { getP256PublicKey } from '../../../../keymanager/signer.js';
import type {
  InteractiveAuthorizationDeps,
  InteractiveAuthorizationIssuerCheck,
  InteractiveAuthorizationPresentationRequest,
} from '../../interactive/types.js';

const AS = 'https://as.example.com';
/** issuer と別 origin・非既定ポート。`aud` が issuer ではなく endpoint の derived origin になる。 */
const ENDPOINT = 'https://ace.example.com:8443/tenant/authorize-challenge';
const AUDIENCE = 'ia:https://ace.example.com:8443';
const TOKEN_ENDPOINT = `${AS}/token`;
const NONCE = 'n-0S6_WzA2Mj-n-0S6_WzA2Mj';
const PRESENTATION = 'urn:openid:dcp:ia:openid4vp_presentation';
const NOW = Math.floor(Date.now() / 1000);

const HOLDER_KEY = new Uint8Array(32).fill(11);
const ISSUER_KEY = new Uint8Array(32).fill(7);

function toJwk(pub: Uint8Array): PublicKeyJwk {
  const b64u = (b: Uint8Array): string => Buffer.from(b).toString('base64url');
  return { kty: 'EC', crv: 'P-256', x: b64u(pub.subarray(1, 33)), y: b64u(pub.subarray(33, 65)) };
}

const HOLDER = createPrivateKeySigner(HOLDER_KEY, 'ES256');
const SD_JWT = createSdJwt(createPrivateKeySigner(ISSUER_KEY, 'ES256'), {
  vct: 'https://example.com/identity',
  issuer: 'did:example:issuer',
  cnf: { jwk: toJwk(getP256PublicKey(HOLDER_KEY, false)) },
  disclosureClaims: ['nickname', 'department'],
  claims: { nickname: 'taro', department: 'sales' },
  nowSeconds: NOW,
});

const INPUT = {
  format: 'dc+sd-jwt',
  sdJwt: SD_JWT,
  disclosedClaims: ['nickname'],
  signer: HOLDER,
} as const;
const present: InteractiveAuthorizationDeps['present'] = () => [INPUT];

const vpRequest = (override: Record<string, unknown> = {}): Record<string, unknown> => ({
  response_type: 'vp_token',
  response_mode: 'ia_post',
  nonce: NONCE,
  dcql_query: {
    credentials: [
      {
        id: 'identity',
        format: 'dc+sd-jwt',
        meta: { vct_values: ['https://example.com/identity'] },
      },
    ],
  },
  ...override,
});

interface Reply {
  readonly status: number;
  readonly body: unknown;
}

const required = (override: Record<string, unknown> = {}): Reply => ({
  status: 403,
  body: {
    error: 'insufficient_authorization',
    interaction_type_required: PRESENTATION,
    auth_session: 'session-1',
    openid4vp_request: vpRequest(),
    ...override,
  },
});
const granted = (override: Record<string, unknown> = {}): Reply => ({
  status: 200,
  body: { authorization_code: 'code-1', ...override },
});

interface Sent {
  readonly url: string;
  readonly params: URLSearchParams;
  readonly redirect: RequestInit['redirect'];
}

function server(replies: readonly Reply[], metadata: Record<string, unknown> = {}) {
  const sent: Sent[] = [];
  const metadataRedirects: RequestInit['redirect'][] = [];
  const queue = [...replies];
  const json = (status: number, body: unknown): Response =>
    new Response(typeof body === 'string' ? body : JSON.stringify(body), {
      status,
      headers: { 'Content-Type': 'application/json' },
    });
  const fetchImpl = async (url: string, init?: RequestInit): Promise<Response> => {
    if (url === `${AS}/.well-known/oauth-authorization-server`) {
      metadataRedirects.push(init?.redirect);
      return json(200, {
        issuer: AS,
        authorization_challenge_endpoint: ENDPOINT,
        token_endpoint: TOKEN_ENDPOINT,
        ...metadata,
      });
    }
    sent.push({ url, params: new URLSearchParams(String(init?.body)), redirect: init?.redirect });
    if (url === TOKEN_ENDPOINT) {
      return json(200, { access_token: 'access-1', token_type: 'Bearer' });
    }
    const reply = queue.shift();
    if (reply === undefined) {
      throw new Error('unexpected challenge request');
    }
    return json(reply.status, reply.body);
  };
  return { sent, metadataRedirects, fetchImpl };
}

const OPTIONS = { authorizationServer: AS, clientId: 'wallet-1' };

/** 失敗するフローを実行し、エラーコード・理由・Challenge Endpoint への送信回数を確かめる。 */
async function expectFailure(
  replies: readonly Reply[],
  expected: { code: string; reason?: string; posts: number },
  deps: Partial<InteractiveAuthorizationDeps> = {},
  metadata: Record<string, unknown> = {},
): Promise<void> {
  const as = server(replies, metadata);
  const error = await requestTokenViaInteractiveAuthorization(OPTIONS, {
    present,
    fetchImpl: as.fetchImpl,
    ...deps,
  }).then(
    () => undefined,
    (thrown: unknown) => thrown,
  );
  expect(error).toMatchObject({
    code: expected.code,
    ...(expected.reason === undefined ? {} : { context: { reason: expected.reason } }),
  });
  expect(as.sent).toHaveLength(expected.posts);
}

describe('Interactive Authorization — 403 → 提示 → 再要求', () => {
  test('提示を ia_post で再送し、認可コードを Token Request に使う', async () => {
    const as = server([required(), granted()]);
    const asked: InteractiveAuthorizationPresentationRequest[] = [];
    const token = await requestTokenViaInteractiveAuthorization(
      {
        ...OPTIONS,
        redirectUri: 'https://wallet.example.com/cb',
        scope: 'identity',
        authorizationDetails: [{ type: 'openid_credential', credential_configuration_id: 'id' }],
      },
      {
        fetchImpl: as.fetchImpl,
        present: (request) => {
          asked.push(request);
          return present(request);
        },
      },
    );

    expect(token).toEqual({ accessToken: 'access-1', tokenType: 'Bearer' });
    expect(asked).toHaveLength(1);
    expect(asked[0]).toMatchObject({
      authorizationServer: AS,
      authorizationChallengeEndpoint: ENDPOINT,
      nonce: NONCE,
      audience: AUDIENCE,
    });
    expect(as.sent.map((request) => request.url)).toEqual([ENDPOINT, ENDPOINT, TOKEN_ENDPOINT]);
    // Metadata GET も自動追従せず、ホップごとに宛先を検査する。
    expect(as.metadataRedirects).toEqual(['manual']);
    // 3xx に追従すると auth_session・VP Token・認可コードが転送先へ再送される。
    expect(as.sent.map((request) => request.redirect)).toEqual(['manual', 'manual', 'manual']);

    const [initial, followUp, tokenRequest] = as.sent.map((request) => request.params) as [
      URLSearchParams,
      URLSearchParams,
      URLSearchParams,
    ];
    expect(Object.fromEntries(initial)).toMatchObject({
      response_type: 'code',
      client_id: 'wallet-1',
      interaction_types_supported: PRESENTATION,
      code_challenge_method: 'S256',
      redirect_uri: 'https://wallet.example.com/cb',
      scope: 'identity',
      authorization_details: '[{"type":"openid_credential","credential_configuration_id":"id"}]',
    });
    expect([...followUp.keys()]).toEqual(['auth_session', 'openid4vp_response']);
    expect(followUp.get('auth_session')).toBe('session-1');

    const response = JSON.parse(String(followUp.get('openid4vp_response'))) as {
      vp_token: { identity: string };
    };
    const verified = verifySdJwt(response.vp_token.identity, {
      issuerKey: toJwk(getP256PublicKey(ISSUER_KEY, false)),
      expectedVct: 'https://example.com/identity',
      requireKeyBinding: true,
      audience: AUDIENCE,
      nonce: NONCE,
      nowSeconds: NOW,
    });
    expect(verified.keyBindingVerified).toBe(true);
    expect(verified.claims.nickname).toBe('taro');
    expect(verified.claims.department).toBeUndefined();

    expect(tokenRequest.get('grant_type')).toBe('authorization_code');
    expect(tokenRequest.get('code')).toBe('code-1');
    expect(tokenRequest.get('redirect_uri')).toBe('https://wallet.example.com/cb');
    expect(
      createHash('sha256')
        .update(String(tokenRequest.get('code_verifier')))
        .digest('base64url'),
    ).toBe(String(initial.get('code_challenge')));
  });

  test('2 回目の提示要求には最新の auth_session で応じる', async () => {
    const as = server([required(), required({ auth_session: 'session-2' }), granted()]);
    await requestTokenViaInteractiveAuthorization(OPTIONS, { present, fetchImpl: as.fetchImpl });
    expect(as.sent.slice(1, 3).map((request) => request.params.get('auth_session'))).toEqual([
      'session-1',
      'session-2',
    ]);
  });

  test('expected_origins が derived origin だけなら応じる', async () => {
    const as = server([
      required({
        openid4vp_request: vpRequest({ expected_origins: ['https://ace.example.com:8443'] }),
      }),
      granted(),
    ]);
    const token = await requestTokenViaInteractiveAuthorization(OPTIONS, {
      present,
      fetchImpl: as.fetchImpl,
    });
    expect(token.accessToken).toBe('access-1');
  });

  test('this を参照するクラス実装の deps を全経路で使える', async () => {
    const as = server([required(), granted()]);
    class Deps {
      readonly present = present;
      /** 未指定の任意依存が own プロパティとして載る呼び出し方。 */
      readonly verifyIssuer = undefined;
      readonly transport = as.fetchImpl;
      fetchImpl(url: string, init?: RequestInit): Promise<Response> {
        return this.transport(url, init);
      }
    }
    const token = await requestTokenViaInteractiveAuthorization(OPTIONS, new Deps());
    expect(token.accessToken).toBe('access-1');
  });

  for (const [name, explicit] of [
    ['未指定', false],
    ['グローバル fetch の明示注入', true],
  ] as const) {
    test(`fetchImpl が${name}なら全経路でグローバル fetch にレシーバを束ねない`, async () => {
      const as = server([required(), granted()]);
      const receivers: unknown[] = [];
      const originalFetch = globalThis.fetch;
      const stub = function (this: unknown, url: string, init?: RequestInit) {
        receivers.push(this);
        return as.fetchImpl(url, init);
      };
      // `bind(undefined)` は呼び出し時の `this` では区別できないため、呼ばれないことを直接確かめる。
      let binds = 0;
      stub.bind = (thisArg: unknown) => {
        binds += 1;
        return Function.prototype.bind.call(stub, thisArg);
      };
      globalThis.fetch = stub as unknown as typeof fetch;
      try {
        await requestTokenViaInteractiveAuthorization(OPTIONS, {
          present,
          ...(explicit ? { fetchImpl: stub } : {}),
        });
      } finally {
        globalThis.fetch = originalFetch;
      }
      expect(binds).toBe(0);
      // Metadata 取得・Challenge 2 回・Token Request。
      expect(receivers).toEqual([undefined, undefined, undefined, undefined]);
    });
  }

  test('提示を求め続ける AS には上限で打ち切る', async () => {
    await expectFailure(
      Array.from({ length: 6 }, () => required()),
      { code: ErrorCodes.TOKEN_REQUEST_FAILED, reason: 'too_many_interactions', posts: 6 },
    );
  });
});

describe('Interactive Authorization — 提示せずに中止する応答', () => {
  const rejectedRequests: ReadonlyArray<[string, unknown, string]> = [
    ['object でない', 'request', 'invalid_openid4vp_request'],
    ['署名付き', { request: 'eyJ.eyJ.sig' }, 'signed_request_unsupported'],
    ['response_type', vpRequest({ response_type: 'code' }), 'unsupported_response_type'],
    ['ia_post.jwt', vpRequest({ response_mode: 'ia_post.jwt' }), 'unsupported_response_mode'],
    ['direct_post', vpRequest({ response_mode: 'direct_post' }), 'unsupported_response_mode'],
    ['短い nonce', vpRequest({ nonce: 'short' }), 'nonce_too_short'],
    [
      'expected_origins の別 origin',
      vpRequest({ expected_origins: ['https://as.example.com'] }),
      'expected_origins_mismatch',
    ],
    [
      'expected_origins の追加 origin',
      vpRequest({ expected_origins: ['https://ace.example.com:8443', 'https://x.example.com'] }),
      'expected_origins_mismatch',
    ],
    ['transaction_data', vpRequest({ transaction_data: ['e30'] }), 'transaction_data_unsupported'],
    ['dcql_query 欠落', vpRequest({ dcql_query: undefined }), 'missing_dcql_query'],
    [
      'SD-JWT VC 以外',
      vpRequest({ dcql_query: { credentials: [{ id: 'a', format: 'jwt_vc_json' }] } }),
      'non_sd_jwt_query',
    ],
  ];
  for (const [name, request, reason] of rejectedRequests) {
    test(`提示要求: ${name}`, async () => {
      await expectFailure([required({ openid4vp_request: request })], {
        code: ErrorCodes.OID4VP_REQUEST_PARSE_FAILED,
        reason,
        posts: 1,
      });
    });
  }

  const rejectedResponses: ReadonlyArray<[string, Reply, string]> = [
    [
      'auth_via_web',
      required({ interaction_type_required: 'urn:openid:dcp:ia:auth_via_web' }),
      'unsupported_interaction_type',
    ],
    ['auth_session 欠落', required({ auth_session: undefined }), 'missing_auth_session'],
    [
      'missing_interaction_type',
      { status: 400, body: { error: 'missing_interaction_type' } },
      'missing_interaction_type',
    ],
    [
      '403 以外の insufficient_authorization',
      { status: 400, body: { error: 'insufficient_authorization' } },
      'authorization_challenge_rejected',
    ],
    ['JSON でない本文', { status: 500, body: '<html>' }, 'invalid_challenge_response'],
    ['JSON 配列', { status: 200, body: [] }, 'invalid_challenge_response'],
    ['リダイレクト', { status: 302, body: {} }, 'redirected_response'],
    ['認可コード欠落', granted({ authorization_code: '' }), 'missing_authorization_code'],
  ];
  for (const [name, reply, reason] of rejectedResponses) {
    test(`応答: ${name}`, async () => {
      await expectFailure([reply], { code: ErrorCodes.TOKEN_REQUEST_FAILED, reason, posts: 1 });
    });
  }

  test('Challenge Endpoint の通信失敗は 3004', async () => {
    const as = server([]);
    await expectFailure(
      [],
      { code: ErrorCodes.ISSUER_COMMUNICATION_FAILED, posts: 0 },
      {
        fetchImpl: async (url: string, init?: RequestInit) => {
          if (url === ENDPOINT) {
            throw new Error('offline');
          }
          return as.fetchImpl(url, init);
        },
      },
    );
  });

  test('authorization_challenge_endpoint の無い AS には何も送らない', async () => {
    await expectFailure(
      [],
      {
        code: ErrorCodes.TOKEN_REQUEST_FAILED,
        reason: 'interactive_authorization_unsupported',
        posts: 0,
      },
      {},
      { authorization_challenge_endpoint: undefined },
    );
  });

  test('ユーザーが拒否したら提示を送らない', async () => {
    await expectFailure(
      [required()],
      {
        code: ErrorCodes.PRESENTATION_SUBMIT_FAILED,
        reason: 'presentation_not_provided',
        posts: 1,
      },
      {
        present: () => {
          throw new Error('declined');
        },
      },
    );
  });

  test('SD-JWT VC 以外の提示入力は送らない', async () => {
    await expectFailure(
      [required()],
      { code: ErrorCodes.FORMAT_NEGOTIATION_FAILED, reason: 'non_sd_jwt_presentation', posts: 1 },
      {
        present: (() => [
          { format: 'jwt_vc_json', holder: 'did:example:h', verifiableCredentials: [] },
        ]) as unknown as InteractiveAuthorizationDeps['present'],
      },
    );
  });

  test('object でない提示入力が混じっても TypeError ではなく 8050 で拒否する', async () => {
    for (const invalid of [null, undefined, 1, 'dc+sd-jwt']) {
      await expectFailure(
        [required()],
        { code: ErrorCodes.FORMAT_NEGOTIATION_FAILED, reason: 'non_sd_jwt_presentation', posts: 1 },
        {
          present: (() => [INPUT, invalid]) as unknown as InteractiveAuthorizationDeps['present'],
        },
      );
    }
  });

  test('不正な options / deps は通信前に拒否する', async () => {
    const as = server([]);
    await expect(
      requestTokenViaInteractiveAuthorization(
        { ...OPTIONS, clientId: ' ' },
        { present, fetchImpl: as.fetchImpl },
      ),
    ).rejects.toMatchObject({ context: { reason: 'invalid_options' } });
    await expectFailure(
      [],
      { code: ErrorCodes.TOKEN_REQUEST_FAILED, reason: 'invalid_flow_deps', posts: 0 },
      { verifyIssuer: true as unknown as InteractiveAuthorizationDeps['verifyIssuer'] },
    );
  });
});

describe('Interactive Authorization — iss 検証', () => {
  const rejected = { code: ErrorCodes.TOKEN_REQUEST_FAILED, reason: 'iss_rejected', posts: 1 };

  test('既定: 別の iss は提示前に拒否する', async () => {
    await expectFailure([required({ iss: 'https://evil.example.com' })], rejected);
  });

  test('既定: 認可コード応答の別の iss は Token Request 前に拒否する', async () => {
    await expectFailure([granted({ iss: 'https://evil.example.com' })], rejected);
  });

  test('差し替えた検証が全応答の iss と AS Metadata の値を受け取る', async () => {
    const as = server([required({ iss: AS }), granted()], {
      authorization_response_iss_parameter_supported: true,
    });
    const checks: InteractiveAuthorizationIssuerCheck[] = [];
    await requestTokenViaInteractiveAuthorization(OPTIONS, {
      present,
      fetchImpl: as.fetchImpl,
      verifyIssuer: (check) => {
        checks.push(check);
        return true;
      },
    });
    expect(checks).toEqual([
      {
        iss: AS,
        expectedIssuer: AS,
        issParameterSupported: true,
        response: 'interaction_required',
      },
      {
        iss: undefined,
        expectedIssuer: AS,
        issParameterSupported: true,
        response: 'authorization_code',
      },
    ]);
  });

  test('差し替えた検証で iss の欠落を拒否できる', async () => {
    await expectFailure([required()], rejected, {
      verifyIssuer: ({ iss, expectedIssuer }) => iss === expectedIssuer,
    });
  });

  test('検証が throw したら拒否する', async () => {
    await expectFailure([required()], rejected, {
      verifyIssuer: () => {
        throw new Error('boom');
      },
    });
  });
});
