/**
 * 要求の解析失敗（8030）→ OID4VP §8.5 の `error` の対応表（`oid4vp-error-mapping.ts`）のテスト。
 *
 * 1. 対応表そのもの: 全 `reason` の写像を期待値表で固定する（`reason` を足す・綴りを変える・
 *    送る種別を変える変更は、この表の更新を要求する）。HAIP の `x509_hash` 6 件もここで固定する。
 * 2. 実際の解析経路: `parsePresentationRequest` に `onRequestRejected` を渡し、直接形式・JAR の
 *    各失敗で期待どおりの `error` と送信先が通知されること、送れない失敗では通知されないこと、
 *    フックの例外が元の 8030 を変えないこと。
 */

import { describe, expect, it } from 'bun:test';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import {
  jarClaims,
  makeJarSigner,
  REQUEST_URI,
  signJar,
} from '../../jar/__tests__/jar-fixtures.js';
import {
  HASH_RESPONSE_URI,
  NOW,
  signX509HashJar,
  x5cOf,
  x509HashClaims,
  x509HashClientId,
} from '../../jar/__tests__/x509-hash/jar-x509-hash-fixtures.js';
import { parsePresentationRequest } from '../../jar/index.js';
import {
  JAR_FAILURE_ERRORS,
  type PresentationErrorCode,
  type PresentationErrorTarget,
  presentationErrorForFailure,
  presentationErrorForPresentFailure,
  REQUEST_FAILURE_ERRORS,
  type RequestRejection,
} from '../../oid4vp/oid4vp-error-mapping.js';

function parseFailure(reason?: string): VericertsError {
  return new VericertsError(
    ErrorCodes.OID4VP_REQUEST_PARSE_FAILED,
    reason === undefined ? undefined : { context: { reason } },
  );
}

describe('対応表: 8030 の reason → error', () => {
  /** 期待する写像（`null` は送らない）。対応表の全 reason をここに列挙する。 */
  const EXPECTED: Readonly<Record<string, PresentationErrorCode | null>> = {
    // 送れない（取得前・取得失敗・送信先が安全でない・呼び出しの誤用）
    jar_trust_anchors_unconfigured: null,
    missing_request_uri: null,
    non_https_request_uri: null,
    fetch_failed: null,
    insecure_redirect: null,
    http_error: null,
    oversized_body: null,
    empty_request_object: null,
    request_uri_reference: null,
    invalid_now: null,
    insecure_response_uri: null,
    non_public_response_uri: null,
    jar_response_uri_not_public: null,
    // invalid_client
    client_id_not_url: 'invalid_client',
    jar_client_id_not_url: 'invalid_client',
    response_uri_client_id_mismatch: 'invalid_client',
    jar_response_uri_domain_mismatch: 'invalid_client',
    // invalid_request: x5c・署名・alg・typ / exp
    missing_x5c: 'invalid_request',
    invalid_x5c: 'invalid_request',
    rp_cert_untrusted: 'invalid_request',
    jar_signature_invalid: 'invalid_request',
    unsupported_jar_alg: 'invalid_request',
    jar_alg_not_advertised: 'invalid_request',
    jar_typ_mismatch: 'invalid_request',
    jar_request_expired: 'invalid_request',
    // invalid_request: client_id 束縛
    jar_iss_client_id_mismatch: 'invalid_request',
    jar_client_id_mismatch: 'invalid_request',
    jar_san_client_id_mismatch: 'invalid_request',
    verifier_client_id_mismatch: 'invalid_request',
    // invalid_request: x509_hash（HAIP。A で追加された reason）
    jar_x509_hash_malformed: 'invalid_request',
    jar_x509_hash_mismatch: 'invalid_request',
    jar_x509_hash_self_signed_leaf: 'invalid_request',
    jar_x509_hash_trust_anchor_in_x5c: 'invalid_request',
    jar_x509_hash_san_origin_missing: 'invalid_request',
    jar_x509_hash_response_uri_origin_mismatch: 'invalid_request',
    // invalid_request: 要求の欠陥・DCQL 構文
    unsupported_response_type: 'invalid_request',
    nonce_too_short: 'invalid_request',
    invalid_required_loa: 'invalid_request',
    unsupported_dcql_member: 'invalid_request',
    invalid_claim_id: 'invalid_request',
    invalid_claim_sets: 'invalid_request',
    invalid_claim_path: 'invalid_request',
    invalid_trusted_authorities: 'invalid_request',
    invalid_credential_sets: 'invalid_request',
    invalid_credential_query_id: 'invalid_request',
    dcql_too_large: 'invalid_request',
    // invalid_transaction_data
    transaction_data_not_array: 'invalid_transaction_data',
    transaction_data_empty: 'invalid_transaction_data',
    transaction_data_entry_invalid: 'invalid_transaction_data',
    transaction_data_decode_failed: 'invalid_transaction_data',
    transaction_data_shape_invalid: 'invalid_transaction_data',
    transaction_data_type_invalid: 'invalid_transaction_data',
    transaction_data_credential_ids_invalid: 'invalid_transaction_data',
    transaction_data_hashes_alg_invalid: 'invalid_transaction_data',
    transaction_data_hashes_alg_unsupported: 'invalid_transaction_data',
  };

  it('対応表のキーが期待値表と一致する（reason の追加・削除・改名が表に反映される）', () => {
    expect(Object.keys({ ...JAR_FAILURE_ERRORS, ...REQUEST_FAILURE_ERRORS }).sort()).toEqual(
      Object.keys(EXPECTED).sort(),
    );
  });

  for (const [reason, expected] of Object.entries(EXPECTED)) {
    it(`${reason} → ${expected ?? '送らない'}`, () => {
      expect(presentationErrorForFailure(parseFailure(reason))).toBe(expected ?? undefined);
    });
  }

  it('reason を持たない 8030（必須パラメータ欠落・JSON 不正）は invalid_request', () => {
    expect(presentationErrorForFailure(parseFailure())).toBe('invalid_request');
  });

  it('未知の reason・8030 以外の例外・VericertsError でない値は送らない（fail-closed）', () => {
    expect(presentationErrorForFailure(parseFailure('brand_new_reason'))).toBeUndefined();
    expect(presentationErrorForFailure(parseFailure('constructor'))).toBeUndefined();
    expect(
      presentationErrorForFailure(new VericertsError(ErrorCodes.PRESENTATION_SUBMIT_FAILED)),
    ).toBeUndefined();
    expect(presentationErrorForFailure(new Error('x'))).toBeUndefined();
  });
});

describe('対応表: 検証後・送信前の失敗 → error', () => {
  it('8050 は vp_formats_not_supported', () => {
    expect(
      presentationErrorForPresentFailure(new VericertsError(ErrorCodes.FORMAT_NEGOTIATION_FAILED)),
    ).toBe('vp_formats_not_supported');
  });

  it('transaction_data の 8030 / 束縛不能の 8035 は invalid_transaction_data', () => {
    expect(presentationErrorForPresentFailure(parseFailure('transaction_data_type_invalid'))).toBe(
      'invalid_transaction_data',
    );
    for (const reason of [
      'transaction_data_unsupported_format',
      'transaction_data_credential_unresolved',
      'transaction_data_credential_ids_unmatched',
    ]) {
      expect(
        presentationErrorForPresentFailure(
          new VericertsError(ErrorCodes.PRESENTATION_SUBMIT_FAILED, { context: { reason } }),
        ),
      ).toBe('invalid_transaction_data');
    }
  });

  it('RP 認可の拒否（10310 / 10311）は access_denied', () => {
    expect(
      presentationErrorForPresentFailure(new VericertsError(ErrorCodes.RP_ACCESS_SCOPE_VIOLATION)),
    ).toBe('access_denied');
    expect(
      presentationErrorForPresentFailure(
        new VericertsError(ErrorCodes.RP_ACCESS_PURPOSE_VIOLATION),
      ),
    ).toBe('access_denied');
  });

  it('同意との不一致 10402・無関係な 8035・DCQL の 8030 は送らない', () => {
    expect(
      presentationErrorForPresentFailure(
        new VericertsError(ErrorCodes.TRANSACTION_DATA_HASH_MISMATCH, {
          context: { reason: 'transaction_data_consent_mismatch' },
        }),
      ),
    ).toBeUndefined();
    expect(
      presentationErrorForPresentFailure(
        new VericertsError(ErrorCodes.PRESENTATION_SUBMIT_FAILED, {
          context: { reason: 'selection_out_of_range' },
        }),
      ),
    ).toBeUndefined();
    expect(presentationErrorForPresentFailure(parseFailure('invalid_claim_path'))).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// 実際の解析経路
// ---------------------------------------------------------------------------

const VERIFIER_ORIGIN = 'https://verifier.example.com';
const DCQL = JSON.stringify({
  credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: ['urn:eudi:pid:1'] } }],
});

/** 直接形式の提示要求 URI。`undefined` の値はパラメータごと外す。 */
function directUri(overrides: Record<string, string | undefined> = {}): string {
  const params: Record<string, string | undefined> = {
    response_type: 'vp_token',
    client_id: VERIFIER_ORIGIN,
    response_mode: 'direct_post',
    response_uri: `${VERIFIER_ORIGIN}/callback`,
    nonce: 'n-0S6_WzA2Mj-0123456789',
    state: 'state-1',
    dcql_query: DCQL,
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

/** フックの通知を集めながら解析し、元の失敗と通知を返す。 */
async function parseCapturing(
  uri: string,
  options: Parameters<typeof parsePresentationRequest>[1] = {},
): Promise<{ failure: VericertsError; rejections: RequestRejection[] }> {
  const rejections: RequestRejection[] = [];
  try {
    await parsePresentationRequest(uri, {
      ...options,
      onRequestRejected: (rejection) => {
        rejections.push(rejection);
      },
    });
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    return { failure: error as VericertsError, rejections };
  }
  throw new Error('解析が成功した');
}

describe('onRequestRejected: 直接形式', () => {
  const CASES: readonly (readonly [
    string,
    Record<string, string | undefined>,
    PresentationErrorCode,
  ])[] = [
    [
      'response_uri が client_id と別 origin',
      { response_uri: 'https://evil.example/cb' },
      'invalid_client',
    ],
    ['client_id が URL でない', { client_id: 'did:web:verifier.example.com' }, 'invalid_client'],
    ['nonce が短い', { nonce: 'short' }, 'invalid_request'],
    ['response_type が不正', { response_type: 'code' }, 'invalid_request'],
    ['nonce 欠落（reason なしの 8030）', { nonce: undefined }, 'invalid_request'],
    [
      'DCQL に未対応メンバ',
      {
        dcql_query: JSON.stringify({
          credentials: [{ id: 'a', format: 'dc+sd-jwt', multiple: 'x' }],
          foo: 1,
        }),
      },
      'invalid_request',
    ],
    [
      'credential id が重複',
      {
        dcql_query: JSON.stringify({
          credentials: [
            { id: 'a', format: 'dc+sd-jwt' },
            { id: 'a', format: 'dc+sd-jwt' },
          ],
        }),
      },
      'invalid_request',
    ],
    ['transaction_data が配列でない', { transaction_data: '"x"' }, 'invalid_transaction_data'],
    ['transaction_data が空配列', { transaction_data: '[]' }, 'invalid_transaction_data'],
  ];

  for (const [label, overrides, error] of CASES) {
    it(`${label} → ${error}（送信先は未検証のクエリから、元の 8030 は変わらない）`, async () => {
      const { failure, rejections } = await parseCapturing(directUri(overrides));
      expect(failure.code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
      expect(rejections).toHaveLength(1);
      expect(rejections[0]?.error).toBe(error);
      expect(rejections[0]?.target).toEqual({
        responseUri: overrides.response_uri ?? `${VERIFIER_ORIGIN}/callback`,
        responseMode: 'direct_post',
        state: 'state-1',
      });
    });
  }

  it('送信先に clientMetadata・nonce を載せない（未検証の client_metadata を暗号処理へ渡さない）', async () => {
    const { rejections } = await parseCapturing(
      directUri({
        nonce: 'short',
        response_mode: 'direct_post.jwt',
        client_metadata: JSON.stringify({ jwks: { keys: [] } }),
      }),
    );
    expect(rejections[0]?.target).toEqual({
      responseUri: `${VERIFIER_ORIGIN}/callback`,
      responseMode: 'direct_post.jwt',
      state: 'state-1',
    });
  });

  it('state が無ければ target にも付けない', async () => {
    const { rejections } = await parseCapturing(directUri({ nonce: 'short', state: undefined }));
    expect(rejections[0]?.target).not.toHaveProperty('state');
  });

  it('送れない失敗（http / 非公開ホストの response_uri・response_uri 欠落・response_mode 欠落または未対応）では通知しない', async () => {
    for (const overrides of [
      { response_uri: 'http://verifier.example.com/cb' },
      { response_uri: 'https://127.0.0.1/cb', client_id: 'https://127.0.0.1' },
      { response_uri: undefined },
      { response_mode: undefined, nonce: 'short' },
      { response_mode: 'fragment', nonce: 'short' },
      { response_uri: 'not a url', nonce: 'short' },
    ]) {
      const { failure, rejections } = await parseCapturing(directUri(overrides));
      expect(failure.code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
      expect(rejections).toHaveLength(0);
    }
  });

  it('フックが同期で投げても、非同期で reject しても、元の 8030 がそのまま投げられる', async () => {
    const uri = directUri({ nonce: 'short' });
    const baseline = await parsePresentationRequest(uri).catch((e: unknown) => e as VericertsError);
    for (const hook of [
      () => {
        throw new Error('hook bug');
      },
      async () => {
        throw new Error('async hook bug');
      },
    ]) {
      const failure = await parsePresentationRequest(uri, { onRequestRejected: hook }).catch(
        (e: unknown) => e as VericertsError,
      );
      expect(failure).toBeInstanceOf(VericertsError);
      expect((failure as VericertsError).code).toBe((baseline as VericertsError).code);
      expect((failure as VericertsError).context).toEqual((baseline as VericertsError).context);
    }
  });

  it('成功する要求ではフックを呼ばず、戻り値も変わらない', async () => {
    let called = false;
    const withHook = await parsePresentationRequest(directUri(), {
      onRequestRejected: () => {
        called = true;
      },
    });
    expect(called).toBe(false);
    expect(withHook).toEqual(await parsePresentationRequest(directUri()));
  });
});

describe('onRequestRejected: JAR（request_uri 参照形式）', () => {
  const VERIFIER = makeJarSigner();
  const FOREIGN = makeJarSigner();
  const REFERENCE = `openid4vp://?request_uri=${encodeURIComponent(REQUEST_URI)}`;
  const TARGET = {
    responseUri: `${VERIFIER_ORIGIN}/callback`,
    responseMode: 'direct_post',
    state: 'af0ifjsldkj',
  } as const;

  function fetching(jwt: string): { fetchImpl: () => Promise<Response> } {
    return {
      fetchImpl: async () =>
        new Response(jwt, {
          status: 200,
          headers: { 'Content-Type': 'application/oauth-authz-req+jwt' },
        }),
    };
  }

  async function expectRejected(
    jwt: string,
    reason: string,
    error: PresentationErrorCode,
    extra: Parameters<typeof parsePresentationRequest>[1] = {},
    uri = REFERENCE,
    target: PresentationErrorTarget = TARGET,
  ): Promise<void> {
    const { failure, rejections } = await parseCapturing(uri, {
      trustAnchors: VERIFIER.anchors,
      ...fetching(jwt),
      ...extra,
    });
    expect(failure.context).toMatchObject({ reason });
    expect(rejections).toEqual([{ error, target }]);
  }

  it('x5c の Trust Anchor に到達しない（rp_cert_untrusted）→ invalid_request', async () => {
    await expectRejected(signJar(FOREIGN), 'rp_cert_untrusted', 'invalid_request');
  });

  it('x5c 欠落 / 署名不正 / alg / typ / exp → invalid_request', async () => {
    await expectRejected(signJar(VERIFIER, { omitX5c: true }), 'missing_x5c', 'invalid_request');
    await expectRejected(
      signJar(VERIFIER, { tamperedClaims: jarClaims({ nonce: 'tampered-nonce-0123456789ab' }) }),
      'jar_signature_invalid',
      'invalid_request',
    );
    await expectRejected(signJar(VERIFIER), 'jar_alg_not_advertised', 'invalid_request', {
      requestObjectSigningAlgValuesSupported: ['ES384'],
    });
    await expectRejected(
      signJar(VERIFIER, { header: { typ: 'dpop+jwt' } }),
      'jar_typ_mismatch',
      'invalid_request',
    );
    await expectRejected(
      signJar(VERIFIER, { claims: jarClaims({ exp: Math.floor(Date.now() / 1000) - 3600 }) }),
      'jar_request_expired',
      'invalid_request',
    );
  });

  it('署名を保ったまま差し替えた Request Object の送信先は、ペイロードを署名検証せず読む', async () => {
    await expectRejected(
      signJar(VERIFIER, {
        tamperedClaims: jarClaims({
          response_uri: 'https://attacker.example/steal',
          state: 'evil',
        }),
      }),
      'jar_signature_invalid',
      'invalid_request',
      {},
      REFERENCE,
      { responseUri: 'https://attacker.example/steal', responseMode: 'direct_post', state: 'evil' },
    );
  });

  it('client_id 束縛の失敗（iss / deep link / SAN）→ invalid_request', async () => {
    await expectRejected(
      signJar(VERIFIER, { claims: jarClaims({ iss: 'https://other.example' }) }),
      'jar_iss_client_id_mismatch',
      'invalid_request',
    );
    await expectRejected(
      signJar(VERIFIER),
      'jar_client_id_mismatch',
      'invalid_request',
      {},
      `openid4vp://?client_id=${encodeURIComponent('https://attacker.example')}&request_uri=${encodeURIComponent(REQUEST_URI)}`,
    );
    const sanMismatch = makeJarSigner({ origin: 'https://san.example' });
    await expectRejected(signJar(sanMismatch), 'jar_san_client_id_mismatch', 'invalid_request', {
      trustAnchors: sanMismatch.anchors,
    });
  });

  it('response_uri が client_id と別 origin → invalid_client（送信先は Request Object のペイロード）', async () => {
    await expectRejected(
      signJar(VERIFIER, { claims: jarClaims({ response_uri: 'https://other.example/cb' }) }),
      'jar_response_uri_domain_mismatch',
      'invalid_client',
      {},
      REFERENCE,
      { ...TARGET, responseUri: 'https://other.example/cb' },
    );
  });

  it('要求の欠陥（nonce 不足）→ invalid_request', async () => {
    await expectRejected(
      signJar(VERIFIER, { claims: jarClaims({ nonce: 'short' }) }),
      'nonce_too_short',
      'invalid_request',
    );
  });

  it('x509_hash: hash 不正 / 不一致 / 自己署名リーフ / x5c に Trust Anchor → invalid_request', async () => {
    const hashTarget = { ...TARGET, responseUri: HASH_RESPONSE_URI };
    const opts = { trustAnchors: VERIFIER.anchors, now: NOW };
    await expectRejected(
      signX509HashJar(VERIFIER, {
        claims: x509HashClaims(VERIFIER.rp.der, { client_id: 'x509_hash:!!' }),
      }),
      'jar_x509_hash_malformed',
      'invalid_request',
      opts,
      REFERENCE,
      hashTarget,
    );
    await expectRejected(
      signX509HashJar(VERIFIER, {
        claims: x509HashClaims(VERIFIER.rp.der, {
          client_id: x509HashClientId(new Uint8Array([1, 2, 3])),
        }),
      }),
      'jar_x509_hash_mismatch',
      'invalid_request',
      opts,
      REFERENCE,
      hashTarget,
    );
    await expectRejected(
      signX509HashJar(VERIFIER, { header: x5cOf(VERIFIER.rp.der, VERIFIER.ca.der) }),
      'jar_x509_hash_trust_anchor_in_x5c',
      'invalid_request',
      opts,
      REFERENCE,
      hashTarget,
    );
  });

  it('x509_hash: response_uri が公開 https でない（jar_response_uri_not_public）は送信先として安全でないので通知しない', async () => {
    const { failure, rejections } = await parseCapturing(REFERENCE, {
      trustAnchors: VERIFIER.anchors,
      now: NOW,
      ...fetching(
        signX509HashJar(VERIFIER, {
          claims: x509HashClaims(VERIFIER.rp.der, {
            response_uri: 'http://verifier.example.com/cb',
          }),
        }),
      ),
    });
    expect(failure.context).toMatchObject({ reason: 'jar_response_uri_not_public' });
    expect(rejections).toHaveLength(0);
  });

  it('取得前・取得失敗（Trust Anchor 未設定 / 非 https の request_uri / 非 2xx / 空本文）は通知しない', async () => {
    const cases: readonly [string, Parameters<typeof parsePresentationRequest>[1], string][] = [
      [REFERENCE, { ...fetching(signJar(VERIFIER)) }, 'jar_trust_anchors_unconfigured'],
      [
        `openid4vp://?request_uri=${encodeURIComponent('http://verifier.example.com/r')}`,
        { trustAnchors: VERIFIER.anchors, ...fetching(signJar(VERIFIER)) },
        'non_https_request_uri',
      ],
      [
        REFERENCE,
        {
          trustAnchors: VERIFIER.anchors,
          fetchImpl: async () => new Response('boom', { status: 500 }),
        },
        'http_error',
      ],
      [REFERENCE, { trustAnchors: VERIFIER.anchors, ...fetching('   ') }, 'empty_request_object'],
    ];
    for (const [uri, options, reason] of cases) {
      const { failure, rejections } = await parseCapturing(uri, options);
      expect(failure.context).toMatchObject({ reason });
      expect(rejections).toHaveLength(0);
    }
  });

  it('JWS として読めない本文では送信先を作れず通知しない', async () => {
    const { rejections } = await parseCapturing(REFERENCE, {
      trustAnchors: VERIFIER.anchors,
      ...fetching('not-a-jws'),
    });
    expect(rejections).toHaveLength(0);
  });

  it('JAR の取得をやり直さない（フック通知のための追加 GET をしない）', async () => {
    let gets = 0;
    await parseCapturing(REFERENCE, {
      trustAnchors: VERIFIER.anchors,
      fetchImpl: async () => {
        gets += 1;
        return new Response(signJar(FOREIGN), { status: 200 });
      },
    });
    expect(gets).toBe(1);
  });
});
