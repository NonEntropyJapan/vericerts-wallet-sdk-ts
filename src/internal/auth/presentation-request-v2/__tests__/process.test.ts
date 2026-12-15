/**
 * `processPresentationRequestV2` のテスト（実署名・実証明書チェーン。モック禁止）。
 *
 * 要点:
 * - 参照形式の JAR は署名・信頼を検証した結果だけが V2 になり、`request_uri` / `request` が埋まる
 * - 失敗は `8030` を割り当て直す（署名・信頼 → `4006`、構造不正 → `4005`、取得失敗・Trust Anchor 未設定 → `8030`）
 * - `spec_version` は署名検証後の値だけを読み、既定値と異なれば `4007`
 * - `presentation_definition` は構造検証、`vp_formats` は受け入れ可能なフォーマット無しを `8050`
 */

import { describe, expect, it } from 'bun:test';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import type { FetchLike } from '../../../fetch-di.js';
import {
  CLIENT_ID,
  jarClaims,
  makeJarSigner,
  REQUEST_URI,
  signJar,
} from '../../jar/__tests__/jar-fixtures.js';
import { PRESENTATION_REQUEST_V2_SPEC_VERSION } from '../../request-v2.js';
import { assignV2ErrorCode } from '../error-mapping.js';
import { processPresentationRequestV2 } from '../process.js';

const VERIFIER = makeJarSigner();
const TRUST = { trustAnchors: VERIFIER.anchors } as const;
const REFERENCE_URI = `openid4vp://?request_uri=${encodeURIComponent(REQUEST_URI)}`;
const VALID_PD = {
  id: 'pd-1',
  input_descriptors: [{ id: 'd-1', constraints: { fields: [{ path: ['$.vct'] }] } }],
};

function jarFetch(jwt: string, urls?: string[]): FetchLike {
  return async (url) => {
    urls?.push(url);
    return new Response(jwt, { status: 200 });
  };
}

function directUri(overrides: Record<string, string> = {}): string {
  const params = new URLSearchParams({
    response_type: 'vp_token',
    client_id: CLIENT_ID,
    response_mode: 'direct_post',
    response_uri: `${CLIENT_ID}/callback`,
    nonce: 'n-direct-0123456789abcdef',
    state: 's-direct',
    ...overrides,
  });
  return `openid4vp://?${params.toString()}`;
}

async function failureOf(promise: Promise<unknown>): Promise<VericertsError> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    return error as VericertsError;
  }
  throw new Error('should have thrown');
}

function reasonOf(error: VericertsError): unknown {
  return (error.context as Record<string, unknown> | undefined)?.reason;
}

describe('processPresentationRequestV2: 成功', () => {
  it('参照形式は検証済みの JAR を V2 に写し、request_uri と request を埋める', async () => {
    const signed = signJar(VERIFIER, {
      claims: jarClaims({ nonce: 'n-jar-0123456789abcdef0', state: 's-jar', required_loa: 'high' }),
    });
    const urls: string[] = [];

    const v2 = await processPresentationRequestV2(REFERENCE_URI, {
      ...TRUST,
      fetchImpl: jarFetch(signed, urls),
    });

    expect(v2).toEqual({
      id: 's-jar',
      spec_version: PRESENTATION_REQUEST_V2_SPEC_VERSION,
      vp_formats: {},
      challenge: 'n-jar-0123456789abcdef0',
      domain: CLIENT_ID,
      request_uri: REQUEST_URI,
      request: signed,
      extensions: { required_loa: 'high' },
    });
    expect(urls).toEqual([REQUEST_URI]);
  });

  it('直接形式は Trust Anchor 無しで処理され、request_uri / request / extensions を持たない', async () => {
    const v2 = await processPresentationRequestV2(directUri());

    expect(v2.id).toBe('s-direct');
    expect(v2.challenge).toBe('n-direct-0123456789abcdef');
    expect(v2.domain).toBe(CLIENT_ID);
    expect(Object.hasOwn(v2, 'request_uri')).toBe(false);
    expect(Object.hasOwn(v2, 'request')).toBe(false);
    expect(Object.hasOwn(v2, 'extensions')).toBe(false);
  });

  it('直接形式の required_loa を extensions に載せ、未知の拡張は載せない', async () => {
    const v2 = await processPresentationRequestV2(
      directUri({ required_loa: 'substantial', unknown_extension: 'x' }),
    );

    expect(v2.extensions).toEqual({ required_loa: 'substantial' });
  });

  it('presentation_definition と、受け入れ可能なフォーマットを含む vp_formats を通す', async () => {
    const signed = signJar(VERIFIER, {
      claims: jarClaims({
        presentation_definition: VALID_PD,
        client_metadata: { vp_formats: { mso_mdoc: {}, 'dc+sd-jwt': { alg: ['ES256'] } } },
      }),
    });

    const v2 = await processPresentationRequestV2(REFERENCE_URI, {
      ...TRUST,
      fetchImpl: jarFetch(signed),
    });

    expect(v2.presentation_definition).toEqual(VALID_PD);
    expect(Object.keys(v2.vp_formats)).toEqual(['mso_mdoc', 'dc+sd-jwt']);
  });

  it('spec_version が既定値と一致すれば通す（直接形式・JAR 形式）', async () => {
    const direct = await processPresentationRequestV2(
      directUri({ spec_version: PRESENTATION_REQUEST_V2_SPEC_VERSION }),
    );
    const signed = signJar(VERIFIER, {
      claims: jarClaims({ spec_version: PRESENTATION_REQUEST_V2_SPEC_VERSION }),
    });
    const jar = await processPresentationRequestV2(REFERENCE_URI, {
      ...TRUST,
      fetchImpl: jarFetch(signed),
    });

    expect(direct.spec_version).toBe(PRESENTATION_REQUEST_V2_SPEC_VERSION);
    expect(jar.spec_version).toBe(PRESENTATION_REQUEST_V2_SPEC_VERSION);
  });
});

describe('processPresentationRequestV2: JAR の署名・信頼検証の失敗は 4006', () => {
  it('署名後にペイロードを差し替えた JAR', async () => {
    const tampered = signJar(VERIFIER, {
      tamperedClaims: jarClaims({ nonce: 'n-evil-0123456789abcdef' }),
    });

    const error = await failureOf(
      processPresentationRequestV2(REFERENCE_URI, { ...TRUST, fetchImpl: jarFetch(tampered) }),
    );

    expect(error.code).toBe(ErrorCodes.JAR_SIGNATURE_INVALID);
    expect(reasonOf(error)).toBe('jar_signature_invalid');
  });

  it('Trust Anchor に到達しない RP 証明書', async () => {
    const other = makeJarSigner();
    const signed = signJar(other);

    const error = await failureOf(
      processPresentationRequestV2(REFERENCE_URI, { ...TRUST, fetchImpl: jarFetch(signed) }),
    );

    expect(error.code).toBe(ErrorCodes.JAR_SIGNATURE_INVALID);
    expect(reasonOf(error)).toBe('rp_cert_untrusted');
  });

  it('x5c の無い JAR', async () => {
    const signed = signJar(VERIFIER, { omitX5c: true });

    const error = await failureOf(
      processPresentationRequestV2(REFERENCE_URI, { ...TRUST, fetchImpl: jarFetch(signed) }),
    );

    expect(error.code).toBe(ErrorCodes.JAR_SIGNATURE_INVALID);
    expect(reasonOf(error)).toBe('missing_x5c');
  });

  it('署名前の spec_version は読まない（差し替えられた JAR は 4007 ではなく 4006）', async () => {
    const tampered = signJar(VERIFIER, {
      tamperedClaims: jarClaims({ spec_version: 'https://example.test/other' }),
    });

    const error = await failureOf(
      processPresentationRequestV2(REFERENCE_URI, { ...TRUST, fetchImpl: jarFetch(tampered) }),
    );

    expect(error.code).toBe(ErrorCodes.JAR_SIGNATURE_INVALID);
  });
});

describe('processPresentationRequestV2: 取得失敗・Trust Anchor 未設定は 8030 のまま', () => {
  it('Trust Anchor 未設定の参照形式は取得せずに拒否する', async () => {
    const urls: string[] = [];

    const error = await failureOf(
      processPresentationRequestV2(REFERENCE_URI, {
        fetchImpl: jarFetch(signJar(VERIFIER), urls),
      }),
    );

    expect(error.code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
    expect(reasonOf(error)).toBe('jar_trust_anchors_unconfigured');
    expect(urls).toEqual([]);
  });

  it('非 2xx の応答', async () => {
    const error = await failureOf(
      processPresentationRequestV2(REFERENCE_URI, {
        ...TRUST,
        fetchImpl: async () => new Response('', { status: 500 }),
      }),
    );

    expect(error.code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
    expect(reasonOf(error)).toBe('http_error');
  });

  it('非 HTTPS の request_uri', async () => {
    const error = await failureOf(
      processPresentationRequestV2('openid4vp://?request_uri=http://verifier.example.com/r', {
        ...TRUST,
        fetchImpl: jarFetch(signJar(VERIFIER)),
      }),
    );

    expect(error.code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
    expect(reasonOf(error)).toBe('non_https_request_uri');
  });
});

describe('processPresentationRequestV2: 要求の構造不正は 4005', () => {
  it('必須パラメータ（nonce）の欠落', async () => {
    const params = new URLSearchParams({
      response_type: 'vp_token',
      client_id: CLIENT_ID,
      response_mode: 'direct_post',
      response_uri: `${CLIENT_ID}/callback`,
      state: 's',
    });

    const error = await failureOf(
      processPresentationRequestV2(`openid4vp://?${params.toString()}`),
    );

    expect(error.code).toBe(ErrorCodes.PRES_REQ_V2_SCHEMA_INVALID);
  });

  it('署名検証を通った JAR でも transaction_data の形状不正は 4005（reason を引き継ぐ）', async () => {
    const signed = signJar(VERIFIER, { claims: jarClaims({ transaction_data: [] }) });

    const error = await failureOf(
      processPresentationRequestV2(REFERENCE_URI, { ...TRUST, fetchImpl: jarFetch(signed) }),
    );

    expect(error.code).toBe(ErrorCodes.PRES_REQ_V2_SCHEMA_INVALID);
    expect(reasonOf(error)).toBe('transaction_data_empty');
  });

  it('直接形式の transaction_data が配列でない', async () => {
    const error = await failureOf(
      processPresentationRequestV2(directUri({ transaction_data: '"x"' })),
    );

    expect(error.code).toBe(ErrorCodes.PRES_REQ_V2_SCHEMA_INVALID);
    expect(reasonOf(error)).toBe('transaction_data_not_array');
  });

  it('dcql_query の構文不正', async () => {
    const error = await failureOf(
      processPresentationRequestV2(directUri({ dcql_query: '{"credentials":[]}' })),
    );

    expect(error.code).toBe(ErrorCodes.PRES_REQ_V2_SCHEMA_INVALID);
  });

  it('presentation_definition の構造不正（input_descriptors 無し）', async () => {
    const signed = signJar(VERIFIER, {
      claims: jarClaims({ presentation_definition: { id: 'pd-1' } }),
    });

    const error = await failureOf(
      processPresentationRequestV2(REFERENCE_URI, { ...TRUST, fetchImpl: jarFetch(signed) }),
    );

    expect(error.code).toBe(ErrorCodes.PRES_REQ_V2_SCHEMA_INVALID);
  });

  it('spec_version が文字列でない JAR クレーム', async () => {
    const signed = signJar(VERIFIER, { claims: jarClaims({ spec_version: 2 }) });

    const error = await failureOf(
      processPresentationRequestV2(REFERENCE_URI, { ...TRUST, fetchImpl: jarFetch(signed) }),
    );

    expect(error.code).toBe(ErrorCodes.PRES_REQ_V2_SCHEMA_INVALID);
  });
});

describe('processPresentationRequestV2: 未対応 spec_version は 4007', () => {
  it('直接形式のクエリ', async () => {
    const error = await failureOf(
      processPresentationRequestV2(directUri({ spec_version: 'https://example.test/v9' })),
    );

    expect(error.code).toBe(ErrorCodes.PRES_REQ_SPEC_VERSION_UNSUPPORTED);
  });

  it('署名検証済み JAR のクレーム（値は context に載せない）', async () => {
    const signed = signJar(VERIFIER, {
      claims: jarClaims({ spec_version: 'https://example.test/v9' }),
    });

    const error = await failureOf(
      processPresentationRequestV2(REFERENCE_URI, { ...TRUST, fetchImpl: jarFetch(signed) }),
    );

    expect(error.code).toBe(ErrorCodes.PRES_REQ_SPEC_VERSION_UNSUPPORTED);
    expect(JSON.stringify(error.context ?? {})).not.toContain('example.test');
  });

  it('JAR 形式ではクエリの spec_version を読まない（RFC 9101 §6.3 の優先）', async () => {
    const signed = signJar(VERIFIER);
    const uri = `${REFERENCE_URI}&spec_version=${encodeURIComponent('https://example.test/v9')}`;

    const v2 = await processPresentationRequestV2(uri, { ...TRUST, fetchImpl: jarFetch(signed) });

    expect(v2.spec_version).toBe(PRESENTATION_REQUEST_V2_SPEC_VERSION);
  });
});

describe('processPresentationRequestV2: vp_formats の受け入れ可否は 8050', () => {
  function jarWithFormats(vpFormats: Record<string, unknown>) {
    return {
      ...TRUST,
      fetchImpl: jarFetch(
        signJar(VERIFIER, { claims: jarClaims({ client_metadata: { vp_formats: vpFormats } }) }),
      ),
    };
  }

  it('SDK が扱えるフォーマットが 1 つも無い', async () => {
    const error = await failureOf(
      processPresentationRequestV2(REFERENCE_URI, jarWithFormats({ mso_mdoc: {}, ldp_vc: {} })),
    );

    expect(error.code).toBe(ErrorCodes.FORMAT_NEGOTIATION_FAILED);
  });

  it('vp_formats が空なら制約なしとして通す', async () => {
    const v2 = await processPresentationRequestV2(REFERENCE_URI, jarWithFormats({}));

    expect(v2.vp_formats).toEqual({});
  });

  it('Object.prototype のメンバ名（constructor）は受け入れ可能なフォーマットにならない', async () => {
    const error = await failureOf(
      processPresentationRequestV2(REFERENCE_URI, jarWithFormats({ constructor: {} })),
    );

    expect(error.code).toBe(ErrorCodes.FORMAT_NEGOTIATION_FAILED);
  });
});

describe('assignV2ErrorCode', () => {
  it('8030 以外の VericertsError と、VericertsError でない例外はそのまま返す', () => {
    const other = new VericertsError(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    const plain = new TypeError('boom');

    expect(assignV2ErrorCode(other)).toBe(other);
    expect(assignV2ErrorCode(plain)).toBe(plain);
  });

  it('reason の無い 8030 は 4005 にする（context は付けない）', () => {
    const mapped = assignV2ErrorCode(
      new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED),
    ) as VericertsError;

    expect(mapped.code).toBe(ErrorCodes.PRES_REQ_V2_SCHEMA_INVALID);
    expect(mapped.context).toBeUndefined();
  });
});
