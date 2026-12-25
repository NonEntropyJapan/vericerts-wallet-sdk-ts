/**
 * DC API の unsigned 要求の解析と、redirect 系が `origin:` prefix を受け付けないこと。
 */

import { describe, expect, it } from 'bun:test';
import { ErrorCodes } from '../../../../errors.js';
import { parseDcApiRequest } from '../../../dc-api/index.js';
import { parseAuthorizationRequest } from '../../../request.js';
import { expectRejected, NONCE, ORIGIN, params, unsigned } from './dc-api.fixtures.js';

describe('parseDcApiRequest: openid4vp-v1-unsigned', () => {
  it.each(['dc_api', 'dc_api.jwt'] as const)('response_mode=%s を解析する', async (mode) => {
    const request = await parseDcApiRequest(unsigned(params({ response_mode: mode })));
    expect(request.protocol).toBe('openid4vp-v1-unsigned');
    expect(request.origin).toBe(ORIGIN);
    expect(request.responseMode).toBe(mode);
    expect(request.nonce).toBe(NONCE);
    expect(request.dcqlQuery.credentials.map((c) => c.id)).toEqual(['pid']);
  });

  it('client_id / expected_origins / state / response_uri と未知のパラメータは無視する', async () => {
    const request = await parseDcApiRequest(
      unsigned(
        params({
          client_id: 'x509_san_dns:attacker.example',
          expected_origins: ['https://other.example'],
          state: 's',
          response_uri: 'https://attacker.example/cb',
          unknown: 1,
        }),
      ),
    );
    expect(Object.keys(request).sort()).toEqual([
      'dcqlQuery',
      'nonce',
      'origin',
      'protocol',
      'responseMode',
      'responseType',
    ]);
  });

  it('client_metadata / transaction_data / required_loa / purpose を引き継ぐ', async () => {
    const request = await parseDcApiRequest(
      unsigned(
        params({
          client_metadata: { encrypted_response_enc_values_supported: ['A256GCM'] },
          transaction_data: ['eyJ9'],
          required_loa: 'high',
          purpose: 'age-check',
        }),
      ),
    );
    expect(request.clientMetadata).toEqual({
      encrypted_response_enc_values_supported: ['A256GCM'],
    });
    expect(request.transactionData).toEqual(['eyJ9']);
    expect(request.requiredLoA).toBe('high');
    expect(request.purpose).toBe('age-check');
  });

  it('ネイティブアプリの origin は直列化を課さずに受け付ける', async () => {
    const origin = 'android:apk-key-hash:2jmj7l5rSw0yVb_vlWAYkK_YBwk';
    await expect(parseDcApiRequest(unsigned(params(), origin))).resolves.toMatchObject({ origin });
  });

  it.each([
    '',
    'null',
    'https://verifier.example.com/',
    'https://verifier.example.com/path',
    'https://VERIFIER.example.com',
    'https://',
    'android:apk key',
  ])('origin の直列化でない値 %p を拒否する', async (origin) => {
    await expectRejected(parseDcApiRequest(unsigned(params(), origin)), 'invalid_origin');
  });

  it('§5.9.3: origin prefix の client_id を拒否する', async () => {
    await expectRejected(
      parseDcApiRequest(unsigned(params({ client_id: `origin:${ORIGIN}` }))),
      'origin_client_id_prefix',
    );
  });

  it.each<[Record<string, unknown>, string]>([
    [{ request: 'eyJ.eyJ.sig' }, 'unexpected_request_object'],
    [{ response_type: 'code' }, 'unsupported_response_type'],
    [{ response_mode: 'direct_post' }, 'unsupported_response_mode'],
    [{ response_mode: undefined }, 'unsupported_response_mode'],
    [{ nonce: undefined }, 'missing_nonce'],
    [{ nonce: 'short' }, 'nonce_too_short'],
    [{ dcql_query: undefined }, 'missing_dcql_query'],
    [{ dcql_query: '{}' }, 'missing_dcql_query'],
    [{ client_metadata: [] }, 'invalid_client_metadata'],
    [{ transaction_data: [] }, 'transaction_data_empty'],
    [{ required_loa: 'HIGH' }, 'invalid_required_loa'],
    [{ purpose: 1 }, 'invalid_purpose'],
  ])('不正なパラメータ %j を拒否する', async (overrides, reason) => {
    await expectRejected(parseDcApiRequest(unsigned(params(overrides))), reason);
  });

  it.each([
    [undefined],
    [null],
    ['request'],
    [[]],
    [1n],
  ])('object でない data %p を拒否する', async (data) => {
    await expectRejected(parseDcApiRequest(unsigned(data)), 'invalid_request_data');
  });

  it('未対応の protocol を拒否する', async () => {
    await expectRejected(
      parseDcApiRequest({ protocol: 'openid4vp', data: params(), origin: ORIGIN }),
      'unsupported_protocol',
    );
  });
});

describe('redirect 系', () => {
  it('§5.9.3: origin prefix の client_id を受け付けない', () => {
    const uri = `openid4vp://?${new URLSearchParams({
      response_type: 'vp_token',
      client_id: `origin:${ORIGIN}`,
      response_mode: 'direct_post',
      response_uri: `${ORIGIN}/callback`,
      nonce: NONCE,
      state: 's',
    })}`;
    expect(() => parseAuthorizationRequest(uri)).toThrow(
      expect.objectContaining({ code: ErrorCodes.OID4VP_REQUEST_PARSE_FAILED }),
    );
  });
});
