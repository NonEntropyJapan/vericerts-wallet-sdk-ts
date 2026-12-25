/**
 * DC API（OpenID4VP 1.0 Appendix A）テストの共有フィクスチャ（実鍵・実署名）。
 *
 * 証明書と JWS の組み立ては JAR のフィクスチャを再利用する。multisigned は、同じ payload へ署名した
 * コンパクト JWS を JWS JSON Serialization（`{ payload, signatures }`）へ組み替えて作る。
 */

import { expect } from 'bun:test';
import { type ErrorCode, ErrorCodes, VericertsError } from '../../../../errors.js';
import type { DcApiRequestInput } from '../../../dc-api/index.js';
import { type JarSigner, signJar } from '../../../jar/__tests__/jar-fixtures.js';
import { x509HashClientId } from '../../../jar/__tests__/x509-hash/jar-x509-hash-fixtures.js';

export const ORIGIN = 'https://verifier.example.com';
export const NONCE = 'n-0S6_WzA2Mj-0123456789';
export const VCT = 'urn:test:dc-api:1';
export const DCQL_QUERY = {
  credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: [VCT] } }],
};

/** 署名の有無に依らない認可パラメータ。値が `undefined` のキーは JSON 化で落ちる。 */
export function params(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    response_type: 'vp_token',
    response_mode: 'dc_api',
    nonce: NONCE,
    dcql_query: DCQL_QUERY,
    ...overrides,
  };
}

export function unsigned(data: unknown, origin = ORIGIN): DcApiRequestInput {
  return { protocol: 'openid4vp-v1-unsigned', data, origin };
}

/** `openid4vp-v1-signed` の入力。`claims` は `client_id` と `expected_origins` の上書きも受ける。 */
export function signed(
  signer: JarSigner,
  claims: Record<string, unknown> = {},
  header: Record<string, unknown> = {},
  origin = ORIGIN,
): DcApiRequestInput {
  const request = signJar(signer, {
    claims: params({
      client_id: x509HashClientId(signer.rp.der),
      expected_origins: [ORIGIN],
      ...claims,
    }),
    header,
  });
  return { protocol: 'openid4vp-v1-signed', data: { request }, origin };
}

/** multisigned の 1 署名分（`header` は protected header の上書き）。 */
export interface SignatureSpec {
  readonly signer: JarSigner;
  readonly header?: Record<string, unknown>;
}

/** JWS JSON Serialization の `data`。`claims` は全署名で共有する payload。 */
export function jwsJson(
  specs: readonly SignatureSpec[],
  claims: Record<string, unknown> = {},
): { payload: string; signatures: { protected: string; signature: string }[] } {
  const payload = params({ expected_origins: [ORIGIN], ...claims });
  let payloadSegment = '';
  const signatures = specs.map(({ signer, header }) => {
    const [protectedSegment, segment, signature] = signJar(signer, {
      claims: payload,
      header: { client_id: x509HashClientId(signer.rp.der), ...header },
    }).split('.') as [string, string, string];
    payloadSegment = segment;
    return { protected: protectedSegment, signature };
  });
  return { payload: payloadSegment, signatures };
}

export function multisigned(data: unknown, origin = ORIGIN): DcApiRequestInput {
  return { protocol: 'openid4vp-v1-multisigned', data, origin };
}

/** 固定の `reason` を持つ `VericertsError` で拒否されることを確かめる。 */
export async function expectRejected(
  run: Promise<unknown>,
  reason: string,
  code: ErrorCode = ErrorCodes.OID4VP_REQUEST_PARSE_FAILED,
): Promise<void> {
  const failure = await run.then(
    () => undefined,
    (error: unknown) => error,
  );
  if (!(failure instanceof VericertsError)) {
    throw new Error(`expected VericertsError (${reason}), got ${String(failure)}`);
  }
  expect(failure.code).toBe(code);
  expect(failure.context).toEqual({ reason });
}
