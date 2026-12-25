/**
 * DC API の応答生成（`dc_api` / `dc_api.jwt`）と audience `origin:<Origin>` の束縛。
 */

import { describe, expect, it } from 'bun:test';
import { decodeCompactJws } from '../../../../credential/vc/jws.js';
import { type ErrorCode, ErrorCodes } from '../../../../errors.js';
import {
  buildDcApiVPToken,
  createDcApiErrorResponse,
  createDcApiResponse,
  type DcApiPresentationRequest,
  parseDcApiRequest,
} from '../../../dc-api/index.js';
import {
  buildSdJwtVc,
  HOLDER_DID,
  holderSigner,
} from '../../../eudi/presentation/__tests__/presentation-fixtures.js';
import { makeJarSigner } from '../../../jar/__tests__/jar-fixtures.js';
import { buildVPToken, type PresentationInput } from '../../../oid4vp/oid4vp.js';
import type { DcqlVpToken } from '../../../oid4vp/vp-token.js';
import {
  clientMetadataV1,
  decryptJwe,
  RECIPIENT_SECRET,
} from '../direct-post-jwt/direct-post-jwt.fixtures.js';
import {
  DCQL_QUERY,
  expectRejected,
  NONCE,
  ORIGIN,
  params,
  signed,
  unsigned,
  VCT,
} from './dc-api.fixtures.js';

const AUDIENCE = `origin:${ORIGIN}`;
const input = (): PresentationInput => ({
  format: 'dc+sd-jwt',
  sdJwt: buildSdJwtVc(VCT, { n: 1 }),
  disclosedClaims: ['n'],
  signer: holderSigner(),
});
const request = (overrides: Record<string, unknown> = {}) =>
  parseDcApiRequest(unsigned(params(overrides)));

/** `vp_token.pid` の KB-JWT の payload。 */
function keyBindingOf(token: DcqlVpToken): Record<string, unknown> {
  const presentation = token.pid as string;
  return decodeCompactJws(presentation.slice(presentation.lastIndexOf('~') + 1)).payload;
}

describe('buildDcApiVPToken', () => {
  it('KB-JWT の aud を origin:<Origin> にする（署名付き要求でも client_id ではない）', async () => {
    const signer = makeJarSigner();
    const verified = await parseDcApiRequest(signed(signer), { trustAnchors: signer.anchors });
    for (const target of [await request(), verified]) {
      expect(keyBindingOf(buildDcApiVPToken(target, [input()]))).toMatchObject({
        aud: AUDIENCE,
        nonce: NONCE,
      });
    }
  });

  it.each<[string, string, ErrorCode | undefined]>([
    [`${VCT}:n`, 'age', undefined],
    [`${VCT}:other`, 'age', ErrorCodes.RP_ACCESS_SCOPE_VIOLATION],
    [`${VCT}:n`, 'marketing', ErrorCodes.RP_ACCESS_PURPOSE_VIOLATION],
  ])('認可スコープ %s に purpose=%s の要求を判定する', async (attribute, purpose, code) => {
    const signer = makeJarSigner({ scope: { attributes: [attribute], purposes: ['age'] } });
    const [query] = DCQL_QUERY.credentials;
    const verified = await parseDcApiRequest(
      signed(signer, {
        purpose,
        dcql_query: { credentials: [{ ...query, claims: [{ path: ['n'] }] }] },
      }),
      { trustAnchors: signer.anchors },
    );
    if (code === undefined) {
      expect(keyBindingOf(buildDcApiVPToken(verified, [input()])).aud).toBe(AUDIENCE);
    } else {
      expect(() => buildDcApiVPToken(verified, [input()])).toThrow(
        expect.objectContaining({ code }),
      );
    }
  });

  it('transaction_data を KB-JWT に束縛する', async () => {
    const transactionData = Buffer.from(
      JSON.stringify({ type: 'payment', credential_ids: ['pid'] }),
    ).toString('base64url');
    const token = buildDcApiVPToken(await request({ transaction_data: [transactionData] }), [
      input(),
    ]);
    expect(keyBindingOf(token).transaction_data_hashes).toHaveLength(1);
  });
});

describe('createDcApiResponse', () => {
  it('dc_api は vp_token だけを返す', async () => {
    const target = await request();
    const vpToken = buildDcApiVPToken(target, [input()]);
    expect(await createDcApiResponse(target, vpToken)).toEqual({ vp_token: vpToken });
  });

  it('dc_api.jwt は vp_token だけを暗号化した response を返す', async () => {
    const target = await request({
      response_mode: 'dc_api.jwt',
      client_metadata: clientMetadataV1(['A256GCM']),
    });
    const vpToken = buildDcApiVPToken(target, [input()]);
    const response = await createDcApiResponse(target, vpToken);
    expect(Object.keys(response)).toEqual(['response']);
    if (!('response' in response)) {
      throw new Error('dc_api.jwt must return response');
    }
    expect(JSON.parse(await decryptJwe(response.response, RECIPIENT_SECRET))).toEqual({
      vp_token: { ...vpToken },
    });
  });

  it('暗号化パラメータが無い dc_api.jwt は平文へ落とさず 8036 で失敗する', async () => {
    const target = await request({ response_mode: 'dc_api.jwt' });
    await expectRejected(
      createDcApiResponse(target, buildDcApiVPToken(target, [input()])),
      'client_metadata_missing',
      ErrorCodes.VP_RESPONSE_ENCRYPTION_UNSUPPORTED,
    );
  });

  it('enc の指定を省いた要求（仕様の既定は A128GCM）は 8036 で失敗する', async () => {
    const { jwks } = clientMetadataV1(['A256GCM']);
    const target = await request({ response_mode: 'dc_api.jwt', client_metadata: { jwks } });
    await expectRejected(
      createDcApiResponse(target, buildDcApiVPToken(target, [input()])),
      'unsupported_response_encryption_alg',
      ErrorCodes.VP_RESPONSE_ENCRYPTION_UNSUPPORTED,
    );
  });

  it('jwt_vc_json の提示も aud=origin:<Origin> で受け付ける', async () => {
    const target = await request({
      dcql_query: { credentials: [{ id: 'pid', format: 'jwt_vc_json' }] },
    });
    const vpToken = buildDcApiVPToken(target, [
      {
        format: 'jwt_vc_json',
        holder: HOLDER_DID,
        verifiableCredentials: ['eyJ.eyJ.sig'],
        signer: holderSigner(),
      },
    ]);
    expect(decodeCompactJws(vpToken.pid as string).payload.aud).toBe(AUDIENCE);
    await expect(createDcApiResponse(target, vpToken)).resolves.toEqual({ vp_token: vpToken });
  });

  it.each<[string, { clientId: string; nonce: string }]>([
    ['client_id 宛', { clientId: ORIGIN, nonce: NONCE }],
    ['別の origin 宛', { clientId: 'origin:https://attacker.example', nonce: NONCE }],
    ['別の nonce', { clientId: AUDIENCE, nonce: 'z'.repeat(32) }],
  ])('%s の提示を拒否する', async (_label, binding) => {
    const target = await request();
    const vpToken = buildVPToken({ ...binding, dcqlQuery: target.dcqlQuery }, [
      input(),
    ]) as DcqlVpToken;
    await expectRejected(
      createDcApiResponse(target, vpToken),
      'dc_api_presentation_binding_mismatch',
      ErrorCodes.HOLDER_BIND_MISMATCH,
    );
  });

  it.each([
    buildSdJwtVc(VCT, { n: 1 }),
    'not-a-jwt',
    1,
  ])('holder binding を読めない提示 %# を拒否する', async (presentation) => {
    await expectRejected(
      createDcApiResponse(await request(), { pid: presentation } as unknown as DcqlVpToken),
      'dc_api_presentation_binding_mismatch',
      ErrorCodes.HOLDER_BIND_MISMATCH,
    );
  });

  it.each([
    [{}],
    ['eyJ.eyJ.sig'],
    [['eyJ.eyJ.sig']],
    [null],
  ])('DCQL 形でない vp_token %j を拒否する', async (vpToken) => {
    await expectRejected(
      createDcApiResponse(await request(), vpToken as unknown as DcqlVpToken),
      'vp_token_not_dcql',
      ErrorCodes.PRESENTATION_SUBMIT_FAILED,
    );
  });

  it('dc_api 系でない response_mode の要求には応答を作らない', async () => {
    const target = await request();
    const redirect = {
      ...target,
      responseMode: 'direct_post',
    } as unknown as DcApiPresentationRequest;
    await expectRejected(
      createDcApiResponse(redirect, buildDcApiVPToken(target, [input()])),
      'unsupported_response_mode',
      ErrorCodes.PRESENTATION_SUBMIT_FAILED,
    );
  });

  it('エラー応答は error だけを持つ', () => {
    expect(createDcApiErrorResponse('access_denied')).toEqual({ error: 'access_denied' });
  });
});
