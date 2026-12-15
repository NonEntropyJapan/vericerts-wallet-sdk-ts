/**
 * `Wallet.processPresentationRequestV2` の配線テスト。
 *
 * `createWallet({ rpTrustAnchors, eudiFetchImpl })` の 2 つのオプションが JAR の取得と署名検証まで
 * 伝播すること、アクティブペルソナ・保持 Credential に依らず呼べること、検証失敗が fail-closed
 * （`4006` / `8030`）になることを固定する。ネットワークは `eudiFetchImpl` の注入だけで再現する。
 */

import { describe, expect, it } from 'bun:test';
import {
  jarClaims,
  makeJarSigner,
  signJar,
} from '../../../internal/auth/jar/__tests__/jar-fixtures.js';
import { PRESENTATION_REQUEST_V2_SPEC_VERSION } from '../../../internal/auth/request-v2.js';
import { ErrorCodes, type VericertsError } from '../../../internal/errors.js';
import { PID_VCT } from '../../../internal/eudi/pid/index.js';
import {
  buildSdJwtVc,
  createStub,
  RESPONSE_URI,
  setupWallet,
  VERIFIER_CLIENT_ID,
} from './eudi-fixtures.js';

const JAR_REQUEST_URI = `${VERIFIER_CLIENT_ID}/request/v2`;
const REFERENCE_REQUEST_URI = `openid4vp://?request_uri=${encodeURIComponent(JAR_REQUEST_URI)}`;
const VERIFIER = makeJarSigner({ origin: VERIFIER_CLIENT_ID });

function signedJar(): string {
  return signJar(VERIFIER, {
    claims: jarClaims({
      iss: VERIFIER_CLIENT_ID,
      client_id: VERIFIER_CLIENT_ID,
      response_uri: RESPONSE_URI,
      nonce: 'n-wallet-v2-0123456789ab',
      state: 'state-wallet-v2',
    }),
  });
}

function jarRoute(jwt: string): Readonly<Record<string, () => Response>> {
  return { [JAR_REQUEST_URI]: () => new Response(jwt, { status: 200 }) };
}

function newStub(jwt: string) {
  return createStub(buildSdJwtVc(PID_VCT, {}), jarRoute(jwt));
}

describe('Wallet.processPresentationRequestV2', () => {
  it('rpTrustAnchors で JAR を検証し、request_uri / request を埋めた V2 を返す', async () => {
    const jar = signedJar();
    const stub = newStub(jar);
    const wallet = await setupWallet({
      eudiFetchImpl: stub.fetchImpl,
      rpTrustAnchors: VERIFIER.anchors,
    });

    const v2 = await wallet.processPresentationRequestV2(REFERENCE_REQUEST_URI);

    expect(v2).toEqual({
      id: 'state-wallet-v2',
      spec_version: PRESENTATION_REQUEST_V2_SPEC_VERSION,
      vp_formats: {},
      challenge: 'n-wallet-v2-0123456789ab',
      domain: VERIFIER_CLIENT_ID,
      request_uri: JAR_REQUEST_URI,
      request: jar,
    });
    // 取得は注入した fetch のみ。提示（VP Token の送信）はしない。
    expect(stub.calls.map((call) => call.url)).toEqual([JAR_REQUEST_URI]);
  });

  it('別の CA の Trust Anchor では 4006（fail-closed）', async () => {
    const stub = newStub(signedJar());
    const wallet = await setupWallet({
      eudiFetchImpl: stub.fetchImpl,
      rpTrustAnchors: makeJarSigner({ origin: VERIFIER_CLIENT_ID }).anchors,
    });

    const error = await wallet
      .processPresentationRequestV2(REFERENCE_REQUEST_URI)
      .catch((e: VericertsError) => e);

    expect((error as VericertsError).code).toBe(ErrorCodes.JAR_SIGNATURE_INVALID);
  });

  it('rpTrustAnchors 未設定の参照形式は 8030 で、取得しない', async () => {
    const stub = newStub(signedJar());
    const wallet = await setupWallet({ eudiFetchImpl: stub.fetchImpl });

    const error = await wallet
      .processPresentationRequestV2(REFERENCE_REQUEST_URI)
      .catch((e: VericertsError) => e);

    expect((error as VericertsError).code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
    expect((error as VericertsError).context).toMatchObject({
      reason: 'jar_trust_anchors_unconfigured',
    });
    expect(stub.calls).toEqual([]);
  });

  it('Object.prototype.rpTrustAnchors の汚染値を Trust Anchor に採らない', async () => {
    const attacker = makeJarSigner({ origin: VERIFIER_CLIENT_ID });
    Object.defineProperty(Object.prototype, 'rpTrustAnchors', {
      configurable: true,
      value: attacker.anchors,
    });
    try {
      const stub = newStub(
        signJar(attacker, {
          claims: jarClaims({
            iss: VERIFIER_CLIENT_ID,
            client_id: VERIFIER_CLIENT_ID,
            response_uri: RESPONSE_URI,
          }),
        }),
      );
      const wallet = await setupWallet({ eudiFetchImpl: stub.fetchImpl });

      const error = await wallet
        .processPresentationRequestV2(REFERENCE_REQUEST_URI)
        .catch((e: VericertsError) => e);

      expect((error as VericertsError).code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
    } finally {
      delete (Object.prototype as unknown as Record<string, unknown>).rpTrustAnchors;
    }
  });

  it('直接形式は Trust Anchor 無しでも V2 を返す', async () => {
    const stub = newStub(signedJar());
    const wallet = await setupWallet({ eudiFetchImpl: stub.fetchImpl });
    const params = new URLSearchParams({
      response_type: 'vp_token',
      client_id: VERIFIER_CLIENT_ID,
      response_mode: 'direct_post',
      response_uri: RESPONSE_URI,
      nonce: 'n-direct-v2-0123456789abc',
      state: 'state-direct-v2',
    });

    const v2 = await wallet.processPresentationRequestV2(`openid4vp://?${params.toString()}`);

    expect(v2.id).toBe('state-direct-v2');
    expect(stub.calls).toEqual([]);
  });
});
