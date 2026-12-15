/**
 * `presentPIDCredential` / `presentEAACredential` の WUA / WUA-PoP 添付（常に必須・fail-closed）のテスト。
 *
 * - 応答パラメータ `wallet_attestation` が `<WUA>~<WUA-PoP>` の 1 文字列で載り、WUA-PoP の `aud` / `nonce` が
 *   Verifier 向け（`client_id` / 要求の `nonce`）で Holder 鍵署名であること
 * - `direct_post.jwt` では JWE ペイロード内にのみ載り、平文フォームに出ないこと
 * - WUA の組み立て関数が無い提示は、要求の取得（通信）より前に `10101` で拒否し、無添付で続行しないこと
 * - `cnf.jwk` が署名鍵と不一致（`10104`）なら KB-JWT の署名も送信も行わないこと
 */

import { describe, expect, test } from 'bun:test';
import { base64urlnopad } from '@scure/base';
import { withPollutedPrototypeAsync } from '../../../../__tests__/prototype-pollution.fixtures.js';
import { type CredentialSigner, createPrivateKeySigner } from '../../../../credential/vc/signer.js';
import { ErrorCodes, VericertsError } from '../../../../errors.js';
import { WUA_CLIENT_ASSERTION_TYPE } from '../../../../eudi/wua/index.js';
import {
  decryptJwe,
  RECIPIENT_PUBLIC,
  RECIPIENT_SECRET,
  toEcJwk,
} from '../../../__tests__/oid4vp/direct-post-jwt/direct-post-jwt.fixtures.js';
import { presentEAACredential, presentPIDCredential } from '../present.js';
import type { PresentDeps } from '../types.js';
import {
  buildReferenceRequestURI,
  createJarSubmitStub,
  makePresentationJarSigner,
  signPresentationJar,
} from './jar-presentation-fixtures.js';
import {
  buildRequestURI,
  createSubmitStub,
  EAA_VCT,
  eaaCredential,
  holderSigner,
  pidCredential,
  presentDeps,
  RESPONSE_URI,
  recordingAttestationBuilder,
  submittedVpToken,
  VERIFIER_CLIENT_ID,
} from './presentation-fixtures.js';

const REQUEST_NONCE = 'n-0S6_WzA2Mj-0123456789';

/** コンパクト JWS の payload を JSON として読む。 */
function payloadOf(jws: string): Record<string, unknown> {
  return JSON.parse(
    new TextDecoder().decode(base64urlnopad.decode(jws.split('.')[1] as string)),
  ) as Record<string, unknown>;
}

/** コンパクト JWS のヘッダを JSON として読む。 */
function headerOf(jws: string): Record<string, unknown> {
  return JSON.parse(
    new TextDecoder().decode(base64urlnopad.decode(jws.split('.')[0] as string)),
  ) as Record<string, unknown>;
}

/** 投げられた VericertsError を取り出す（投げなければ失敗させる）。 */
async function failureOf(run: () => Promise<unknown>): Promise<VericertsError> {
  try {
    await run();
  } catch (e) {
    expect(e).toBeInstanceOf(VericertsError);
    return e as VericertsError;
  }
  throw new Error('should throw');
}

/** `sign` の呼び出し回数を数える署名鍵（実署名は委譲する）。 */
function countingSigner(): { readonly signer: CredentialSigner; readonly signs: () => number } {
  const inner = holderSigner();
  let count = 0;
  const signer: CredentialSigner = {
    ...inner,
    sign: (input) => {
      count += 1;
      return inner.sign(input);
    },
  };
  return { signer, signs: () => count };
}

function directPostJwtRequestURI(): string {
  const params = new URLSearchParams({
    response_type: 'vp_token',
    client_id: VERIFIER_CLIENT_ID,
    response_mode: 'direct_post.jwt',
    response_uri: RESPONSE_URI,
    nonce: REQUEST_NONCE,
    state: 'state-123',
    client_metadata: JSON.stringify({
      authorization_encrypted_response_alg: 'ECDH-ES',
      jwks: { keys: [toEcJwk(RECIPIENT_PUBLIC, { use: 'enc', kid: 'k1' })] },
    }),
  });
  return `openid4vp://?${params.toString()}`;
}

describe('WUA / WUA-PoP の添付', () => {
  test('direct_post: wallet_attestation に <WUA>~<WUA-PoP> を 1 つ載せ、他の項目は従来どおり', async () => {
    const stub = createSubmitStub();
    await presentPIDCredential(
      buildRequestURI(),
      ['family_name'],
      pidCredential(),
      presentDeps(stub.fetchImpl),
    );
    const params = new URLSearchParams(stub.calls[0]?.body ?? '');
    expect([...params.keys()].sort()).toEqual(['state', 'vp_token', 'wallet_attestation']);
    expect(params.get('state')).toBe('state-123');
    // 受領側の client_assertion と同じ形（WUA JWT と WUA-PoP JWT を `~` で連結）。type は別項目で送らない。
    const parts = (params.get('wallet_attestation') ?? '').split('~');
    expect(parts).toHaveLength(2);
    expect(params.has('client_assertion_type')).toBe(false);
    expect(WUA_CLIENT_ASSERTION_TYPE).toContain('jwt-client-attestation');
    expect(headerOf(parts[0] as string).typ).toBe('wua+jwt');
    expect(headerOf(parts[1] as string).typ).toBe('wuapop+jwt');
  });

  test('WUA-PoP は Verifier 向け: aud は要求の client_id、nonce は要求の nonce、署名は Holder 鍵', async () => {
    const stub = createSubmitStub();
    const attestation = recordingAttestationBuilder();
    await presentPIDCredential(buildRequestURI(), ['family_name'], pidCredential(), {
      ...presentDeps(stub.fetchImpl),
      buildWalletAttestation: attestation.build,
    });
    expect(attestation.calls).toEqual([{ aud: VERIFIER_CLIENT_ID, nonce: REQUEST_NONCE }]);
    const wallet = new URLSearchParams(stub.calls[0]?.body ?? '').get('wallet_attestation') ?? '';
    const pop = wallet.split('~')[1] as string;
    const claims = payloadOf(pop);
    expect(claims.aud).toBe(VERIFIER_CLIENT_ID);
    expect(claims.nonce).toBe(REQUEST_NONCE);
    expect(headerOf(pop).kid).toBe(holderSigner().kid);
  });

  test('presentEAACredential も添付する', async () => {
    const stub = createSubmitStub();
    await presentEAACredential(
      buildRequestURI(),
      EAA_VCT,
      [eaaCredential()],
      presentDeps(stub.fetchImpl),
    );
    const wallet = new URLSearchParams(stub.calls[0]?.body ?? '').get('wallet_attestation');
    expect(wallet?.split('~')).toHaveLength(2);
  });

  test('参照形式（JAR）でも、aud / nonce は検証済みの要求の値になる', async () => {
    const verifier = makePresentationJarSigner();
    const stub = createJarSubmitStub(signPresentationJar(verifier));
    const attestation = recordingAttestationBuilder();
    await presentPIDCredential(buildReferenceRequestURI(), ['family_name'], pidCredential(), {
      signer: holderSigner(),
      buildWalletAttestation: attestation.build,
      fetchImpl: stub.fetchImpl,
      jarTrust: { trustAnchors: verifier.anchors },
    });
    expect(attestation.calls).toHaveLength(1);
    expect(attestation.calls[0]?.aud).toBe(VERIFIER_CLIENT_ID);
    const wallet = new URLSearchParams(stub.calls[0]?.body ?? '').get('wallet_attestation');
    expect(payloadOf((wallet ?? '').split('~')[1] as string).aud).toBe(VERIFIER_CLIENT_ID);
  });

  test('direct_post.jwt: 平文フォームには response だけ。WUA は JWE ペイロード内にのみ載る', async () => {
    const stub = createSubmitStub();
    await presentPIDCredential(
      directPostJwtRequestURI(),
      ['family_name'],
      pidCredential(),
      presentDeps(stub.fetchImpl),
    );
    const body = stub.calls[0]?.body ?? '';
    const params = new URLSearchParams(body);
    expect([...params.keys()]).toEqual(['response']);
    expect(body).not.toContain('wallet_attestation');
    const plaintext = JSON.parse(
      await decryptJwe(params.get('response') as string, RECIPIENT_SECRET),
    );
    const wallet = plaintext.wallet_attestation as string;
    expect(wallet.split('~')).toHaveLength(2);
    // 平文フォームのどこにも WUA の断片は出ない。
    expect(body).not.toContain(encodeURIComponent((wallet.split('~')[0] as string).slice(0, 40)));
    expect(plaintext.vp_token).toBeDefined();
    expect(plaintext.state).toBe('state-123');
  });
});

describe('WUA が使えない提示の拒否（fail-closed）', () => {
  test('WUA の組み立て関数が無い提示は無添付で続けず 10101 で拒否し、通信しない', async () => {
    const stub = createSubmitStub();
    const { buildWalletAttestation: _omitted, ...withoutBuilder } = presentDeps(stub.fetchImpl);
    const failure = await failureOf(() =>
      presentPIDCredential(
        buildRequestURI(),
        ['family_name'],
        pidCredential(),
        withoutBuilder as PresentDeps,
      ),
    );
    expect(failure.code).toBe(ErrorCodes.WUA_FETCH_FAILED);
    expect(failure.context).toEqual({ reason: 'wallet_attestation_unavailable' });
    expect(stub.calls).toHaveLength(0);
  });

  test('組み立て関数が無い参照形式は request_uri の取得より前に拒否する', async () => {
    const verifier = makePresentationJarSigner();
    const stub = createJarSubmitStub(signPresentationJar(verifier));
    const failure = await failureOf(() =>
      presentEAACredential(buildReferenceRequestURI(), EAA_VCT, [eaaCredential()], {
        signer: holderSigner(),
        fetchImpl: stub.fetchImpl,
        jarTrust: { trustAnchors: verifier.anchors },
      } as unknown as PresentDeps),
    );
    expect(failure.code).toBe(ErrorCodes.WUA_FETCH_FAILED);
    expect(stub.fetchedRequestUris).toHaveLength(0);
    expect(stub.calls).toHaveLength(0);
  });

  test('Object.prototype に組み立て関数を仕込まれても採用せず 10101 で拒否する', async () => {
    const stub = createSubmitStub();
    const polluted = recordingAttestationBuilder();
    const failure = await failureOf(() =>
      withPollutedPrototypeAsync({ buildWalletAttestation: polluted.build }, async () =>
        presentPIDCredential(buildRequestURI(), ['family_name'], pidCredential(), {
          signer: holderSigner(),
          fetchImpl: stub.fetchImpl,
        } as unknown as PresentDeps),
      ),
    );
    expect(failure.code).toBe(ErrorCodes.WUA_FETCH_FAILED);
    expect(polluted.calls).toHaveLength(0);
    expect(stub.calls).toHaveLength(0);
  });

  test('cnf.jwk が署名鍵と不一致なら 10104 で、KB-JWT の署名も送信もしない', async () => {
    const stub = createSubmitStub();
    const { signer, signs } = countingSigner();
    // WUA は Holder 鍵にバインド済みだが、WUA-PoP の署名鍵が別（= cnf.jwk と不一致）。
    const mismatched = recordingAttestationBuilder(
      createPrivateKeySigner(new Uint8Array(32).fill(5), 'ES256'),
    );
    const failure = await failureOf(() =>
      presentPIDCredential(buildRequestURI(), ['family_name'], pidCredential(), {
        signer,
        buildWalletAttestation: mismatched.build,
        fetchImpl: stub.fetchImpl,
      }),
    );
    expect(failure.code).toBe(ErrorCodes.PASSKEY_ASSERTION_INVALID);
    expect(failure.retriable).toBe(false);
    expect(signs()).toBe(0);
    expect(stub.calls).toHaveLength(0);
  });

  test('正常な提示は KB-JWT を 1 回署名して送る（対照）', async () => {
    const stub = createSubmitStub();
    const { signer, signs } = countingSigner();
    await presentPIDCredential(buildRequestURI(), ['family_name'], pidCredential(), {
      ...presentDeps(stub.fetchImpl),
      signer,
    });
    expect(signs()).toBe(1);
    expect(submittedVpToken(stub.calls[0])).not.toBe('');
  });
});
