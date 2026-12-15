/**
 * OID4VP 1.0 / HAIP の `encrypted_response_enc_values_supported`（新名）と旧 JARM 名の解決テスト
 * （実鍵・モック禁止）。
 *
 * 検証内容:
 * - 新名の配列から `A256GCM` を優先して選ぶ（`A128GCM` は未実装のため配列にあっても選ばない）。
 * - 新名ベース（旧 `alg` なし）は JWK の `alg` を JWE `alg` に使い、鍵側 `alg` の無い鍵は採用しない。
 * - 旧名だけの Verifier（旧 `alg` あり）は従来どおり成功する。
 * - 旧 `alg` も新名も無い要求（旧 `enc` だけの要求を含む）は 8036 で拒否し、`A256GCM` を既定にしない。
 * - 新旧併記は新名を優先し、旧 `enc` が配列に無い矛盾は 8036。
 * - 不正値・対応 `enc` なしは 8036 で、fetch せず平文 `direct_post` へ落ちない。
 * - `Object.prototype` 汚染で解決結果が変わらない。
 */

import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { withPollutedPrototypeAsync } from '../../../../__tests__/prototype-pollution.fixtures.js';
import { ErrorCodes, VericertsError } from '../../../../errors.js';
import { submitPresentation } from '../../../oid4vp/oid4vp-submit.js';
import type { PresentationRequest } from '../../../request.js';
import {
  capture,
  clientMetadata,
  clientMetadataV1,
  headerOf,
  installFetchCapture,
  RECIPIENT_PUBLIC,
  restoreFetch,
  sampleRequest,
  submitAndCaptureJwe,
  submitAndDecrypt,
  toEcJwk,
} from './direct-post-jwt.fixtures.js';

beforeEach(() => {
  installFetchCapture();
});

afterEach(() => {
  restoreFetch();
});

/** 8036 と `context.reason` で拒否され、fetch が呼ばれないことを確認する。 */
async function expectRejected(request: PresentationRequest, reason: string): Promise<void> {
  const error = await submitPresentation(request, 'tok').then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(VericertsError);
  expect((error as VericertsError).code).toBe(ErrorCodes.VP_RESPONSE_ENCRYPTION_UNSUPPORTED);
  expect((error as VericertsError).context).toEqual({ reason });
  expect(capture.calls).toBe(0);
}

const KEY_WITH_ALG = toEcJwk(RECIPIENT_PUBLIC, { use: 'enc', kid: 'k1', alg: 'ECDH-ES' });
const KEY_WITHOUT_ALG = toEcJwk(RECIPIENT_PUBLIC, { use: 'enc', kid: 'k-noalg' });

describe('encrypted_response_enc_values_supported（新名）', () => {
  it('A256GCM を選び、JWK の alg（ECDH-ES）を JWE alg に使って復号できる', async () => {
    const request = sampleRequest({ clientMetadata: clientMetadataV1(['A256GCM']) });
    const jwe = await submitAndCaptureJwe(request);
    const header = headerOf(jwe);
    expect(header.alg).toBe('ECDH-ES');
    expect(header.enc).toBe('A256GCM');
    expect(header.kid).toBe('k1');
    expect((await submitAndDecrypt(request)).vp_token).toBe('vp-token-string');
  });

  it('HAIP 形（A128GCM と A256GCM の併記）でも A256GCM を選ぶ', async () => {
    for (const values of [
      ['A128GCM', 'A256GCM'],
      ['A256GCM', 'A128GCM'],
    ]) {
      const jwe = await submitAndCaptureJwe(
        sampleRequest({ clientMetadata: clientMetadataV1(values) }),
      );
      expect(headerOf(jwe).enc).toBe('A256GCM');
    }
  });

  it('JWK の alg が ECDH-ES+A256KW なら JWE alg にそれを使う', async () => {
    const key = toEcJwk(RECIPIENT_PUBLIC, { use: 'enc', alg: 'ECDH-ES+A256KW' });
    const request = sampleRequest({ clientMetadata: clientMetadataV1(['A256GCM'], [key]) });
    expect(headerOf(await submitAndCaptureJwe(request)).alg).toBe('ECDH-ES+A256KW');
    expect((await submitAndDecrypt(request)).vp_token).toBe('vp-token-string');
  });

  it('鍵側 alg が無い鍵は採用せず、alg を持つ最初の鍵を選ぶ', async () => {
    const request = sampleRequest({
      clientMetadata: clientMetadataV1(['A256GCM'], [KEY_WITHOUT_ALG, KEY_WITH_ALG]),
    });
    expect(headerOf(await submitAndCaptureJwe(request)).kid).toBe('k1');
  });

  it('鍵側 alg が無い鍵しか無ければ 8036（unsupported_response_encryption_alg）', async () => {
    await expectRejected(
      sampleRequest({ clientMetadata: clientMetadataV1(['A256GCM'], [KEY_WITHOUT_ALG]) }),
      'unsupported_response_encryption_alg',
    );
  });

  it('鍵側 alg が未対応（RSA-OAEP-256 等）の鍵しか無ければ 8036', async () => {
    const key = toEcJwk(RECIPIENT_PUBLIC, { use: 'enc', alg: 'ECDH-ES+A128KW' });
    await expectRejected(
      sampleRequest({ clientMetadata: clientMetadataV1(['A256GCM'], [key]) }),
      'unsupported_response_encryption_alg',
    );
  });

  it('use:"sig" の鍵は alg を持っていても採用しない', async () => {
    const key = toEcJwk(RECIPIENT_PUBLIC, { use: 'sig', alg: 'ECDH-ES' });
    await expectRejected(
      sampleRequest({ clientMetadata: clientMetadataV1(['A256GCM'], [key]) }),
      'unsupported_response_encryption_alg',
    );
  });

  it('jwks 欠落は 8036（client_metadata_jwks_missing）', async () => {
    await expectRejected(
      sampleRequest({ clientMetadata: { encrypted_response_enc_values_supported: ['A256GCM'] } }),
      'client_metadata_jwks_missing',
    );
  });

  it('対応する enc が無い（A128GCM のみ）は 8036（unsupported_response_encryption_enc）', async () => {
    await expectRejected(
      sampleRequest({ clientMetadata: clientMetadataV1(['A128GCM']) }),
      'unsupported_response_encryption_enc',
    );
  });

  it.each([
    ['配列でない（文字列）', 'A256GCM'],
    ['配列でない（null）', null],
    ['空配列', []],
    ['文字列以外の要素', ['A256GCM', 256]],
    ['オブジェクト', { 0: 'A256GCM', length: 1 }],
  ])('不正値は 8036（invalid_encrypted_response_enc_values）: %s', async (_name, value) => {
    await expectRejected(
      sampleRequest({ clientMetadata: clientMetadataV1(value) }),
      'invalid_encrypted_response_enc_values',
    );
  });
});

describe('旧名（authorization_encrypted_response_*）との併用・後方互換', () => {
  it('旧名だけ（alg のみ）の Verifier は A256GCM 既定で従来どおり成功する', async () => {
    const jwe = await submitAndCaptureJwe(sampleRequest());
    const header = headerOf(jwe);
    expect(header.alg).toBe('ECDH-ES');
    expect(header.enc).toBe('A256GCM');
    expect((await submitAndDecrypt(sampleRequest())).vp_token).toBe('vp-token-string');
  });

  it('旧名 alg + 旧名 enc の Verifier は従来どおり成功する', async () => {
    const request = sampleRequest({
      clientMetadata: clientMetadata('ECDH-ES+A256KW', undefined, 'A256GCM'),
    });
    const header = headerOf(await submitAndCaptureJwe(request));
    expect(header.alg).toBe('ECDH-ES+A256KW');
    expect(header.enc).toBe('A256GCM');
  });

  it('旧名 alg と新名の併記は旧 alg を JWE alg に使い、鍵側 alg が無くても成功する', async () => {
    const request = sampleRequest({
      clientMetadata: clientMetadataV1(['A128GCM', 'A256GCM'], [KEY_WITHOUT_ALG], {
        authorization_encrypted_response_alg: 'ECDH-ES',
      }),
    });
    const header = headerOf(await submitAndCaptureJwe(request));
    expect(header.alg).toBe('ECDH-ES');
    expect(header.enc).toBe('A256GCM');
  });

  it('旧 alg も新名も無い要求は 8036（A256GCM を既定にして送らない）', async () => {
    await expectRejected(
      sampleRequest({ clientMetadata: { jwks: { keys: [KEY_WITH_ALG] } } }),
      'unsupported_response_encryption_alg',
    );
  });

  it('旧 enc だけがある要求（旧 alg も新名も無い）も 8036', async () => {
    await expectRejected(
      sampleRequest({
        clientMetadata: {
          authorization_encrypted_response_enc: 'A256GCM',
          jwks: { keys: [KEY_WITH_ALG] },
        },
      }),
      'unsupported_response_encryption_alg',
    );
  });

  it('新旧併記で旧 enc が新名の配列に無い矛盾は 8036（response_encryption_enc_conflict）', async () => {
    await expectRejected(
      sampleRequest({
        clientMetadata: clientMetadataV1(['A256GCM'], undefined, {
          authorization_encrypted_response_enc: 'A128GCM',
        }),
      }),
      'response_encryption_enc_conflict',
    );
  });

  it('新旧併記で旧 enc が新名の配列に含まれれば矛盾なし（A256GCM を選ぶ）', async () => {
    const request = sampleRequest({
      clientMetadata: clientMetadataV1(['A128GCM', 'A256GCM'], undefined, {
        authorization_encrypted_response_enc: 'A128GCM',
      }),
    });
    expect(headerOf(await submitAndCaptureJwe(request)).enc).toBe('A256GCM');
  });

  it('新旧併記で旧 enc が文字列でなければ 8036（unsupported_response_encryption_enc）', async () => {
    await expectRejected(
      sampleRequest({
        clientMetadata: clientMetadataV1(['A256GCM'], undefined, {
          authorization_encrypted_response_enc: 5,
        }),
      }),
      'unsupported_response_encryption_enc',
    );
  });
});

describe('Object.prototype 汚染', () => {
  it('新名・旧名の汚染は告知として採用されず 8036 のまま', async () => {
    const request = sampleRequest({ clientMetadata: { jwks: { keys: [KEY_WITH_ALG] } } });
    await withPollutedPrototypeAsync(
      {
        encrypted_response_enc_values_supported: ['A256GCM'],
        authorization_encrypted_response_alg: 'ECDH-ES',
        authorization_encrypted_response_enc: 'A256GCM',
      },
      async () => expectRejected(request, 'unsupported_response_encryption_alg'),
    );
  });

  it('旧名だけの要求に新名を汚染で足しても enc 解決は変わらない', async () => {
    const request = sampleRequest();
    const jwe = await withPollutedPrototypeAsync(
      { encrypted_response_enc_values_supported: ['A128GCM'] },
      async () => submitAndCaptureJwe(request),
    );
    expect(headerOf(jwe).enc).toBe('A256GCM');
  });

  it('鍵の alg 汚染は新名ベースの JWE alg に採用されない', async () => {
    const request = sampleRequest({
      clientMetadata: clientMetadataV1(['A256GCM'], [KEY_WITHOUT_ALG]),
    });
    await withPollutedPrototypeAsync({ alg: 'ECDH-ES' }, async () =>
      expectRejected(request, 'unsupported_response_encryption_alg'),
    );
  });
});
