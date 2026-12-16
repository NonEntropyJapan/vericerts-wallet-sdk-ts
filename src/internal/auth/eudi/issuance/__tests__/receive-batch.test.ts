/**
 * `receiveRawBatchCredentials`（Batch 受領の通信部）。
 *
 * 通信の前に決まる拒否（鍵の不備・Batch 非対応・上限超過・`attestation` proof のみの告知）は、Token Request を
 * 送らない（1 回限りの pre-authorized_code を使わない）。送れる場合は鍵ごとに別の `kid` の proof を 1 回の
 * Credential Request に載せ、応答の件数が合わなければ拒否する。VC の検査・`cnf.jwk` の対応付けは Wallet 層（別テスト）。
 */

import { describe, expect, test } from 'bun:test';
import { base64urlnopad } from '@scure/base';
import type { CredentialSigner } from '../../../../credential/vc/signer.js';
import { createPrivateKeySigner } from '../../../../credential/vc/signer.js';
import { PID_VCT } from '../../../../eudi/pid/index.js';
import { receiveRawBatchCredentials } from '../batch.js';
import {
  AS_C_NONCE,
  AS_METADATA_URL,
  asMetadataResponse,
  CREDENTIAL_URL,
  createStubFetch,
  defaultOfferURI,
  holderSigner,
  ISSUER,
  jsonResponse,
  METADATA_URL,
  NONCE_URL,
  nonceResponse,
  TOKEN_URL,
  tokenResponse,
} from './issuance-fixtures.js';

const DEPS = (fetchImpl: ReturnType<typeof createStubFetch>['fetchImpl']) => ({
  signer: holderSigner(),
  holderDid: 'did:key:zHolder',
  keyId: 'did:key:zHolder#key-1',
  fetchImpl,
});

/** 短命鍵 `n` 本（kid は did:key#fragment）。 */
function keys(n: number): CredentialSigner[] {
  return Array.from({ length: n }, (_, i) => {
    const base = createPrivateKeySigner(new Uint8Array(32).fill(20 + i), 'ES256');
    return { ...base, sign: (input: Uint8Array) => base.sign(input), kid: `did:key:zK${i}#zK${i}` };
  });
}

function metadata(extra: Record<string, unknown>): Response {
  return jsonResponse({
    credential_issuer: ISSUER,
    credential_endpoint: CREDENTIAL_URL,
    token_endpoint: TOKEN_URL,
    nonce_endpoint: NONCE_URL,
    ...extra,
  });
}

function stub(metadataExtra: Record<string, unknown>, credentials: () => Response) {
  return createStubFetch({
    [METADATA_URL]: () => metadata(metadataExtra),
    [AS_METADATA_URL]: () => asMetadataResponse(),
    [NONCE_URL]: nonceResponse,
    [TOKEN_URL]: tokenResponse,
    [CREDENTIAL_URL]: credentials,
  });
}

async function codeAndReason(
  run: () => Promise<unknown>,
): Promise<{ code: string | undefined; reason: unknown }> {
  try {
    await run();
  } catch (error) {
    const e = error as { code?: string; context?: { reason?: unknown } };
    return { code: e.code, reason: e.context?.reason };
  }
  throw new Error('should throw');
}

const selectVct = () => PID_VCT;

/** 鍵供給元のスタブ。呼ばれた個数を記録する。 */
function provider(signers: (n: number) => CredentialSigner[] = keys) {
  const requested: number[] = [];
  return {
    requested,
    provide: async (n: number): Promise<readonly CredentialSigner[]> => {
      requested.push(n);
      return signers(n);
    },
  };
}

describe('receiveRawBatchCredentials: 通信前の拒否', () => {
  test.each([
    1,
    0,
    2.5,
    Number.NaN,
  ])('count=%p は通信も鍵生成もしない（invalid_batch_size）', async (count) => {
    const s = stub({ batch_credential_issuance: { batch_size: 10 } }, () => jsonResponse({}));
    const p = provider();
    expect(
      await codeAndReason(() =>
        receiveRawBatchCredentials(
          defaultOfferURI(),
          DEPS(s.fetchImpl),
          count,
          p.provide,
          selectVct,
        ),
      ),
    ).toEqual({ code: '8020', reason: 'invalid_batch_size' });
    expect(s.calls).toHaveLength(0);
    expect(p.requested).toEqual([]);
  });

  test('鍵供給元が要求と違う本数を返したら Token Request の前に拒否する', async () => {
    const s = stub({ batch_credential_issuance: { batch_size: 10 } }, () => jsonResponse({}));
    const p = provider((n) => keys(n - 1));
    expect(
      await codeAndReason(() =>
        receiveRawBatchCredentials(defaultOfferURI(), DEPS(s.fetchImpl), 3, p.provide, selectVct),
      ),
    ).toEqual({ code: '8020', reason: 'invalid_batch_key' });
    expect(s.calls.some((call) => call.url === TOKEN_URL)).toBe(false);
  });

  test('count を省略すると min(10, Issuer の batch_size) 本を作る', async () => {
    const reply = (n: number) => () =>
      jsonResponse({
        credentials: Array.from({ length: n }, (_, i) => ({ credential: `vc-${i}` })),
      });
    for (const [limit, expected] of [
      [50, 10],
      [4, 4],
    ] as const) {
      const s = stub({ batch_credential_issuance: { batch_size: limit } }, reply(expected));
      const p = provider();
      const result = await receiveRawBatchCredentials(
        defaultOfferURI(),
        DEPS(s.fetchImpl),
        undefined,
        p.provide,
        selectVct,
      );
      expect(p.requested).toEqual([expected]);
      expect(result.credentials).toHaveLength(expected);
    }
  });

  test.each([
    ['kid が無い', undefined],
    ['kid に # が無い', 'did:key:zK'],
    ['DID 部分が空', '#frag'],
    ['fragment が空', 'did:key:zK#'],
  ])('短命鍵の %s は Token Request の前に拒否する（invalid_batch_key）', async (_name, kid) => {
    const s = stub({ batch_credential_issuance: { batch_size: 10 } }, () => jsonResponse({}));
    const p = provider((n) => {
      const [first, second, ...rest] = keys(n) as [CredentialSigner, CredentialSigner];
      return [first, { ...second, kid } as CredentialSigner, ...rest];
    });
    expect(
      await codeAndReason(() =>
        receiveRawBatchCredentials(defaultOfferURI(), DEPS(s.fetchImpl), 2, p.provide, selectVct),
      ),
    ).toEqual({ code: '8020', reason: 'invalid_batch_key' });
    expect(s.calls.some((call) => call.url === TOKEN_URL)).toBe(false);
  });

  test.each([
    ['batch_size の告知が無い', {}, 'batch_not_supported'],
    [
      'batch_size が 2 未満（不正な告知）',
      { batch_credential_issuance: { batch_size: 1 } },
      'batch_not_supported',
    ],
    [
      '件数が batch_size を超える',
      { batch_credential_issuance: { batch_size: 2 } },
      'batch_size_exceeded',
    ],
  ])('%s: Token Request の前に、鍵を 1 本も作らずに拒否する', async (_name, extra, reason) => {
    const s = stub(extra, () => jsonResponse({}));
    const p = provider();
    expect(
      await codeAndReason(() =>
        receiveRawBatchCredentials(defaultOfferURI(), DEPS(s.fetchImpl), 3, p.provide, selectVct),
      ),
    ).toEqual({ code: '8020', reason });
    expect(p.requested).toEqual([]);
    expect(s.calls.some((call) => call.url === TOKEN_URL)).toBe(false);
    expect(s.calls.some((call) => call.url === CREDENTIAL_URL)).toBe(false);
  });

  test('attestation proof のみの告知は Token Request の前に拒否する', async () => {
    const s = stub(
      {
        batch_credential_issuance: { batch_size: 10 },
        credential_configurations_supported: {
          [PID_VCT]: {
            proof_types_supported: {
              attestation: { proof_signing_alg_values_supported: ['ES256'] },
            },
          },
        },
      },
      () => jsonResponse({}),
    );
    const deps = {
      ...DEPS(s.fetchImpl),
      credentialRequestVersion: '1.0' as const,
      keyAttestationProvider: async () => 'unused',
    };
    const p = provider();
    expect(
      await codeAndReason(() =>
        receiveRawBatchCredentials(defaultOfferURI(), deps, 2, p.provide, selectVct),
      ),
    ).toEqual({ code: '8020', reason: 'batch_attestation_proof_unsupported' });
    expect(p.requested).toEqual([]);
    expect(s.calls.some((call) => call.url === TOKEN_URL)).toBe(false);
  });
});

describe('receiveRawBatchCredentials: 送信と応答', () => {
  function jwtPart(jwt: string, index: number): Record<string, unknown> {
    return JSON.parse(new TextDecoder().decode(base64urlnopad.decode(jwt.split('.')[index] ?? '')));
  }

  test('鍵ごとの proof（kid / iss はその短命鍵、nonce は共通）を 1 回の要求に載せ、応答をそのまま返す', async () => {
    const s = stub({ batch_credential_issuance: { batch_size: 5 } }, () =>
      jsonResponse({
        credentials: [{ credential: 'vc-a' }, { credential: 'vc-b' }, { credential: 'vc-c' }],
      }),
    );

    const result = await receiveRawBatchCredentials(
      defaultOfferURI(),
      DEPS(s.fetchImpl),
      3,
      provider().provide,
      selectVct,
    );

    expect(result).toEqual({
      vct: PID_VCT,
      announcedVct: undefined,
      credentials: ['vc-a', 'vc-b', 'vc-c'],
    });
    const requests = s.calls.filter((call) => call.url === CREDENTIAL_URL);
    expect(requests).toHaveLength(1);
    const body = JSON.parse(requests[0]?.body ?? '{}') as {
      vct: string;
      proofs: { jwt: string[] };
    };
    expect(body.vct).toBe(PID_VCT);
    expect(body.proofs.jwt).toHaveLength(3);
    body.proofs.jwt.forEach((jwt, index) => {
      expect(jwtPart(jwt, 0).kid).toBe(`did:key:zK${index}#zK${index}`);
      expect(jwtPart(jwt, 1)).toMatchObject({
        iss: `did:key:zK${index}`,
        aud: ISSUER,
        nonce: AS_C_NONCE,
      });
    });
    // proof に Token Request 用の Holder（ペルソナ）の識別子は載らない。
    expect(body.proofs.jwt.some((jwt) => jwt.includes('zHolder'))).toBe(false);
  });

  test('応答の件数が鍵の数と違えば 8020（batch_count_mismatch）', async () => {
    const s = stub({ batch_credential_issuance: { batch_size: 5 } }, () =>
      jsonResponse({ credentials: [{ credential: 'vc-a' }] }),
    );
    expect(
      await codeAndReason(() =>
        receiveRawBatchCredentials(
          defaultOfferURI(),
          DEPS(s.fetchImpl),
          3,
          provider().provide,
          selectVct,
        ),
      ),
    ).toEqual({ code: '8020', reason: 'batch_count_mismatch' });
  });
});
