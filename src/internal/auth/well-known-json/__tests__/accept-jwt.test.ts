/**
 * well-known Metadata の「JSON または JWT」取得（OID4VCI 1.0 §12.2.2 / #4086）。
 *
 * 署名付き Credential Issuer Metadata を受け取れるよう、`Accept` に `application/jwt` を載せる入口
 * `fetchWellKnownJsonOrJwt` を足した。署名なしの `fetchWellKnownJson` は従来どおり `Accept:
 * application/json` のまま、`application/jwt` の応答は拒否する（署名付きを扱わない呼び出し側の挙動は変えない）。
 * 取得前の HTTPS 検査と URL の組み立ては両入口で同一。
 */

import { describe, expect, test } from 'bun:test';
import type { FetchLike } from '../../../fetch-di.js';
import { fetchWellKnownJsonOrJwt } from '../index.js';
import { failure, fetchJson, ISSUER, json, METADATA_URL, WELL_KNOWN_PATH } from './fixtures.js';

/** 要求の `Accept` と URL を記録する。 */
function acceptRecording(response: () => Response): {
  fetchImpl: FetchLike;
  seen: { url: string; accept: string | undefined }[];
} {
  const seen: { url: string; accept: string | undefined }[] = [];
  return {
    seen,
    fetchImpl: (url, init) => {
      seen.push({ url, accept: init.headers.Accept });
      return Promise.resolve(response());
    },
  };
}

function jwtResponse(body: string): Response {
  return new Response(body, { status: 200, headers: { 'Content-Type': 'application/jwt' } });
}

describe('fetchWellKnownJsonOrJwt', () => {
  test('Accept に application/jwt と application/json を載せ、well-known URL を取りに行く', async () => {
    const stub = acceptRecording(() => json({ ok: true }));

    await fetchWellKnownJsonOrJwt(ISSUER, WELL_KNOWN_PATH, stub.fetchImpl, failure);

    expect(stub.seen).toHaveLength(1);
    expect(stub.seen[0]?.url).toBe(METADATA_URL);
    expect(stub.seen[0]?.accept).toContain('application/jwt');
    expect(stub.seen[0]?.accept).toContain('application/json');
  });

  test('application/jwt の応答は JWT 文字列として返す（前後の空白は落とす）', async () => {
    const stub = acceptRecording(() => jwtResponse('  a.b.c\n'));

    const fetched = await fetchWellKnownJsonOrJwt(ISSUER, WELL_KNOWN_PATH, stub.fetchImpl, failure);

    expect(fetched).toEqual({ kind: 'jwt', jwt: 'a.b.c' });
  });

  test('application/json の応答はプロトタイプを外した文書として返す', async () => {
    const stub = acceptRecording(() => json({ credential_issuer: ISSUER }));

    const fetched = await fetchWellKnownJsonOrJwt(ISSUER, WELL_KNOWN_PATH, stub.fetchImpl, failure);

    expect(fetched).toEqual({ kind: 'json', document: { credential_issuer: ISSUER } });
    expect(Object.getPrototypeOf((fetched as { document: object }).document)).toBeNull();
  });

  test('どちらでもない Content-Type は invalid_content_type で拒否する', async () => {
    const stub = acceptRecording(
      () => new Response('a.b.c', { status: 200, headers: { 'Content-Type': 'text/plain' } }),
    );

    await expect(
      fetchWellKnownJsonOrJwt(ISSUER, WELL_KNOWN_PATH, stub.fetchImpl, failure),
    ).rejects.toMatchObject({ context: { reason: 'invalid_content_type' } });
  });

  test('非 HTTPS の発行者は取得せずに拒否する', async () => {
    const stub = acceptRecording(() => json({}));

    await expect(
      fetchWellKnownJsonOrJwt('http://issuer.example.eu', WELL_KNOWN_PATH, stub.fetchImpl, failure),
    ).rejects.toMatchObject({ context: { reason: 'non_https_issuer' } });
    expect(stub.seen).toHaveLength(0);
  });

  test('1 MiB を超える JWT は oversized_body で拒否する', async () => {
    const stub = acceptRecording(() => jwtResponse('a'.repeat(1_048_577)));

    await expect(
      fetchWellKnownJsonOrJwt(ISSUER, WELL_KNOWN_PATH, stub.fetchImpl, failure),
    ).rejects.toMatchObject({ context: { reason: 'oversized_body' } });
  });
});

describe('fetchWellKnownJson（署名なしのみ。従来どおり）', () => {
  test('Accept は application/json だけで、application/jwt の応答は拒否する', async () => {
    const stub = acceptRecording(() => jwtResponse('a.b.c'));

    await expect(fetchJson(ISSUER, stub.fetchImpl)).rejects.toMatchObject({
      context: { reason: 'invalid_content_type' },
    });
    expect(stub.seen[0]?.accept).toBe('application/json');
  });
});
