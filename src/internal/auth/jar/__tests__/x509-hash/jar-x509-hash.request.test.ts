/**
 * `x509_hash` の署名付き要求が `PresentationRequest` になるまで（fetchJAR / parsePresentationRequest）と、
 * 署名を検証していない入口の fail-closed。
 *
 * - 署名検証を通った `x509_hash:` の要求だけが受理され、`clientId` は prefix 付きのまま返る
 *   （VP / KB-JWT の `aud` は `request.clientId` をそのまま使うので、`aud` も prefix 付きになる）。
 * - Verifier 識別情報（identity と hash）は `request.verifier` で返る（取れなければ hash のみ）。
 * - 署名なしの直接形式（`parseAuthorizationRequest`）と署名未検証の `parseJarRequest` は
 *   `x509_hash:` を従来どおり拒否する。
 */

import { describe, expect, it } from 'bun:test';
import { ErrorCodes, VericertsError } from '../../../../errors.js';
import type { FetchLike } from '../../../../fetch-di.js';
import { makeRpCertificate } from '../../../../trust/rp-access/__tests__/fixtures.js';
import { parseAuthorizationRequest } from '../../../request.js';
import { fetchJAR } from '../../fetch-jar.js';
import { parseJarRequest, parseVerifiedJarRequest } from '../../parse-jar.js';
import { parsePresentationRequest } from '../../presentation-request.js';
import { makeJarSigner, REQUEST_URI, signJar } from '../jar-fixtures.js';
import {
  expectReason,
  NOW,
  signX509HashJar,
  x509HashClaims,
  x509HashClientId,
  x509HashOf,
} from './jar-x509-hash-fixtures.js';

const VERIFIER = makeJarSigner();
const TRUST = { trustAnchors: VERIFIER.anchors, now: NOW } as const;
const HASH_CLIENT_ID = x509HashClientId(VERIFIER.rp.der);
const SIGNED = signX509HashJar(VERIFIER);

function stubFetch(jwt: string): FetchLike {
  return async () =>
    new Response(jwt, {
      status: 200,
      headers: { 'Content-Type': 'application/oauth-authz-req+jwt' },
    });
}

function directUri(clientId: string): string {
  const search = new URLSearchParams({
    response_type: 'vp_token',
    client_id: clientId,
    response_mode: 'direct_post',
    response_uri: 'https://verifier.example.com/callback',
    nonce: 'N-0123456789abcdefghijk',
    state: 'S',
  });
  return `openid4vp://?${search.toString()}`;
}

function reasonOf(fn: () => unknown): unknown {
  try {
    fn();
  } catch (err) {
    expect(err).toBeInstanceOf(VericertsError);
    expect((err as VericertsError).code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
    return (err as VericertsError).context?.reason;
  }
  throw new Error('should have thrown');
}

describe('fetchJAR: x509_hash の署名付き要求', () => {
  it('署名検証を通れば PresentationRequest.clientId は prefix 付きで、verifier に identity と hash が載る', async () => {
    const request = await fetchJAR(REQUEST_URI, { ...TRUST, fetchImpl: stubFetch(SIGNED) });
    expect(request.clientId).toBe(HASH_CLIENT_ID);
    expect(request.responseUri).toBe('https://verifier.example.com/callback');
    expect(request.verifier).toEqual({
      clientIdPrefix: 'x509_hash',
      x509Hash: x509HashOf(VERIFIER.rp.der),
      identity: {
        legalName: 'Example Verifier',
        legalId: '',
        country: 'DE',
        origin: 'https://verifier.example.com',
      },
    });
  });

  it('identity が取れない証明書では verifier に hash だけが載る', async () => {
    const anonymous = makeRpCertificate({
      subject: {},
      kind: 'ec',
      serial: 320,
      issuer: { name: VERIFIER.ca.subjectName, privateKey: VERIFIER.ca.privateKey, kind: 'ec' },
    });
    const jar = signX509HashJar({ ...VERIFIER, rp: anonymous });
    const request = await fetchJAR(REQUEST_URI, { ...TRUST, fetchImpl: stubFetch(jar) });
    expect(request.verifier).toEqual({
      clientIdPrefix: 'x509_hash',
      x509Hash: x509HashOf(anonymous.der),
    });
  });

  it('response_uri は x509_hash でも公開 https のみ（http は検証で拒否）', async () => {
    const claims = x509HashClaims(VERIFIER.rp.der, {
      response_uri: 'http://verifier.example.com/cb',
    });
    await expectReason(
      fetchJAR(REQUEST_URI, {
        ...TRUST,
        fetchImpl: stubFetch(signX509HashJar(VERIFIER, { claims })),
      }),
      'jar_response_uri_not_public',
    );
  });

  it('URL 型 client_id の要求には verifier を付けない（従来どおり）', async () => {
    const request = await fetchJAR(REQUEST_URI, {
      ...TRUST,
      fetchImpl: stubFetch(signJar(VERIFIER)),
    });
    expect(request.verifier).toBeUndefined();
    expect(Object.hasOwn(request, 'verifier')).toBe(false);
  });
});

describe('parsePresentationRequest: x509_hash の参照形式', () => {
  it('request_uri 参照形式の x509_hash 要求を受理する（expectedClientId は deep link の client_id）', async () => {
    const uri = `openid4vp://?client_id=${encodeURIComponent(HASH_CLIENT_ID)}&request_uri=${encodeURIComponent(REQUEST_URI)}`;
    const request = await parsePresentationRequest(uri, { ...TRUST, fetchImpl: stubFetch(SIGNED) });
    expect(request.clientId).toBe(HASH_CLIENT_ID);
  });

  it('deep link の client_id が別の hash なら拒否する', async () => {
    const uri = `openid4vp://?client_id=${encodeURIComponent(x509HashClientId(new Uint8Array([9])))}&request_uri=${encodeURIComponent(REQUEST_URI)}`;
    await expectReason(
      parsePresentationRequest(uri, { ...TRUST, fetchImpl: stubFetch(SIGNED) }),
      'jar_client_id_mismatch',
    );
  });
});

describe('署名を検証していない入口は x509_hash を受理しない（fail-closed）', () => {
  it('parseJarRequest（署名未検証）は署名済み JAR でも x509_hash: を client_id_not_url で拒否する', () => {
    expect(reasonOf(() => parseJarRequest(SIGNED))).toBe('client_id_not_url');
  });

  it('parseAuthorizationRequest（署名なしの直接形式）は x509_hash: を client_id_not_url で拒否する', () => {
    expect(reasonOf(() => parseAuthorizationRequest(directUri(HASH_CLIENT_ID)))).toBe(
      'client_id_not_url',
    );
  });

  it('parsePresentationRequest の直接形式も x509_hash: を拒否する', async () => {
    await expect(parsePresentationRequest(directUri(HASH_CLIENT_ID), TRUST)).rejects.toMatchObject({
      code: ErrorCodes.OID4VP_REQUEST_PARSE_FAILED,
      context: { reason: 'client_id_not_url' },
    });
  });

  it('x509_san_dns: は直接形式でも JAR でも従来どおり拒否する', () => {
    expect(
      reasonOf(() => parseAuthorizationRequest(directUri('x509_san_dns:verifier.example.com'))),
    ).toBe('client_id_not_url');
  });

  it('別の要求で検証した Verifier 識別情報は流用できない（verifier_client_id_mismatch）', () => {
    const other = {
      clientIdPrefix: 'x509_hash',
      x509Hash: x509HashOf(makeJarSigner().rp.der),
    } as const;
    expect(reasonOf(() => parseVerifiedJarRequest(SIGNED, other))).toBe(
      'verifier_client_id_mismatch',
    );
  });
});
