/**
 * PAR / Token Request（authorization_code グラント）への Wallet Attestation ヘッダの送出（OID4VCI 1.0 Appendix E）。
 *
 * `clientAttestation`（ヘッダ生成関数）は body ではなく `OAuth-Client-Attestation` / `-PoP` ヘッダで送り、
 * 送信のたび（`use_dpop_nonce` の再送を含む）に呼ぶ。`client_assertion` との併用は送信前に 8010 で拒否する。
 * 未指定ならヘッダ自体を出さず、`Object.prototype` の汚染値は採用しない。
 */

import { afterEach, describe, expect, it } from 'bun:test';
import { withPollutedPrototypeAsync } from '../../../__tests__/prototype-pollution.fixtures.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import type { FetchLike } from '../../../fetch-di.js';
import type { ClientAttestationHeaderFactory } from '../client-attestation.js';
import { pushAuthorizationRequest } from '../par/par.js';
import { requestTokenAuthorizationCode } from '../token/oid4vci-token.js';
import { baseRequest, VALID_PAR_BODY } from './par/par-fixtures.js';
import { type FetchCall, stubFetchOk as stubGlobalTokenFetch } from './token/token-fixtures.js';

const TOKEN_ENDPOINT = 'https://issuer.example.com/token';
const HEADERS = {
  'OAuth-Client-Attestation': 'att.jwt.sig',
  'OAuth-Client-Attestation-PoP': 'pop.jwt.sig',
};
const factory: ClientAttestationHeaderFactory = () => HEADERS;

function parStub(): { fetchImpl: FetchLike; headers: Record<string, string>[]; bodies: string[] } {
  const headers: Record<string, string>[] = [];
  const bodies: string[] = [];
  const fetchImpl: FetchLike = async (_url, init) => {
    headers.push(init.headers as Record<string, string>);
    bodies.push(String(init.body));
    return new Response(JSON.stringify(VALID_PAR_BODY), {
      status: 201,
      headers: { 'Content-Type': 'application/json' },
    });
  };
  return { fetchImpl, headers, bodies };
}

const originalFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = originalFetch;
});

const TOKEN_BASE = { code: 'auth-code', codeVerifier: 'verifier' } as const;

describe('pushAuthorizationRequest: clientAttestation', () => {
  it('OAuth-Client-Attestation / -PoP をヘッダで送り、body には載せない', async () => {
    const { fetchImpl, headers, bodies } = parStub();
    await pushAuthorizationRequest({ ...baseRequest(fetchImpl), clientAttestation: factory });
    expect(headers[0]).toMatchObject(HEADERS);
    expect(bodies[0]).not.toContain('att.jwt.sig');
    expect(new URLSearchParams(bodies[0]).has('client_assertion')).toBe(false);
  });

  it('未指定ならヘッダ自体を出さない', async () => {
    const { fetchImpl, headers } = parStub();
    await pushAuthorizationRequest(baseRequest(fetchImpl));
    expect(Object.hasOwn(headers[0] ?? {}, 'OAuth-Client-Attestation')).toBe(false);
    expect(Object.hasOwn(headers[0] ?? {}, 'OAuth-Client-Attestation-PoP')).toBe(false);
  });

  it('client_assertion との併用は送信前に 8010 client_assertion_conflict（通信 0 回）', async () => {
    const { fetchImpl, headers } = parStub();
    const error = await pushAuthorizationRequest({
      ...baseRequest(fetchImpl),
      clientAttestation: factory,
      client_assertion: 'wua~pop',
      client_assertion_type: 'urn:x',
    }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(VericertsError);
    expect(error).toMatchObject({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      context: { reason: 'client_assertion_conflict' },
    });
    expect(headers).toHaveLength(0);
  });

  it('use_dpop_nonce の再送でも、ヘッダ生成関数を送信のたびに呼ぶ', async () => {
    let produced = 0;
    let sends = 0;
    const fetchImpl: FetchLike = async () => {
      sends += 1;
      return sends === 1
        ? new Response(JSON.stringify({ error: 'use_dpop_nonce' }), {
            status: 400,
            headers: { 'Content-Type': 'application/json', 'DPoP-Nonce': 'n1' },
          })
        : new Response(JSON.stringify(VALID_PAR_BODY), {
            status: 201,
            headers: { 'Content-Type': 'application/json' },
          });
    };
    await pushAuthorizationRequest({
      ...baseRequest(fetchImpl),
      dpop: 'proof.1.sig',
      rebuildDpop: () => 'proof.2.sig',
      clientAttestation: () => {
        produced += 1;
        return HEADERS;
      },
    });
    expect(sends).toBe(2);
    expect(produced).toBe(2);
  });

  it('ヘッダ生成の失敗は通信失敗（3004）に丸めず、そのまま返す。通信は発生しない', async () => {
    const { fetchImpl, headers } = parStub();
    const failure = new VericertsError(ErrorCodes.TOKEN_REQUEST_FAILED, {
      context: { reason: 'client_attestation_expired' },
    });
    const error = await pushAuthorizationRequest({
      ...baseRequest(fetchImpl),
      clientAttestation: () => {
        throw failure;
      },
    }).catch((e: unknown) => e);
    expect(error).toBe(failure);
    expect(headers).toHaveLength(0);
  });

  it('Object.prototype.clientAttestation の汚染は採用しない', async () => {
    const { fetchImpl, headers } = parStub();
    await withPollutedPrototypeAsync({ clientAttestation: () => HEADERS }, () =>
      pushAuthorizationRequest(baseRequest(fetchImpl)),
    );
    expect(Object.hasOwn(headers[0] ?? {}, 'OAuth-Client-Attestation')).toBe(false);
  });
});

describe('requestTokenAuthorizationCode: clientAttestation', () => {
  it('OAuth-Client-Attestation / -PoP をヘッダで送る', async () => {
    const calls: FetchCall[] = [];
    stubGlobalTokenFetch(calls);
    await requestTokenAuthorizationCode(TOKEN_ENDPOINT, {
      ...TOKEN_BASE,
      clientAttestation: factory,
    });
    expect(calls[0]?.init.headers).toMatchObject(HEADERS);
    expect(calls[0]?.body.has('client_assertion')).toBe(false);
  });

  it('未指定ならヘッダ自体を出さない', async () => {
    const calls: FetchCall[] = [];
    stubGlobalTokenFetch(calls);
    await requestTokenAuthorizationCode(TOKEN_ENDPOINT, TOKEN_BASE);
    expect(Object.hasOwn(calls[0]?.init.headers ?? {}, 'OAuth-Client-Attestation')).toBe(false);
  });

  it('client_assertion との併用は送信前に 8010 client_assertion_conflict（通信 0 回）', async () => {
    const calls: FetchCall[] = [];
    stubGlobalTokenFetch(calls);
    const error = await requestTokenAuthorizationCode(TOKEN_ENDPOINT, {
      ...TOKEN_BASE,
      clientAttestation: factory,
      clientAssertion: 'wua~pop',
      clientAssertionType: 'urn:x',
    }).catch((e: unknown) => e);
    expect(error).toMatchObject({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      context: { reason: 'client_assertion_conflict' },
    });
    expect(calls).toHaveLength(0);
  });

  it('ヘッダ生成の失敗はそのまま返す（TOKEN_REQUEST_FAILED に丸めた汎用エラーにしない）', async () => {
    const calls: FetchCall[] = [];
    stubGlobalTokenFetch(calls);
    const failure = new VericertsError(ErrorCodes.TOKEN_REQUEST_FAILED, {
      context: { reason: 'client_attestation_expired' },
    });
    const error = await requestTokenAuthorizationCode(TOKEN_ENDPOINT, {
      ...TOKEN_BASE,
      clientAttestation: () => {
        throw failure;
      },
    }).catch((e: unknown) => e);
    expect(error).toBe(failure);
    expect(calls).toHaveLength(0);
  });

  it('Object.prototype.clientAttestation の汚染は採用しない', async () => {
    const calls: FetchCall[] = [];
    stubGlobalTokenFetch(calls);
    await withPollutedPrototypeAsync({ clientAttestation: () => HEADERS }, () =>
      requestTokenAuthorizationCode(TOKEN_ENDPOINT, TOKEN_BASE),
    );
    expect(Object.hasOwn(calls[0]?.init.headers ?? {}, 'OAuth-Client-Attestation')).toBe(false);
  });
});
