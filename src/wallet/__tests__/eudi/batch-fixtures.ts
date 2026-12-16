/**
 * Batch Issuance のテスト用 Issuer スタブ。
 *
 * Credential Endpoint は要求の `proofs.jwt` を 1 本ずつ読み、各 proof の `kid`（did:key）から公開鍵 JWK を取り出して
 * `cnf.jwk` に載せた SD-JWT VC を返す（実 Issuer と同じ対応付け）。応答の並び・件数・署名・`cnf` は
 * オプションで壊せる。実鍵・実署名のみを使う（モック署名器は使わない）。
 */

import { base64urlnopad } from '@scure/base';
import type { FetchLike } from '../../../exports/eudi.js';
import { verificationMethodToJwk } from '../../../internal/credential/vc/verifier-key-jwk.js';
import { PID_VCT } from '../../../internal/eudi/pid/index.js';
import { resolveDidKey } from '../../../internal/identity/method-key.js';
import {
  AS_C_NONCE,
  buildSdJwtVcWith,
  CREDENTIAL_URL,
  type FetchCall,
  FORGED_ISSUER_PRIVATE_KEY,
  ISSUER,
  jsonResponse,
  METADATA_URL,
  NONCE_URL,
  RESPONSE_URI,
  type StubFetch,
  TOKEN_URL,
  VALID_PID_CLAIMS,
} from './eudi-fixtures.js';

/** Batch Issuer スタブの設定。 */
export interface BatchStubOptions {
  /** Metadata の `batch_credential_issuance.batch_size`。`null` で告知しない。既定 10。 */
  readonly batchSize?: number | null;
  /** 発行する VC の `vct`。既定 PID。 */
  readonly vct?: string;
  /** 発行する VC のクレーム。既定は有効な PID。 */
  readonly claims?: Readonly<Record<string, unknown>>;
  /**
   * VC の `exp`（Unix 秒）。`null` で載せない。既定は 1 時間後。
   * 関数なら、応答の位置（= proof の位置）ごとに決める（`null` で載せない）。
   */
  readonly exp?: number | null | ((index: number) => number | null);
  /** 応答の VC 配列の加工（並べ替え・欠落・重複）。 */
  readonly shape?: (credentials: readonly string[]) => readonly string[];
  /** この位置の VC だけ攻撃者の鍵で署名する。 */
  readonly forgeIndex?: number;
  /** 全 VC を最初の proof の鍵へ束縛する（`cnf.jwk` が proof の鍵と対応しない）。 */
  readonly bindAllToFirstKey?: boolean;
  /** Credential Endpoint が返す本文を丸ごと差し替える。 */
  readonly rawResponse?: () => Response;
}

/** 記録付きの Batch Issuer スタブ。 */
export interface BatchStub extends StubFetch {
  /** Credential Endpoint が受け取った本文（JSON）。 */
  readonly credentialRequests: Record<string, unknown>[];
  /** Credential Endpoint が受け取った proof JWT のヘッダ `kid`（要求順）。 */
  readonly proofKids: string[];
}

/** JWT の 1 セグメントを JSON として読む。 */
function segment(jwt: string, index: number): Record<string, unknown> {
  const part = jwt.split('.')[index] ?? '';
  return JSON.parse(new TextDecoder().decode(base64urlnopad.decode(part))) as Record<
    string,
    unknown
  >;
}

/** proof の `kid`（did:key#...）の公開鍵 JWK。 */
export function jwkOfKid(kid: string): Record<string, unknown> {
  const doc = resolveDidKey(kid.slice(0, kid.indexOf('#')));
  const vm = doc.verificationMethod[0];
  if (vm === undefined) {
    throw new Error('no verification method');
  }
  return { ...verificationMethodToJwk(vm) };
}

/** Batch 対応（または非対応）の Issuer を模す fetch。 */
export function createBatchStub(options: BatchStubOptions = {}): BatchStub {
  const calls: FetchCall[] = [];
  const credentialRequests: Record<string, unknown>[] = [];
  const proofKids: string[] = [];
  const vct = options.vct ?? PID_VCT;
  const expOf = (index: number): number | undefined => {
    const configured = typeof options.exp === 'function' ? options.exp(index) : options.exp;
    return configured === null ? undefined : (configured ?? Math.floor(Date.now() / 1000) + 3600);
  };
  const batchSize = options.batchSize === undefined ? 10 : options.batchSize;

  const issue = (body: string): Response => {
    const request = JSON.parse(body) as Record<string, unknown>;
    credentialRequests.push(request);
    const proofs = request.proofs as { jwt?: string[] } | undefined;
    const jwts = proofs?.jwt ?? [];
    const kids = jwts.map((jwt) => {
      const header = segment(jwt, 0);
      const payload = segment(jwt, 1);
      // Issuer が proof として受け入れる最低限の検査（typ / aud / nonce）。
      if (header.typ !== 'openid4vci-proof+jwt' || payload.aud !== ISSUER) {
        throw new Error('invalid proof');
      }
      if (payload.nonce !== AS_C_NONCE) {
        throw new Error('invalid nonce');
      }
      return String(header.kid);
    });
    proofKids.push(...kids);
    if (options.rawResponse !== undefined) {
      return options.rawResponse();
    }
    const credentials = kids.map((kid, index) => {
      const exp = expOf(index);
      return buildSdJwtVcWith({
        vct,
        claims: options.claims ?? VALID_PID_CLAIMS,
        cnfJwk: jwkOfKid(options.bindAllToFirstKey === true ? (kids[0] as string) : kid),
        ...(exp === undefined ? {} : { exp }),
        ...(options.forgeIndex === index ? { signingKey: FORGED_ISSUER_PRIVATE_KEY } : {}),
      });
    });
    const shaped = options.shape === undefined ? credentials : options.shape(credentials);
    return jsonResponse({ credentials: shaped.map((credential) => ({ credential })) });
  };

  const routes: Readonly<Record<string, (body: string) => Response>> = {
    [METADATA_URL]: () =>
      jsonResponse({
        credential_issuer: ISSUER,
        credential_endpoint: CREDENTIAL_URL,
        token_endpoint: TOKEN_URL,
        nonce_endpoint: NONCE_URL,
        ...(batchSize === null ? {} : { batch_credential_issuance: { batch_size: batchSize } }),
      }),
    [NONCE_URL]: () => jsonResponse({ c_nonce: AS_C_NONCE }),
    [TOKEN_URL]: () =>
      jsonResponse({ access_token: 'access-token-abc', token_type: 'Bearer', expires_in: 300 }),
    [CREDENTIAL_URL]: issue,
    [RESPONSE_URI]: () => new Response('', { status: 200 }),
  };
  const fetchImpl: FetchLike = (url, init) => {
    calls.push({ url, body: init.body, headers: init.headers });
    const route = Object.hasOwn(routes, url) ? routes[url] : undefined;
    return Promise.resolve(
      route === undefined ? new Response('', { status: 404 }) : route(init.body),
    );
  };
  return { fetchImpl, calls, credentialRequests, proofKids };
}
