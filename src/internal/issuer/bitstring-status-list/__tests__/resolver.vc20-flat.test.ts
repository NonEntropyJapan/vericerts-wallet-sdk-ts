/**
 * Bitstring Status List の専用 API（`verifyBitstringStatusListCredential` / `resolveBitstringStatus` /
 * `signBitstringStatusListCredential`）が VCDM 2.0 の flat 形 `vc+jwt`（anchor が公開する形）に対応すること。
 *
 * - 検証: flat 形と `vc` claim 形（既存のリスト）の両方を通す。envelope（`iss` / `sub` / `jti` / `nbf` / `exp`）
 *   の完全一致は緩めない（`exp` ≠ floor(`validUntil`)・`jti` ≠ `id` は 3002）。`credentialSubject.ttl` は
 *   キャッシュのヒントで、拒否も有効期間の判定にも使わない。
 * - 発行: flat 形の `vc+jwt` だけを出す。`statusListTtlMs` は `credentialSubject.ttl` にだけ載り `exp` に影響しない。
 *
 * 他の検証は `resolver.test.ts`（実署名・モック無し）。
 */

import { describe, expect, it } from 'bun:test';
import { base64urlnopad } from '@scure/base';
import { issueCredential } from '../../../credential/vc/issue.js';
import { createPrivateKeySigner } from '../../../credential/vc/signer.js';
import { verifyCredential } from '../../../credential/vc/verify.js';
import { ErrorCodes, type VericertsError } from '../../../errors.js';
import type { PublicKeyJwk } from '../../../identity/did.js';
import { getP256PublicKey } from '../../../keymanager/signer.js';
import {
  BitstringStatusList,
  createBitstringStatusListEntry,
  resolveBitstringStatus,
  signBitstringStatusListCredential,
  verifyBitstringStatusListCredential,
} from '../index.js';

const URL1 = 'https://issuer.example/status/1';
const ISSUER = 'did:web:issuer.example';
const IAT = 1_767_224_600;
const NOW = IAT + 100;
const YEAR = 365 * 86_400;

const KEY = new Uint8Array(32).fill(9);
const SIGNER = createPrivateKeySigner(KEY, 'ES256');
const pub = getP256PublicKey(KEY, false);
const b64u = (b: Uint8Array): string => Buffer.from(b).toString('base64url');
const ISSUER_JWK: PublicKeyJwk = {
  kty: 'EC',
  crv: 'P-256',
  x: b64u(pub.subarray(1, 33)),
  y: b64u(pub.subarray(33, 65)),
};
const iso = (sec: number): string => new Date(sec * 1000).toISOString();

const verifyOpts = (nowSeconds = NOW) => ({ key: { publicKeyJwk: ISSUER_JWK }, nowSeconds });

const text = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url');

/** header と payload を ES256 で署名する（anchor が出す JWT を手で組み立てる）。 */
function signJwt(header: Record<string, unknown>, payload: Record<string, unknown>): string {
  const signingInput = `${text(header)}.${text(payload)}`;
  const signature = SIGNER.sign(new TextEncoder().encode(signingInput));
  return `${signingInput}.${base64urlnopad.encode(signature)}`;
}

async function codeOf(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    return (e as VericertsError).code;
  }
  return 'no error';
}

/** anchor 形のリスト VC の payload（`ttl: 300000`、`exp` = `validUntil` = 365 日、envelope は本体とそろえる）。 */
async function anchorPayload(
  list: BitstringStatusList,
  overrides: Record<string, unknown> = {},
): Promise<Record<string, unknown>> {
  return {
    iss: ISSUER,
    sub: `${URL1}#list`,
    jti: URL1,
    nbf: IAT,
    exp: IAT + YEAR,
    iat: IAT,
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    id: URL1,
    type: ['VerifiableCredential', 'BitstringStatusListCredential'],
    issuer: ISSUER,
    validFrom: iso(IAT),
    validUntil: iso(IAT + YEAR),
    credentialSubject: {
      id: `${URL1}#list`,
      type: 'BitstringStatusList',
      statusPurpose: 'revocation',
      encodedList: await list.encode(),
      ttl: 300_000,
    },
    ...overrides,
  };
}

const signAnchor = (payload: Record<string, unknown>): string =>
  signJwt({ alg: 'ES256', typ: 'vc+jwt' }, payload);

function revocationList(): BitstringStatusList {
  const list = BitstringStatusList.create('revocation', 1, 131_072);
  list.set(5, 1);
  return list;
}

describe('verifyBitstringStatusListCredential / resolveBitstringStatus: flat 形（anchor 形）', () => {
  it('anchor 形のリストを受け、ビットなしは無効でない値・ビットありは失効を返す', async () => {
    const list = revocationList();
    const jwt = signAnchor(await anchorPayload(list));
    const resolve = (index: number) =>
      resolveBitstringStatus(createBitstringStatusListEntry(list, index, URL1), {
        fetchCredential: async () => jwt,
        verify: verifyOpts(),
      });

    const decoded = await verifyBitstringStatusListCredential(jwt, URL1, verifyOpts());
    expect(decoded.purpose).toBe('revocation');
    expect(await resolve(6)).toEqual({ valid: true, purpose: 'revocation', value: 0 });
    expect(await resolve(5)).toEqual({ valid: false, purpose: 'revocation', value: 1 });
  });

  it('既存の vc claim 形のリスト（issueCredential で署名した形）は今までどおり通る', async () => {
    const list = revocationList();
    const jwt = issueCredential(
      {
        '@context': ['https://www.w3.org/ns/credentials/v2'],
        type: ['VerifiableCredential', 'BitstringStatusListCredential'],
        id: URL1,
        issuer: ISSUER,
        issuanceDate: iso(IAT),
        credentialSubject: {
          id: `${URL1}#list`,
          type: 'BitstringStatusList',
          statusPurpose: 'revocation',
          encodedList: await list.encode(),
        },
      },
      SIGNER,
      { nowSeconds: IAT },
    );

    const decoded = await verifyBitstringStatusListCredential(jwt, URL1, verifyOpts());
    expect(decoded.get(5)).toBe(1);
    expect(decoded.get(6)).toBe(0);
    expect(
      await resolveBitstringStatus(createBitstringStatusListEntry(list, 5, URL1), {
        fetchCredential: async () => jwt,
        verify: verifyOpts(),
      }),
    ).toEqual({ valid: false, purpose: 'revocation', value: 1 });
  });

  it('exp ≠ floor(validUntil)（ttl を exp に入れた形: 発行 + 300 秒）は 3002', async () => {
    const jwt = signAnchor(await anchorPayload(revocationList(), { exp: IAT + 300 }));

    expect(await codeOf(verifyBitstringStatusListCredential(jwt, URL1, verifyOpts()))).toBe(
      ErrorCodes.VC_SCHEMA_INVALID,
    );
  });

  it('jti ≠ id は 3002', async () => {
    const jwt = signAnchor(
      await anchorPayload(revocationList(), { jti: 'https://issuer.example/status/2' }),
    );

    expect(await codeOf(verifyBitstringStatusListCredential(jwt, URL1, verifyOpts()))).toBe(
      ErrorCodes.VC_SCHEMA_INVALID,
    );
  });

  it('envelope クレームを欠いた flat 形は 3002（突合を緩めない）', async () => {
    for (const claim of ['iss', 'sub', 'jti', 'nbf', 'exp']) {
      const payload = await anchorPayload(revocationList());
      delete payload[claim];

      expect(
        await codeOf(verifyBitstringStatusListCredential(signAnchor(payload), URL1, verifyOpts())),
      ).toBe(ErrorCodes.VC_SCHEMA_INVALID);
    }
  });

  it('id ≠ 参照 URL（署名は有効なすり替え）は 3010', async () => {
    const jwt = signAnchor(await anchorPayload(revocationList()));

    expect(
      await codeOf(
        verifyBitstringStatusListCredential(jwt, 'https://issuer.example/status/2', verifyOpts()),
      ),
    ).toBe(ErrorCodes.SIG_INVALID);
  });

  it('type に BitstringStatusListCredential が無い flat 形は 3002', async () => {
    const jwt = signAnchor(
      await anchorPayload(revocationList(), { type: ['VerifiableCredential'] }),
    );

    expect(await codeOf(verifyBitstringStatusListCredential(jwt, URL1, verifyOpts()))).toBe(
      ErrorCodes.VC_SCHEMA_INVALID,
    );
  });

  it('credentialSubject.type が BitstringStatusList でない flat 形は 3002', async () => {
    const payload = await anchorPayload(revocationList());
    payload.credentialSubject = {
      ...(payload.credentialSubject as object),
      type: 'Other',
    };

    expect(
      await codeOf(verifyBitstringStatusListCredential(signAnchor(payload), URL1, verifyOpts())),
    ).toBe(ErrorCodes.VC_SCHEMA_INVALID);
  });

  it('期限切れ（validUntil = exp 超過）は 3024', async () => {
    const jwt = signAnchor(await anchorPayload(revocationList()));

    expect(
      await codeOf(verifyBitstringStatusListCredential(jwt, URL1, verifyOpts(IAT + YEAR + 121))),
    ).toBe(ErrorCodes.VC_EXPIRED);
  });

  it('credentialSubject.ttl は拒否もされず有効期間の判定にも使われない（ttl が短くても validUntil 内なら通る）', async () => {
    const list = revocationList();
    const payload = await anchorPayload(list);
    payload.credentialSubject = { ...(payload.credentialSubject as object), ttl: 1 };
    const jwt = signAnchor(payload);

    // ttl（1 ms）や既定の 5 分を大きく過ぎた発行 + 30 日後でも、validUntil（365 日）内なので通る。
    const decoded = await verifyBitstringStatusListCredential(
      jwt,
      URL1,
      verifyOpts(IAT + 30 * 86_400),
    );
    expect(decoded.get(5)).toBe(1);
  });
});

describe('signBitstringStatusListCredential: flat 形の vc+jwt を出す', () => {
  const sign = (opts: { ttlSeconds?: number; statusListTtlMs?: number } = {}) =>
    signBitstringStatusListCredential(revocationList(), SIGNER, {
      id: URL1,
      issuer: ISSUER,
      issuanceSeconds: IAT,
      ...opts,
    });

  /** 署名済み JWT の header / payload を読むための、検査に使うメンバだけの型。 */
  interface DecodedList {
    readonly header: Record<string, unknown>;
    readonly payload: Record<string, unknown> & {
      readonly credentialSubject: Record<string, unknown>;
    };
  }

  function decode(jwt: string): DecodedList {
    const [h, p] = jwt.split('.') as [string, string, string];
    const parse = (seg: string): DecodedList['payload'] =>
      JSON.parse(Buffer.from(seg, 'base64url').toString('utf8'));
    return { header: parse(h), payload: parse(p) };
  }

  it('typ: vc+jwt、vc claim なし、validFrom / validUntil を持ち、envelope が本体とそろう', async () => {
    const { header, payload } = decode(await sign({ ttlSeconds: YEAR }));

    expect(header).toEqual({ alg: 'ES256', typ: 'vc+jwt' });
    expect(Object.hasOwn(payload, 'vc')).toBe(false);
    expect(payload['@context']).toEqual(['https://www.w3.org/ns/credentials/v2']);
    expect(payload.type).toEqual(['VerifiableCredential', 'BitstringStatusListCredential']);
    expect(payload.id).toBe(URL1);
    expect(payload.issuer).toBe(ISSUER);
    expect(payload.validFrom).toBe(iso(IAT).replace('.000Z', 'Z'));
    expect(payload.validUntil).toBe(iso(IAT + YEAR).replace('.000Z', 'Z'));
    expect(payload.iss).toBe(ISSUER);
    expect(payload.sub).toBe(`${URL1}#list`);
    expect(payload.jti).toBe(URL1);
    expect(payload.nbf).toBe(IAT);
    expect(payload.exp).toBe(IAT + YEAR);
    expect(payload.iat).toBe(IAT);
    expect(Object.hasOwn(payload, 'issuanceDate')).toBe(false);
    expect(Object.hasOwn(payload, 'expirationDate')).toBe(false);
  });

  it('ttlSeconds を省くと validUntil / exp を付けない', async () => {
    const { payload } = decode(await sign());

    expect(Object.hasOwn(payload, 'validUntil')).toBe(false);
    expect(Object.hasOwn(payload, 'exp')).toBe(false);
  });

  it('statusListTtlMs を指定したときだけ credentialSubject.ttl に載り、exp は変わらない', async () => {
    const without = decode(await sign({ ttlSeconds: YEAR }));
    const withTtl = decode(await sign({ ttlSeconds: YEAR, statusListTtlMs: 300_000 }));

    expect(Object.hasOwn(without.payload.credentialSubject, 'ttl')).toBe(false);
    expect(withTtl.payload.credentialSubject.ttl).toBe(300_000);
    expect(withTtl.payload.exp).toBe(without.payload.exp);
    expect(withTtl.payload.validUntil).toBe(without.payload.validUntil);
    // ttlSeconds を省いても statusListTtlMs は exp を作らない。
    expect(Object.hasOwn(decode(await sign({ statusListTtlMs: 300_000 })).payload, 'exp')).toBe(
      false,
    );
  });

  it('出力は verifyBitstringStatusListCredential と verifyCredential の両方を通る', async () => {
    const jwt = await sign({ ttlSeconds: YEAR, statusListTtlMs: 300_000 });

    const decoded = await verifyBitstringStatusListCredential(jwt, URL1, verifyOpts());
    expect(decoded.get(5)).toBe(1);
    expect(decoded.get(6)).toBe(0);
    const verified = verifyCredential(jwt, verifyOpts());
    expect(verified.header.typ).toBe('vc+jwt');
    expect(verified.payload.vc).toBeUndefined();
  });

  it('非同期 signer（KMS / HSM 相当）でも同じ形を出し、検証を通る', async () => {
    const asyncSigner = {
      alg: SIGNER.alg,
      publicKeyJwk: SIGNER.publicKeyJwk,
      sign: async (input: Uint8Array) => SIGNER.sign(input),
    };
    const jwt = await signBitstringStatusListCredential(revocationList(), asyncSigner, {
      id: URL1,
      issuer: ISSUER,
      issuanceSeconds: IAT,
      ttlSeconds: 500,
    });

    expect(decode(jwt).header.typ).toBe('vc+jwt');
    expect((await verifyBitstringStatusListCredential(jwt, URL1, verifyOpts())).get(5)).toBe(1);
  });

  it('statusListTtlMs が正の整数でなければ 3002（署名前に拒否）', async () => {
    for (const bad of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(await codeOf(sign({ statusListTtlMs: bad }))).toBe(ErrorCodes.VC_SCHEMA_INVALID);
    }
  });

  it('issueCredential の出力は vc claim 形（typ: JWT）のまま変わらない', async () => {
    const jwt = issueCredential(
      {
        '@context': ['https://www.w3.org/ns/credentials/v2'],
        type: ['VerifiableCredential'],
        issuer: ISSUER,
        credentialSubject: { id: 'did:example:subject' },
        issuanceDate: iso(IAT),
      },
      SIGNER,
      { nowSeconds: IAT },
    );
    const { header, payload } = decode(jwt);

    expect(header.typ).toBe('JWT');
    expect(payload.vc).toBeDefined();
    expect(Object.hasOwn(payload, 'validFrom')).toBe(false);
  });
});
