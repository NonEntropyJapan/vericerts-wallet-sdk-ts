/**
 * `issueCredentialV2` / `issueCredentialV2Async`（VCDM 2.0 の VC-JWT `typ: vc+jwt`）の発行形・envelope・
 * fail-closed・Art.9 ガード・汚染耐性を固定する（実鍵・モック禁止）。
 *
 * - 発行形: header は `typ: vc+jwt`、payload に `vc` が無い、`@context[0]` は v2、`validFrom` があり
 *   `issuanceDate` が無い。`credentialStatus` / `credentialSchema` / `evidence` / `termsOfUse` などは残る。
 * - 往復: `verifyCredential` が通し、`validUntil` 超過は 3024、`validFrom` 前は 3025。
 * - 拒否: 2.0 の形に合わない入力は署名関数が呼ばれる前に 3002。
 * - 同期版と非同期版は同じ `nowSeconds` でバイト単位に一致する。
 */

import { describe, expect, it } from 'bun:test';
import {
  withPollutedPrototype,
  withPollutedPrototypeAccessor,
} from '../../../__tests__/prototype-pollution.fixtures.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import type { PublicKeyJwk } from '../../../identity/did.js';
import { getP256PublicKey } from '../../../keymanager/signer.js';
import { issueCredentialV2, issueCredentialV2Async } from '../issue-v2.js';
import { type CredentialSigner, createPrivateKeySigner } from '../signer.js';
import type { VerifiableCredentialV2 } from '../vc.js';
import { verifyCredential } from '../verify.js';

const KEY = new Uint8Array(32).fill(7);
const IAT = 1_767_225_000;
const FROM = '2025-12-31T23:43:20Z';
const FROM_SEC = Math.floor(Date.parse(FROM) / 1000);
const pub = getP256PublicKey(KEY, false);
const JWK: PublicKeyJwk = {
  kty: 'EC',
  crv: 'P-256',
  x: Buffer.from(pub.subarray(1, 33)).toString('base64url'),
  y: Buffer.from(pub.subarray(33, 65)).toString('base64url'),
};
const inner = createPrivateKeySigner(KEY, 'ES256');

/** 署名回数を数える signer。「署名より前に拒否」は戻り値からは観測できないので回数で固定する。 */
function countingSigner(): { signer: CredentialSigner<'ES256'>; calls: () => number } {
  let calls = 0;
  return {
    signer: {
      alg: inner.alg,
      publicKeyJwk: inner.publicKeyJwk,
      sign(signingInput: Uint8Array): Uint8Array {
        calls += 1;
        return inner.sign(signingInput);
      },
    },
    calls: () => calls,
  };
}

const vc = (overrides: Record<string, unknown> = {}): VerifiableCredentialV2 => ({
  '@context': ['https://www.w3.org/ns/credentials/v2'],
  type: ['VerifiableCredential'],
  issuer: 'did:example:issuer',
  validFrom: FROM,
  credentialSubject: { id: 'did:example:subject' },
  ...overrides,
});

const part = (jwt: string, index: 0 | 1): Record<string, unknown> =>
  JSON.parse(Buffer.from(jwt.split('.')[index] ?? '', 'base64url').toString('utf8'));
const headerOf = (jwt: string) => part(jwt, 0);
const payloadOf = (jwt: string) => part(jwt, 1);

const verifyAt = (jwt: string, nowSeconds = IAT) =>
  verifyCredential(jwt, { key: { publicKeyJwk: JWK }, nowSeconds });

const codeOf = (fn: () => unknown): unknown => {
  try {
    fn();
  } catch (e) {
    return (e as VericertsError).code;
  }
  return 'no error';
};

describe('issueCredentialV2: 発行形', () => {
  it('typ は vc+jwt で、payload に vc が無く、@context[0] は v2、validFrom があり issuanceDate が無い', () => {
    const jwt = issueCredentialV2(
      vc({ id: 'urn:uuid:1', validUntil: '2027-01-01T00:00:00Z' }),
      inner,
      {
        nowSeconds: IAT,
      },
    );
    const payload = payloadOf(jwt);

    expect(headerOf(jwt)).toEqual({ alg: 'ES256', typ: 'vc+jwt' });
    expect(Object.hasOwn(payload, 'vc')).toBe(false);
    expect((payload['@context'] as string[])[0]).toBe('https://www.w3.org/ns/credentials/v2');
    expect(payload.validFrom).toBe(FROM);
    for (const name of ['issuanceDate', 'expirationDate']) {
      expect(Object.hasOwn(payload, name)).toBe(false);
    }
  });

  it('envelope は本体とそろう（iss / sub / jti / nbf / exp は本体の値、iat は発行時刻）', () => {
    const jwt = issueCredentialV2(
      vc({ id: 'urn:uuid:1', validUntil: '2027-01-01T00:00:00.900Z' }),
      inner,
      { nowSeconds: IAT },
    );

    expect(payloadOf(jwt)).toMatchObject({
      iss: 'did:example:issuer',
      sub: 'did:example:subject',
      jti: 'urn:uuid:1',
      id: 'urn:uuid:1',
      nbf: FROM_SEC,
      exp: Math.floor(Date.parse('2027-01-01T00:00:00Z') / 1000),
      iat: IAT,
    });
  });

  it('id / validUntil / subject.id が無ければ jti / exp / sub を付けない', () => {
    const jwt = issueCredentialV2(vc({ credentialSubject: { name: 'x' } }), inner, {
      nowSeconds: IAT,
    });
    const payload = payloadOf(jwt);

    for (const claim of ['jti', 'id', 'exp', 'validUntil', 'sub']) {
      expect(Object.hasOwn(payload, claim)).toBe(false);
    }
    expect(() => verifyAt(jwt)).not.toThrow();
  });

  it('credentialStatus / credentialSchema / evidence / termsOfUse / refreshService / name / description がそのまま残る', () => {
    const extras = {
      credentialStatus: {
        id: 'https://issuer.example/status/1#7',
        type: 'BitstringStatusListEntry',
        statusPurpose: 'revocation',
        statusListIndex: '7',
        statusListCredential: 'https://issuer.example/status/1',
      },
      credentialSchema: [{ id: 'https://issuer.example/schema.json', type: 'JsonSchema' }],
      evidence: [{ type: ['DocumentVerification'], verifier: 'did:example:verifier' }],
      termsOfUse: [{ type: 'IssuerPolicy', id: 'urn:rule:1' }],
      refreshService: { type: 'ManualRefreshService2018', url: 'https://issuer.example/refresh' },
      name: 'Example credential',
      description: 'A credential used in a test',
    };
    const jwt = issueCredentialV2(vc(extras), inner, { nowSeconds: IAT });

    expect(payloadOf(jwt)).toMatchObject(extras);
    expect(() => verifyAt(jwt)).not.toThrow();
  });

  it('同期版と非同期版は同じ nowSeconds でバイト単位に一致する（署名は決定的な ES256）', async () => {
    const input = vc({ id: 'urn:uuid:1', validUntil: '2027-01-01T00:00:00Z', name: 'n' });

    expect(await issueCredentialV2Async(input, inner, { nowSeconds: IAT })).toBe(
      issueCredentialV2(input, inner, { nowSeconds: IAT }),
    );
  });

  it('入力を変更せず、本体の入れ子のアクセサは 1 回しか評価されない', () => {
    let reads = 0;
    const subject = {
      id: 'did:example:subject',
      get nickname(): string {
        reads += 1;
        return `n${reads}`;
      },
    };
    const input = vc({ credentialSubject: subject });
    const beforeSerialized = JSON.stringify(input);
    reads = 0;

    const jwt = issueCredentialV2(input, inner, { nowSeconds: IAT });

    expect(reads).toBe(1);
    expect(beforeSerialized).toContain('"nickname":"n1"');
    expect((payloadOf(jwt).credentialSubject as { nickname: string }).nickname).toBe('n1');
  });
});

describe('issueCredentialV2: verifyCredential の往復と時刻', () => {
  const DAY = 86_400;
  const untilSec = Math.floor(Date.parse('2026-01-01T00:00:00Z') / 1000);
  const jwt = issueCredentialV2(vc({ validUntil: '2026-01-01T00:00:00Z' }), inner, {
    nowSeconds: IAT,
  });

  it('有効期間内は通り、検証結果の header / payload は発行した形（flat）のまま', () => {
    const verified = verifyAt(jwt);

    expect(verified.header.typ).toBe('vc+jwt');
    expect(verified.payload.validFrom).toBe(FROM);
  });

  it('validUntil を過ぎると 3024', () => {
    expect(codeOf(() => verifyAt(jwt, untilSec + DAY))).toBe(ErrorCodes.VC_EXPIRED);
  });

  it('validFrom より前だと 3025（発行時刻 iat は過去なので 4014 ではない）', () => {
    const future = issueCredentialV2(vc({ validFrom: '2026-01-02T00:00:00Z' }), inner, {
      nowSeconds: IAT,
    });

    expect(codeOf(() => verifyAt(future, IAT))).toBe(ErrorCodes.VC_NOT_YET_VALID);
  });
});

describe('issueCredentialV2: 2.0 の形に合わない入力は署名前に 3002', () => {
  const bad: [string, Record<string, unknown>][] = [
    ['@context の先頭が v1', { '@context': ['https://www.w3.org/2018/credentials/v1'] }],
    ['@context が配列でない', { '@context': 'https://www.w3.org/ns/credentials/v2' }],
    ['issuanceDate がある', { issuanceDate: FROM }],
    ['expirationDate がある', { expirationDate: '2027-01-01T00:00:00Z' }],
    ['vc メンバがある', { vc: { '@context': ['https://www.w3.org/ns/credentials/v2'] } }],
    ['iss が issuer と食い違う', { iss: 'did:example:other' }],
    ['sub が credentialSubject.id と食い違う', { sub: 'did:example:other' }],
    ['jti が id と食い違う', { id: 'urn:uuid:1', jti: 'urn:uuid:2' }],
    ['id が無いのに jti がある', { jti: 'urn:uuid:2' }],
    ['nbf が validFrom と食い違う', { nbf: FROM_SEC + 1 }],
    ['exp が validUntil と食い違う', { validUntil: '2027-01-01T00:00:00Z', exp: 1 }],
    ['validUntil が無いのに exp がある', { exp: IAT }],
    ['iat が nowSeconds と食い違う', { iat: IAT + 1 }],
    ['validFrom が無い', { validFrom: undefined }],
    ['validFrom が日付として解釈できない', { validFrom: 'not-a-date' }],
    ['validUntil が日付として解釈できない', { validUntil: 'not-a-date' }],
    ['issuer が空', { issuer: '' }],
    ['credentialSubject が配列', { credentialSubject: [] }],
    ['id が文字列でない', { id: 1 }],
    ['type の先頭が VerifiableCredential でない', { type: ['Other'] }],
  ];

  for (const [label, overrides] of bad) {
    it(`${label}`, async () => {
      const sync = countingSigner();
      const async_ = countingSigner();
      const input = vc(overrides);

      expect(codeOf(() => issueCredentialV2(input, sync.signer, { nowSeconds: IAT }))).toBe(
        ErrorCodes.VC_SCHEMA_INVALID,
      );
      const error = await issueCredentialV2Async(input, async_.signer, { nowSeconds: IAT }).catch(
        (e: unknown) => e,
      );
      expect(error).toEqual(new VericertsError(ErrorCodes.VC_SCHEMA_INVALID));
      expect(sync.calls()).toBe(0);
      expect(async_.calls()).toBe(0);
    });
  }

  it('envelope 名が発行側の値と一致しているときは受理し、重複なく 1 つにまとまる', () => {
    const jwt = issueCredentialV2(
      vc({
        id: 'urn:uuid:1',
        iss: 'did:example:issuer',
        jti: 'urn:uuid:1',
        nbf: FROM_SEC,
        iat: IAT,
      }),
      inner,
      { nowSeconds: IAT },
    );

    expect(payloadOf(jwt)).toMatchObject({ iss: 'did:example:issuer', jti: 'urn:uuid:1' });
    expect(() => verifyAt(jwt)).not.toThrow();
  });

  it('不正な nowSeconds は署名前に 3002', () => {
    const { signer, calls } = countingSigner();

    expect(codeOf(() => issueCredentialV2(vc(), signer, { nowSeconds: -1 }))).toBe(
      ErrorCodes.VC_SCHEMA_INVALID,
    );
    expect(calls()).toBe(0);
  });

  it('本体が object でない（null / 配列）なら 3002', () => {
    const { signer, calls } = countingSigner();

    for (const input of [null, []]) {
      expect(
        codeOf(() => issueCredentialV2(input as unknown as VerifiableCredentialV2, signer)),
      ).toBe(ErrorCodes.VC_SCHEMA_INVALID);
    }
    expect(calls()).toBe(0);
  });
});

describe('issueCredentialV2: Art.9 ガード（10607）', () => {
  const violating: [string, Record<string, unknown>][] = [
    ['credentialSubject の health', { credentialSubject: { id: 'did:example:s', health: 'x' } }],
    [
      '入れ子の credentialSubject.profile.diagnosis',
      { credentialSubject: { id: 'did:example:s', profile: { diagnosis: 'x' } } },
    ],
    ['evidence 直下の health', { evidence: [{ type: 'DocumentVerification', health: 'x' }] }],
    ['termsOfUse 直下の religion', { termsOfUse: [{ type: 'IssuerPolicy', religion: 'x' }] }],
    ['任意メンバ直下の religion', { extra: { religion: 'x' } }],
  ];

  for (const [label, overrides] of violating) {
    it(`${label} を含む発行は同期・非同期とも 10607 で、署名鍵は使われない`, async () => {
      const sync = countingSigner();
      const async_ = countingSigner();
      const input = vc(overrides);

      expect(codeOf(() => issueCredentialV2(input, sync.signer, { nowSeconds: IAT }))).toBe(
        ErrorCodes.GDPR_SPECIAL_CATEGORY_ISSUANCE,
      );
      await expect(
        issueCredentialV2Async(input, async_.signer, { nowSeconds: IAT }),
      ).rejects.toMatchObject({ code: ErrorCodes.GDPR_SPECIAL_CATEGORY_ISSUANCE });
      expect(sync.calls()).toBe(0);
      expect(async_.calls()).toBe(0);
    });
  }
});

describe('issueCredentialV2: プロトタイプ汚染耐性（own 限定読み）', () => {
  const EVIL = 'urn:uuid:evil';
  // 任意欄（id / validUntil）を持たない本体。
  const plain = (): VerifiableCredentialV2 => vc({ credentialSubject: {} });

  it('id / validUntil を持たない本体は継承値を jti・exp・本体に載せない', () => {
    const jwt = withPollutedPrototype(
      { id: EVIL, validUntil: '2099-01-01T00:00:00Z', jti: EVIL, exp: 4_100_000_000, sub: EVIL },
      () => issueCredentialV2(plain(), inner, { nowSeconds: IAT }),
    );
    const payload = payloadOf(jwt);

    for (const claim of ['jti', 'id', 'exp', 'validUntil', 'sub']) {
      expect(Object.hasOwn(payload, claim)).toBe(false);
    }
  });

  it('アクセサ汚染の id / issuer でも載らない（issuer は own のものだけ）', () => {
    const jwt = withPollutedPrototypeAccessor({ id: () => EVIL, evidence: () => [{ x: 1 }] }, () =>
      issueCredentialV2(plain(), inner, { nowSeconds: IAT }),
    );
    const payload = payloadOf(jwt);

    expect(Object.hasOwn(payload, 'id')).toBe(false);
    expect(Object.hasOwn(payload, 'evidence')).toBe(false);
  });

  it('nowSeconds を省略した発行で継承した nowSeconds は iat にならない', () => {
    const jwt = withPollutedPrototype({ nowSeconds: 1 }, () => issueCredentialV2(plain(), inner));

    expect(payloadOf(jwt).iat).not.toBe(1);
  });

  it('own の __proto__ メンバも payload の通常のメンバとして載り、プロトタイプは変わらない', () => {
    const input = JSON.parse(
      `{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"],` +
        `"issuer":"did:example:issuer","validFrom":"${FROM}","credentialSubject":{},` +
        `"__proto__":{"polluted":true}}`,
    ) as VerifiableCredentialV2;
    const jwt = issueCredentialV2(input, inner, { nowSeconds: IAT });

    // JSON.parse は __proto__ を own のデータプロパティにする。署名対象の JSON にもそのまま現れる。
    expect(Buffer.from(jwt.split('.')[1] ?? '', 'base64url').toString('utf8')).toContain(
      '"__proto__":{"polluted":true}',
    );
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });
});
