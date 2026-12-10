/**
 * `verificationTime`（検証時点）が JWT-VC / SD-JWT VC の検証経路から did:ebsi の `resolveAt` へ渡ることの検証。
 *
 * 信頼境界: 時点として使えるのは呼び出し側が明示した `verificationTime` だけである。署名検証前に読める
 * `iat` / `nbf` / `validFrom` は DID 解決の時刻に使わない（失効済みの鍵を失効前の時点で解決させて署名検証を通す
 * 「鍵失効の迂回」を防ぐ）。
 *
 * 発行者は did:ebsi。EBSI ノードは `fetchFn` のモックで、`valid-at` 付きの要求にだけ署名鍵を載せた文書を返し、
 * 「今」の文書は鍵を失効済み（`verificationMethod` 空）で返す。
 */

import { describe, expect, it } from 'bun:test';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { base64urlnopad } from '@scure/base';
import { withPollutedPrototypeAsync } from '../../../internal/__tests__/prototype-pollution.fixtures.js';
import type { NonceContext } from '../../../internal/auth/nonce/index.js';
import { createNonceStore } from '../../../internal/auth/nonce/index.js';
import type { VerifiableCredential } from '../../../internal/credential/index.js';
import {
  CNF,
  SESSION_SIGNER,
} from '../../../internal/credential/sdjwt/__tests__/key-binding.fixtures.js';
import { addKeyBinding } from '../../../internal/credential/sdjwt/verify.js';
import { decodeCompactJws } from '../../../internal/credential/vc/jws.js';
import { ErrorCodes, VericertsError } from '../../../internal/errors.js';
import {
  jsonReply,
  type RecordedCall,
  recordingFetch,
} from '../../../internal/identity/__tests__/network-method.fixtures.js';
import type { DIDDocument } from '../../../internal/identity/did.js';
import { MethodEbsi } from '../../../internal/identity/ebsi/method-ebsi.js';
import { ethereumPath } from '../../../internal/keymanager/hd.js';
import { MemoryStorage } from '../../../storage/storage.js';
import { createWallet } from '../../factory.js';
import type { Wallet } from '../../index.js';

const TEST_MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const API_URL = 'https://api-pilot.ebsi.example.org';
const EBSI_DID = 'did:ebsi:zvHWX359A3CvfJnCYaAiAde';
/** 署名鍵が有効だった過去の時点（呼び出し側が明示する検証時刻）。 */
const VERIFICATION_TIME = '2026-03-01T00:00:00Z';
/** payload の `validFrom` / `iat` / `nbf` に入る、署名前に読める（攻撃者制御の）過去時刻。 */
const CLAIMED_ISSUED_AT = '2020-01-01T00:00:00Z';
const CLAIMED_ISSUED_AT_SECONDS = Date.parse(CLAIMED_ISSUED_AT) / 1000;

/** `setup()` が返す、did:ebsi 発行者として署名できる Wallet と EBSI ノードの呼び出し記録。 */
interface Fixture {
  readonly wallet: Wallet;
  readonly keyID: string;
  readonly keyDid: string;
  readonly calls: RecordedCall[];
}

/**
 * did:ebsi の発行者として署名できる Wallet を用意する。
 * 署名鍵は `valid-at` 付きの解決でだけ文書に載り、「今」の解決では失効済み（鍵なし）になる。
 */
async function setup(): Promise<Fixture> {
  const wallet = await createWallet({ storage: new MemoryStorage() });
  await wallet.importMnemonic(TEST_MNEMONIC);
  const keyPair = await wallet.deriveKey(ethereumPath(0, 0));
  const keyDid = await wallet.createDID('key', { keyID: keyPair.id });
  // did:key 文書の鍵は Multikey 形式なので、署名鍵の公開鍵（33B 圧縮）から did:ebsi の文書に載せる JWK を作る。
  const uncompressed = secp256k1.Point.fromBytes(keyPair.publicKey).toBytes(false);
  const publicKeyJwk = {
    kty: 'EC',
    crv: 'secp256k1',
    x: base64urlnopad.encode(uncompressed.slice(1, 33)),
    y: base64urlnopad.encode(uncompressed.slice(33, 65)),
  };

  const withKey = {
    '@context': ['https://www.w3.org/ns/did/v1'],
    id: EBSI_DID,
    verificationMethod: [
      { id: `${EBSI_DID}#k`, type: 'JsonWebKey2020', controller: EBSI_DID, publicKeyJwk },
    ],
    assertionMethod: [`${EBSI_DID}#k`],
  } as unknown as DIDDocument;
  const revoked = { ...withKey, verificationMethod: [], assertionMethod: [] } as DIDDocument;

  const { fetchFn, calls } = recordingFetch((url) =>
    jsonReply(url.includes('valid-at=') ? withKey : revoked),
  );
  wallet.registerDIDMethod(new MethodEbsi({ apiUrl: API_URL, fetchFn }));
  return { wallet, keyID: keyPair.id, keyDid: keyDid.id, calls };
}

async function issueVc(wallet: Wallet, keyID: string) {
  const vc: VerifiableCredential = {
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    type: ['VerifiableCredential'],
    issuer: EBSI_DID,
    credentialSubject: { id: 'did:example:holder', name: 'Alice' },
    issuanceDate: CLAIMED_ISSUED_AT,
  };
  return wallet.issueCredential(vc, keyID, { nowSeconds: CLAIMED_ISSUED_AT_SECONDS });
}

async function issueSd(wallet: Wallet, keyID: string) {
  return wallet.issueSdJwt(keyID, {
    vct: 'urn:test:identity',
    issuer: EBSI_DID,
    claims: { name: 'Alice' },
    disclosureClaims: ['name'],
  });
}

/** 失敗した検証の VericertsError コード（成功時は null）。 */
async function errorOf(fn: () => Promise<unknown>): Promise<VericertsError | null> {
  try {
    await fn();
    return null;
  } catch (error) {
    if (error instanceof VericertsError) {
      return error;
    }
    throw error;
  }
}

const validAtUrls = (calls: readonly RecordedCall[]): string[] =>
  calls.map((call) => call.url).filter((url) => url.includes('valid-at='));

describe('verificationTime: JWT-VC（verifyCredentialStrict）', () => {
  it('明示した verificationTime の時点で did:ebsi を解決し、署名を検証できる（時刻クレームは nowSeconds で評価）', async () => {
    const { wallet, keyID, calls } = await setup();
    const jwt = await issueVc(wallet, keyID);

    const verified = await wallet.verifyCredentialStrict(jwt, {
      verificationTime: VERIFICATION_TIME,
      nowSeconds: CLAIMED_ISSUED_AT_SECONDS + 60,
    });

    expect(verified.payload.iss).toBe(EBSI_DID);
    expect(calls.map((call) => call.url)).toEqual([
      `${API_URL}/v1/did-registry/identifiers/${EBSI_DID}?valid-at=2026-03-01T00%3A00%3A00Z`,
    ]);
  });

  it('verificationTime を変えると別時点として取り直す（時刻別キャッシュキー）。オフセット付きも受理する', async () => {
    const { wallet, keyID, calls } = await setup();
    const jwt = await issueVc(wallet, keyID);
    const nowSeconds = CLAIMED_ISSUED_AT_SECONDS + 60;

    await wallet.verifyCredentialStrict(jwt, { verificationTime: VERIFICATION_TIME, nowSeconds });
    await wallet.verifyCredentialStrict(jwt, { verificationTime: VERIFICATION_TIME, nowSeconds });
    await wallet.verifyCredentialStrict(jwt, {
      verificationTime: '2026-03-01T09:00:00+09:00',
      nowSeconds,
    });

    expect(validAtUrls(calls)).toHaveLength(2);
  });

  it('回帰: 未指定なら payload の validFrom / iat / nbf から時点を導出せず、現在時点（valid-at なし）で解決する', async () => {
    const { wallet, keyID, calls } = await setup();
    const jwt = await issueVc(wallet, keyID);
    // 前提: 署名前に読める時刻クレームが過去時刻として載っている（これを時点に使えば解決できてしまう）。
    const { payload } = decodeCompactJws(jwt);
    expect(payload.iat).toBe(CLAIMED_ISSUED_AT_SECONDS);
    expect(payload.nbf).toBe(CLAIMED_ISSUED_AT_SECONDS);

    const error = await errorOf(() =>
      wallet.verifyCredentialStrict(jwt, { nowSeconds: CLAIMED_ISSUED_AT_SECONDS + 60 }),
    );

    // 「今」の文書は鍵が失効済みなので fail-closed。時点を導出していれば valid-at 付きで解決して通ってしまう。
    expect(error).toBeInstanceOf(VericertsError);
    expect(calls.map((call) => call.url)).toEqual([
      `${API_URL}/v1/did-registry/identifiers/${EBSI_DID}`,
    ]);
  });

  it('指定時刻と payload の時刻クレームが食い違っても検査しない（明示時刻を検証ポリシーの入力として扱う）', async () => {
    const { wallet, keyID, calls } = await setup();
    const jwt = await issueVc(wallet, keyID);

    await wallet.verifyCredentialStrict(jwt, {
      verificationTime: '2031-01-01T00:00:00Z',
      nowSeconds: CLAIMED_ISSUED_AT_SECONDS + 60,
    });

    expect(validAtUrls(calls)).toEqual([
      `${API_URL}/v1/did-registry/identifiers/${EBSI_DID}?valid-at=2031-01-01T00%3A00%3A00Z`,
    ]);
  });

  it('verificationTime は時刻クレームの評価時刻を変えない（exp 超過は nowSeconds で拒否される）', async () => {
    const { wallet, keyID } = await setup();
    const vc: VerifiableCredential = {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiableCredential'],
      issuer: EBSI_DID,
      credentialSubject: { id: 'did:example:holder' },
      issuanceDate: CLAIMED_ISSUED_AT,
      expirationDate: '2020-01-01T01:00:00Z',
    };
    const jwt = await wallet.issueCredential(vc, keyID, { nowSeconds: CLAIMED_ISSUED_AT_SECONDS });

    const error = await errorOf(() =>
      wallet.verifyCredentialStrict(jwt, {
        verificationTime: CLAIMED_ISSUED_AT,
        nowSeconds: CLAIMED_ISSUED_AT_SECONDS + 7200,
      }),
    );

    expect(error?.code).toBe(ErrorCodes.VC_EXPIRED);
  });

  it.each([
    ['オフセットなし', '2026-03-01T00:00:00'],
    ['日付のみ', '2026-03-01'],
    ['解釈不能な文字列', 'yesterday'],
    ['空文字列', ''],
    ['文字列でない値', 1_772_323_200],
  ])('不正な verificationTime（%s）は解決の前に 2001 invalid_verification_time で拒否する', async (_label, bad) => {
    const { wallet, keyID, calls } = await setup();
    const jwt = await issueVc(wallet, keyID);

    const error = await errorOf(() =>
      wallet.verifyCredentialStrict(jwt, { verificationTime: bad as unknown as string }),
    );

    expect(error?.code).toBe(ErrorCodes.INVALID_DID);
    expect(error?.context?.reason).toBe('invalid_verification_time');
    expect(calls).toEqual([]);
  });

  it('did:ebsi 以外の発行者でも、不正な verificationTime は無言に無視せず 2001 で拒否する', async () => {
    const { wallet, keyID, keyDid, calls } = await setup();
    const jwt = await wallet.issueCredential(
      {
        '@context': ['https://www.w3.org/ns/credentials/v2'],
        type: ['VerifiableCredential'],
        issuer: keyDid,
        credentialSubject: { id: keyDid },
        issuanceDate: CLAIMED_ISSUED_AT,
      },
      keyID,
    );

    const error = await errorOf(() =>
      wallet.verifyCredentialStrict(jwt, { verificationTime: 'not-a-time' }),
    );

    expect(error?.context?.reason).toBe('invalid_verification_time');
    expect(calls).toEqual([]);
  });

  it('did:ebsi 以外（did:key）は resolveAt を持たないため、有効な verificationTime を渡しても従来どおり検証できる', async () => {
    const { wallet, keyID, keyDid } = await setup();
    const jwt = await wallet.issueCredential(
      {
        '@context': ['https://www.w3.org/ns/credentials/v2'],
        type: ['VerifiableCredential'],
        issuer: keyDid,
        credentialSubject: { id: keyDid },
        issuanceDate: CLAIMED_ISSUED_AT,
      },
      keyID,
    );

    const verified = await wallet.verifyCredentialStrict(jwt, {
      verificationTime: VERIFICATION_TIME,
    });

    expect(verified.payload.iss).toBe(keyDid);
  });

  it('取得失敗は 2003 のまま（時点解決でも新規エラーコードを足さない）', async () => {
    const { wallet, keyID } = await setup();
    const jwt = await issueVc(wallet, keyID);
    const failing = await createWallet({ storage: new MemoryStorage() });
    const { fetchFn } = recordingFetch(() => ({ status: 503, body: '' }));
    failing.registerDIDMethod(new MethodEbsi({ apiUrl: API_URL, fetchFn }));

    const error = await errorOf(() =>
      failing.verifyCredentialStrict(jwt, { verificationTime: VERIFICATION_TIME }),
    );

    expect(error?.code).toBe(ErrorCodes.DID_NOT_FOUND);
  });

  it('Object.prototype の汚染で verificationTime を差し替えられない（own 限定で読む）', async () => {
    const { wallet, keyID, calls } = await setup();
    const jwt = await issueVc(wallet, keyID);

    const error = await withPollutedPrototypeAsync({ verificationTime: VERIFICATION_TIME }, () =>
      errorOf(() => wallet.verifyCredentialStrict(jwt, { nowSeconds: CLAIMED_ISSUED_AT_SECONDS })),
    );

    expect(error).toBeInstanceOf(VericertsError);
    expect(validAtUrls(calls)).toEqual([]);
  });

  it('Object.prototype に resolveAt を汚染しても did:key が「時点解決に対応」に化けない', async () => {
    const { wallet, keyID, keyDid } = await setup();
    const jwt = await wallet.issueCredential(
      {
        '@context': ['https://www.w3.org/ns/credentials/v2'],
        type: ['VerifiableCredential'],
        issuer: keyDid,
        credentialSubject: { id: keyDid },
        issuanceDate: CLAIMED_ISSUED_AT,
      },
      keyID,
    );
    const hijacked: string[] = [];

    const verified = await withPollutedPrototypeAsync(
      {
        resolveAt: async (did: string) => {
          hijacked.push(did);
          throw new Error('汚染された resolveAt は呼ばれてはならない');
        },
      },
      () => wallet.verifyCredentialStrict(jwt, { verificationTime: VERIFICATION_TIME }),
    );

    expect(verified.payload.iss).toBe(keyDid);
    expect(hijacked).toEqual([]);
  });
});

describe('verificationTime: SD-JWT VC（verifySdJwt）', () => {
  it('明示した verificationTime の時点で did:ebsi を解決し、署名を検証できる', async () => {
    const { wallet, keyID, calls } = await setup();
    const sdJwt = await issueSd(wallet, keyID);

    const verified = await wallet.verifySdJwt(sdJwt, { verificationTime: VERIFICATION_TIME });

    expect(verified.claims.name).toBe('Alice');
    expect(calls.map((call) => call.url)).toEqual([
      `${API_URL}/v1/did-registry/identifiers/${EBSI_DID}?valid-at=2026-03-01T00%3A00%3A00Z`,
    ]);
  });

  it('回帰: 未指定なら payload の iat / nbf から時点を導出せず、現在時点（valid-at なし）で解決する', async () => {
    const { wallet, keyID, calls } = await setup();
    const sdJwt = await issueSd(wallet, keyID);

    const error = await errorOf(() => wallet.verifySdJwt(sdJwt));

    expect(error).toBeInstanceOf(VericertsError);
    expect(calls.map((call) => call.url)).toEqual([
      `${API_URL}/v1/did-registry/identifiers/${EBSI_DID}`,
    ]);
  });

  it('不正な verificationTime は解決の前に 2001 invalid_verification_time で拒否する', async () => {
    const { wallet, keyID, calls } = await setup();
    const sdJwt = await issueSd(wallet, keyID);

    const error = await errorOf(() =>
      wallet.verifySdJwt(sdJwt, { verificationTime: '2026-03-01T00:00:00' }),
    );

    expect(error?.code).toBe(ErrorCodes.INVALID_DID);
    expect(error?.context?.reason).toBe('invalid_verification_time');
    expect(calls).toEqual([]);
  });

  it('Object.prototype の汚染で verificationTime を差し替えられない', async () => {
    const { wallet, keyID, calls } = await setup();
    const sdJwt = await issueSd(wallet, keyID);

    const error = await withPollutedPrototypeAsync({ verificationTime: VERIFICATION_TIME }, () =>
      errorOf(() => wallet.verifySdJwt(sdJwt)),
    );

    expect(error).toBeInstanceOf(VericertsError);
    expect(validAtUrls(calls)).toEqual([]);
  });
});

describe('verificationTime: SD-JWT VC と replay 検知（nonceStore + nonceContext）の併用', () => {
  const NONCE = 'AQIDBAUGBwgJCgsMDQ4PEA';
  const CLIENT = 'https://verifier.example/client';
  const CTX: NonceContext = { flow: 'oid4vp', clientId: CLIENT };

  it('verificationTime で did:ebsi を時点解決しつつ、replay 検知は従来どおり働く（1 回目は成功・2 回目は 4010）', async () => {
    const { wallet, keyID, calls } = await setup();
    const nowSeconds = Math.floor(Date.now() / 1000);
    const issued = await wallet.issueSdJwt(keyID, {
      vct: 'urn:test:identity',
      issuer: EBSI_DID,
      cnf: CNF,
      claims: { name: 'Alice' },
      disclosureClaims: ['name'],
    });
    const presented = addKeyBinding(issued, SESSION_SIGNER, {
      nonce: NONCE,
      audience: CLIENT,
      iatSeconds: nowSeconds,
    });
    const store = createNonceStore({ backend: 'memory' });
    const opts = {
      verificationTime: VERIFICATION_TIME,
      nonce: NONCE,
      nonceStore: store,
      nonceContext: CTX,
      nowSeconds,
    };

    const verified = await wallet.verifySdJwt(presented, opts);
    const replay = await errorOf(() => wallet.verifySdJwt(presented, opts));

    expect(verified.claims.name).toBe('Alice');
    expect(replay?.code).toBe(ErrorCodes.REPLAY_DETECTED);
    // 2 回とも、解決は指定時点（valid-at 付き）で、現在時点の取得は 1 度も起きない。
    expect(validAtUrls(calls)).toHaveLength(calls.length);
  });
});
