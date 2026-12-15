/**
 * `verificationTime`（検証時点）が VP の内包 VC（JWT-VC / SD-JWT VC）の発行者鍵の解決へ渡ることの検証。
 *
 * 信頼境界は VC 単体の検証（`wallet.verification-time.test.ts`）と同じ: 時点は呼び出し側が明示した値だけで、
 * 署名前の `iat` / `nbf` / `validFrom` は使わない。VP の holder（署名者）は時点指定の対象外で、常に現在時点で解決する。
 *
 * 発行者は did:ebsi。EBSI ノードは `fetchFn` のモックで、発行者 DID は `valid-at` 付きの要求にだけ署名鍵を載せた文書を
 * 返し（「今」は鍵を失効済みで返す）、holder DID は時点によらず署名鍵を載せた文書を返す。
 */

import { describe, expect, it } from 'bun:test';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { base64urlnopad } from '@scure/base';
import { withPollutedPrototypeAsync } from '../../../internal/__tests__/prototype-pollution.fixtures.js';
import { VC_V2_CONTEXT, type VerifiableCredential } from '../../../internal/credential/index.js';
import { ErrorCodes } from '../../../internal/errors.js';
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
import {
  assertPresentationInvalid,
  assertPresentationValid,
  issueCodes,
} from '../verification-result.fixtures.js';

const TEST_MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const API_URL = 'https://api-pilot.ebsi.example.org';
const ISSUER_DID = 'did:ebsi:zvHWX359A3CvfJnCYaAiAde';
const HOLDER_DID = 'did:ebsi:zcGvqgZTHCtkjgcTrdZ6asp';
/** 署名鍵が有効だった過去の時点（呼び出し側が明示する検証時刻）。 */
const VERIFICATION_TIME = '2026-03-01T00:00:00Z';
/** 署名前に読める（攻撃者制御の）過去時刻。 */
const CLAIMED_ISSUED_AT = '2020-01-01T00:00:00Z';
const CLAIMED_ISSUED_AT_SECONDS = Date.parse(CLAIMED_ISSUED_AT) / 1000;
/** 発行時刻（過去）の直後。VP の時刻クレームは常にこの時刻で評価する。 */
const NOW_SECONDS = CLAIMED_ISSUED_AT_SECONDS + 60;

interface Fixture {
  readonly wallet: Wallet;
  readonly keyID: string;
  readonly calls: RecordedCall[];
}

function documentFor(did: string, publicKeyJwk: Record<string, string>, withKey: boolean) {
  return {
    '@context': ['https://www.w3.org/ns/did/v1'],
    id: did,
    verificationMethod: withKey
      ? [{ id: `${did}#k`, type: 'JsonWebKey2020', controller: did, publicKeyJwk }]
      : [],
    assertionMethod: withKey ? [`${did}#k`] : [],
    authentication: withKey ? [`${did}#k`] : [],
  } as unknown as DIDDocument;
}

/** 発行者・holder がともに did:ebsi で、同じ鍵で署名できる Wallet を用意する。 */
async function setup(): Promise<Fixture> {
  const wallet = await createWallet({ storage: new MemoryStorage() });
  await wallet.importMnemonic(TEST_MNEMONIC);
  const keyPair = await wallet.deriveKey(ethereumPath(0, 0));
  const uncompressed = secp256k1.Point.fromBytes(keyPair.publicKey).toBytes(false);
  const publicKeyJwk = {
    kty: 'EC',
    crv: 'secp256k1',
    x: base64urlnopad.encode(uncompressed.slice(1, 33)),
    y: base64urlnopad.encode(uncompressed.slice(33, 65)),
  };
  const { fetchFn, calls } = recordingFetch((url) =>
    url.includes(HOLDER_DID)
      ? jsonReply(documentFor(HOLDER_DID, publicKeyJwk, true))
      : jsonReply(documentFor(ISSUER_DID, publicKeyJwk, url.includes('valid-at='))),
  );
  wallet.registerDIDMethod(new MethodEbsi({ apiUrl: API_URL, fetchFn }));
  return { wallet, keyID: keyPair.id, calls };
}

async function issueVc(wallet: Wallet, keyID: string): Promise<string> {
  const vc: VerifiableCredential = {
    '@context': [VC_V2_CONTEXT],
    type: ['VerifiableCredential'],
    issuer: ISSUER_DID,
    credentialSubject: { id: HOLDER_DID, name: 'Alice' },
    issuanceDate: CLAIMED_ISSUED_AT,
  };
  return wallet.issueCredential(vc, keyID, { nowSeconds: CLAIMED_ISSUED_AT_SECONDS });
}

async function issueSd(wallet: Wallet, keyID: string): Promise<string> {
  return wallet.issueSdJwt(keyID, {
    vct: 'urn:test:identity',
    issuer: ISSUER_DID,
    claims: { name: 'Alice' },
    disclosureClaims: ['name'],
    nowSeconds: CLAIMED_ISSUED_AT_SECONDS,
  });
}

async function issueVp(wallet: Wallet, keyID: string, entries: readonly string[]): Promise<string> {
  return wallet.issuePresentation(
    {
      '@context': [VC_V2_CONTEXT],
      type: ['VerifiablePresentation'],
      holder: HOLDER_DID,
      verifiableCredential: entries,
    },
    keyID,
    { nowSeconds: CLAIMED_ISSUED_AT_SECONDS },
  );
}

const baseOpts = { allowUnbound: true, nowSeconds: NOW_SECONDS } as const;

const encodedValidAt = '?valid-at=2026-03-01T00%3A00%3A00Z';
const issuerUrl = (suffix = ''): string =>
  `${API_URL}/v1/did-registry/identifiers/${ISSUER_DID}${suffix}`;
const holderUrl = `${API_URL}/v1/did-registry/identifiers/${HOLDER_DID}`;

describe('verificationTime: VP の内包 VC', () => {
  it('JWT-VC: 明示した verificationTime の時点で内包 VC の発行者鍵を解決し、holder は現在時点で解決する', async () => {
    const { wallet, keyID, calls } = await setup();
    const jwt = await issueVp(wallet, keyID, [await issueVc(wallet, keyID)]);

    const result = assertPresentationValid(
      await wallet.verifyPresentation(jwt, { ...baseOpts, verificationTime: VERIFICATION_TIME }),
    );

    expect(result.credentialResults).toHaveLength(1);
    expect(calls.map((call) => call.url).sort()).toEqual(
      [holderUrl, issuerUrl(encodedValidAt)].sort(),
    );
  });

  it('SD-JWT VC: 明示した verificationTime の時点で内包 VC の発行者鍵を解決する', async () => {
    const { wallet, keyID, calls } = await setup();
    const jwt = await issueVp(wallet, keyID, [await issueSd(wallet, keyID)]);

    assertPresentationValid(
      await wallet.verifyPresentation(jwt, { ...baseOpts, verificationTime: VERIFICATION_TIME }),
    );

    expect(calls.map((call) => call.url).sort()).toEqual(
      [holderUrl, issuerUrl(encodedValidAt)].sort(),
    );
  });

  it('JWT-VC と SD-JWT VC が同じ発行者でも、同じ時点の解決は 1 回にまとまる', async () => {
    const { wallet, keyID, calls } = await setup();
    const jwt = await issueVp(wallet, keyID, [
      await issueVc(wallet, keyID),
      await issueSd(wallet, keyID),
    ]);

    assertPresentationValid(
      await wallet.verifyPresentation(jwt, { ...baseOpts, verificationTime: VERIFICATION_TIME }),
    );

    expect(calls.filter((call) => call.url.includes(ISSUER_DID))).toHaveLength(1);
  });

  it('回帰: 未指定なら内包 VC の iat / nbf / validFrom から時点を導出せず、現在時点（valid-at なし）で解決する', async () => {
    const { wallet, keyID, calls } = await setup();
    const jwt = await issueVp(wallet, keyID, [await issueVc(wallet, keyID)]);

    const result = assertPresentationInvalid(await wallet.verifyPresentation(jwt, baseOpts));

    // 「今」の発行者文書は鍵が失効済みなので当該 VC は fail-closed（envelope は有効）。
    expect(result.presentationValid).toBe(true);
    expect(result.credentialResults[0]?.valid).toBe(false);
    expect(calls.map((call) => call.url).sort()).toEqual([holderUrl, issuerUrl()].sort());
  });

  it('holder の解決は verificationTime で変わらない（失効済みの holder 鍵を過去時点で解決させない）', async () => {
    const { wallet, keyID, calls } = await setup();
    const jwt = await issueVp(wallet, keyID, [await issueVc(wallet, keyID)]);

    await wallet.verifyPresentation(jwt, { ...baseOpts, verificationTime: VERIFICATION_TIME });

    expect(calls.filter((call) => call.url.includes(HOLDER_DID)).map((call) => call.url)).toEqual([
      holderUrl,
    ]);
  });

  it('verificationTime は VP の時刻クレームの評価時刻を変えない（VP の exp 超過は nowSeconds で拒否される）', async () => {
    const { wallet, keyID } = await setup();
    const jwt = await wallet.issuePresentation(
      {
        '@context': [VC_V2_CONTEXT],
        type: ['VerifiablePresentation'],
        holder: HOLDER_DID,
        verifiableCredential: [await issueVc(wallet, keyID)],
      },
      keyID,
      { nowSeconds: CLAIMED_ISSUED_AT_SECONDS, expiresInSeconds: 60 },
    );

    const result = await wallet.verifyPresentation(jwt, {
      allowUnbound: true,
      nowSeconds: CLAIMED_ISSUED_AT_SECONDS + 7200,
      verificationTime: CLAIMED_ISSUED_AT,
    });

    expect(result.valid).toBe(false);
    if (!result.valid) {
      expect(result.presentationValid).toBe(false);
      expect(issueCodes(result.errors)).toEqual([String(ErrorCodes.VC_EXPIRED)]);
    }
  });

  it.each([
    ['オフセットなし', '2026-03-01T00:00:00'],
    ['日付のみ', '2026-03-01'],
    ['解釈不能な文字列', 'yesterday'],
    ['空文字列', ''],
    ['文字列でない値', 1_772_323_200],
  ])('不正な verificationTime（%s）は holder の解決の前に 2001 invalid_verification_time で拒否する', async (_label, bad) => {
    const { wallet, keyID, calls } = await setup();
    const jwt = await issueVp(wallet, keyID, [await issueVc(wallet, keyID)]);

    const result = assertPresentationInvalid(
      await wallet.verifyPresentation(jwt, {
        ...baseOpts,
        verificationTime: bad as unknown as string,
      }),
    );

    expect(result.presentationValid).toBe(false);
    expect(issueCodes(result.errors)).toEqual([String(ErrorCodes.INVALID_DID)]);
    expect(result.errors[0]?.context?.reason).toBe('invalid_verification_time');
    expect(calls).toEqual([]);
  });

  it('envelope だけの検証（verifyPresentationEnvelopeStrict）も、不正な verificationTime を解決の前に 2001 で拒否する', async () => {
    const { wallet, keyID, calls } = await setup();
    const jwt = await issueVp(wallet, keyID, [await issueVc(wallet, keyID)]);

    await expect(
      wallet.verifyPresentationEnvelopeStrict(jwt, {
        ...baseOpts,
        verificationTime: 'not-a-time',
      }),
    ).rejects.toMatchObject({
      code: ErrorCodes.INVALID_DID,
      context: { reason: 'invalid_verification_time' },
    });
    expect(calls).toEqual([]);
  });

  it('Object.prototype の汚染で verificationTime を差し替えられない（own 限定で読む）', async () => {
    const { wallet, keyID, calls } = await setup();
    const jwt = await issueVp(wallet, keyID, [await issueVc(wallet, keyID)]);

    const result = await withPollutedPrototypeAsync({ verificationTime: VERIFICATION_TIME }, () =>
      wallet.verifyPresentation(jwt, baseOpts),
    );

    expect(result.valid).toBe(false);
    expect(calls.filter((call) => call.url.includes('valid-at='))).toEqual([]);
  });
});
