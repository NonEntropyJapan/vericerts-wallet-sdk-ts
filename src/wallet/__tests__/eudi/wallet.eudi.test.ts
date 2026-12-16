/**
 * Wallet ファサードの EUDI PID / (Q)EAA API統合テスト。
 *
 * `createWallet` 経由（実 storage / 実鍵 / アクティブペルソナ）で、`receivePID` / `presentPID` /
 * `receiveEAA` / `presentEAA` が内部プリミティブへ正しく委譲され、セッション内の受領済み
 * Credential を介して受領 → 提示がつながることを検証する。
 * - receivePID が PID を保持し、続く presentPID がその PID を提示する（保持の疎通）。
 * - presentPID は `opts.credential` を保持済み PID より優先する。
 * - 保持済み PID も `opts.credential` も無い presentPID → PRESENTATION_SUBMIT_FAILED(8035)。
 * - 既定（Catalogue 未設定）の receiveEAA → EAA_CATALOGUE_NOT_FOUND(10003)。
 * - Catalogue 設定時の receiveEAA は成功し、presentEAA が vct で見つけて提示する。
 * - `walletAttestation: true` で現行 WUA 未保持 → WUA_FETCH_FAILED(10101)。
 * - 提示は常に WUA 必須: 未保持 10101 / 期限切れ 10103 は要求の取得・送信より前に、署名鍵と `cnf.jwk` の
 *   不一致 10104 は KB-JWT の署名・送信より前に拒否する。有効な WUA があれば `wallet_attestation` を添付する。
 * - アクティブペルソナ未設定の receivePID → PERSONA_NOT_FOUND(2005)。
 *
 * ネットワークは `eudiFetchImpl` の注入のみで再現し、グローバル `fetch` は差し替えない。
 */

import { describe, expect, it, setSystemTime } from 'bun:test';
import { base64urlnopad } from '@scure/base';
import { VericertsError } from '../../../internal/errors.js';
import type { PIDClaims, PIDCredential } from '../../../internal/eudi/pid/index.js';
import { createRecordCatalogueSource, PID_VCT } from '../../../internal/eudi/pid/index.js';
import { toP256Jwk } from '../../../internal/eudi/wua/__tests__/wua-fixtures.js';
import { MemoryStorage } from '../../../storage/storage.js';
import { createWallet } from '../../factory.js';
import { failureOf } from '../failure.fixtures.js';
import {
  buildSdJwtVc,
  CATALOGUE_ENTRY,
  CREDENTIAL_URL,
  createStub,
  EAA_CLAIMS,
  EAA_VCT,
  ISSUER,
  METADATA_URL,
  NONCE_URL,
  offerURI,
  RESPONSE_URI,
  requestURI,
  setupWallet,
  submittedVpToken,
  TOKEN_URL,
  VALID_PID_CLAIMS,
  VERIFIER_CLIENT_ID,
} from './eudi-fixtures.js';
import { nowSeconds, setupWalletWithWua } from './wua-fixtures.js';

/** 投げられた VericertsError のコードを取り出す（投げなければ失敗させる）。 */
async function codeOf(run: () => Promise<unknown>): Promise<string> {
  try {
    await run();
  } catch (e) {
    expect(e).toBeInstanceOf(VericertsError);
    return (e as VericertsError).code;
  }
  throw new Error('should throw');
}

describe('Wallet EUDI receivePID / presentPID', () => {
  it('receivePID は PID を受領して保持し、presentPID がその PID を提示する', async () => {
    const sdJwt = buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS);
    const stub = createStub(sdJwt);
    const wallet = await setupWalletWithWua({ eudiFetchImpl: stub.fetchImpl });

    const pid = await wallet.receivePID(offerURI());
    expect(pid.vct).toBe(PID_VCT);
    expect(pid.raw).toBe(sdJwt);
    expect(pid.claims.family_name).toBe('Bianchi');
    // Issuer Metadata → AS Metadata（Token Endpoint の解決。ここでは 404 で Issuer の token_endpoint へ
    // フォールバック）→ Token → Nonce Endpoint→ Credential の順に通信する。
    expect(stub.calls.map((call) => call.url)).toEqual([
      METADATA_URL,
      `${ISSUER}/.well-known/oauth-authorization-server`,
      TOKEN_URL,
      NONCE_URL,
      CREDENTIAL_URL,
    ]);

    const vp = await wallet.presentPID(requestURI(), ['family_name', 'given_name']);
    // holder は署名鍵の kid（did:key#fragment）から導出した DID。
    expect(vp.holder.startsWith('did:key:')).toBe(true);
    expect(vp.holder.includes('#')).toBe(false);
    // 提示は保持済み PID の SD-JWT を土台にする（Issuer 署名部が一致する）。
    const submitted = stub.calls.find((call) => call.url === RESPONSE_URI);
    const vpToken = submittedVpToken(submitted);
    expect(vpToken.startsWith(sdJwt.split('~')[0] ?? '')).toBe(true);
    // 開示したのは 2 属性 + KB-JWT（`<issuerJwt>~<d1>~<d2>~<kbJwt>`）。
    expect(vpToken.split('~')).toHaveLength(4);
  });

  it('presentPID は opts.credential を保持済み PID より優先する', async () => {
    const stored = buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS);
    const stub = createStub(stored);
    const wallet = await setupWalletWithWua({ eudiFetchImpl: stub.fetchImpl });
    await wallet.receivePID(offerURI());

    const otherClaims = { ...VALID_PID_CLAIMS, family_name: 'Rossi' };
    const otherRaw = buildSdJwtVc(PID_VCT, otherClaims);
    const explicit: PIDCredential = {
      vct: PID_VCT,
      claims: otherClaims as PIDClaims,
      raw: otherRaw,
    };
    await wallet.presentPID(requestURI(), ['family_name'], { credential: explicit });

    const submitted = stub.calls.find((call) => call.url === RESPONSE_URI);
    const vpToken = submittedVpToken(submitted);
    expect(vpToken.startsWith(otherRaw.split('~')[0] ?? '')).toBe(true);
    expect(vpToken.startsWith(stored.split('~')[0] ?? '')).toBe(false);
  });

  it('保持済み PID も opts.credential も無い presentPID は PRESENTATION_SUBMIT_FAILED(8035)', async () => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
    const wallet = await setupWallet({ eudiFetchImpl: stub.fetchImpl });

    expect(await codeOf(() => wallet.presentPID(requestURI(), ['family_name']))).toBe('8035');
    // 提示対象が決まらないので通信は一切発生しない。
    expect(stub.calls).toHaveLength(0);
  });

  it('アクティブペルソナ未設定の receivePID は PERSONA_NOT_FOUND(2005)', async () => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
    const wallet = await createWallet({
      storage: new MemoryStorage(),
      eudiFetchImpl: stub.fetchImpl,
    });
    await wallet.importMnemonic(
      'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
    );

    expect(await codeOf(() => wallet.receivePID(offerURI()))).toBe('2005');
    expect(stub.calls).toHaveLength(0);
  });
});

describe('Wallet EUDI receiveEAA / presentEAA', () => {
  it('Catalogue 未設定（既定の空 Catalogue）の receiveEAA は EAA_CATALOGUE_NOT_FOUND(10003)', async () => {
    const stub = createStub(buildSdJwtVc(EAA_VCT, EAA_CLAIMS));
    const wallet = await setupWallet({ eudiFetchImpl: stub.fetchImpl });

    expect(await codeOf(() => wallet.receiveEAA(offerURI(EAA_VCT)))).toBe('10003');
  });

  it('Catalogue 設定時の receiveEAA は成功し、presentEAA が vct で見つけて提示する', async () => {
    const sdJwt = buildSdJwtVc(EAA_VCT, EAA_CLAIMS);
    const stub = createStub(sdJwt);
    const wallet = await setupWalletWithWua({
      eudiFetchImpl: stub.fetchImpl,
      eudiCatalogue: createRecordCatalogueSource({ [EAA_VCT]: CATALOGUE_ENTRY }),
    });

    const eaa = await wallet.receiveEAA(offerURI(EAA_VCT));
    expect(eaa.vct).toBe(EAA_VCT);
    expect(eaa.claims.degree).toBe('Laurea Magistrale');

    const vp = await wallet.presentEAA(requestURI(), EAA_VCT);
    expect(vp.verifiableCredential).toHaveLength(1);
    const submitted = stub.calls.find((call) => call.url === RESPONSE_URI);
    expect(submittedVpToken(submitted).startsWith(sdJwt.split('~')[0] ?? '')).toBe(true);
  });

  it('保持していない vct の presentEAA は PRESENTATION_SUBMIT_FAILED(8035)', async () => {
    const stub = createStub(buildSdJwtVc(EAA_VCT, EAA_CLAIMS));
    const wallet = await setupWalletWithWua({
      eudiFetchImpl: stub.fetchImpl,
      eudiCatalogue: createRecordCatalogueSource({ [EAA_VCT]: CATALOGUE_ENTRY }),
    });
    await wallet.receiveEAA(offerURI(EAA_VCT));

    expect(await codeOf(() => wallet.presentEAA(requestURI(), 'urn:eudi:eaa:other:1'))).toBe(
      '8035',
    );
  });
});

/** (Q)EAA を受領できる Catalogue（提示の WUA 必須を確かめるテストで使う）。 */
const EAA_CATALOGUE = createRecordCatalogueSource({ [EAA_VCT]: CATALOGUE_ENTRY });

describe('Wallet EUDI 提示の WUA 必須（fail-closed）', () => {
  it('WUA 未保持（Wallet Provider 未設定を含む）の presentPID は 10101 で、要求の取得も送信もしない', async () => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
    const wallet = await setupWallet({ eudiFetchImpl: stub.fetchImpl });
    await wallet.receivePID(offerURI());
    const before = stub.calls.length;

    const failure = await failureOf(() => wallet.presentPID(requestURI(), ['family_name']));

    expect(failure.code).toBe('10101');
    expect(failure.reason).toBe('wallet_attestation_unavailable');
    expect(stub.calls).toHaveLength(before);
  });

  it('WUA 未保持の presentEAA も 10101 で、何も送らない', async () => {
    const stub = createStub(buildSdJwtVc(EAA_VCT, EAA_CLAIMS));
    const wallet = await setupWallet({
      eudiFetchImpl: stub.fetchImpl,
      eudiCatalogue: EAA_CATALOGUE,
    });
    await wallet.receiveEAA(offerURI(EAA_VCT));
    const before = stub.calls.length;

    expect(await codeOf(() => wallet.presentEAA(requestURI(), EAA_VCT))).toBe('10101');
    expect(stub.calls).toHaveLength(before);
  });

  it('期限切れの WUA は 10103 で、要求の取得も送信もしない', async () => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
    const wallet = await setupWalletWithWua({ eudiFetchImpl: stub.fetchImpl });
    await wallet.receivePID(offerURI());
    const before = stub.calls.length;
    setSystemTime(new Date((nowSeconds() + 7_200) * 1000));
    try {
      const failure = await failureOf(() => wallet.presentPID(requestURI(), ['family_name']));
      expect(failure.code).toBe('10103');
      expect(failure.reason).toBe('wallet_attestation_expired');
    } finally {
      setSystemTime();
    }
    expect(stub.calls).toHaveLength(before);
  });

  it('cnf.jwk が署名鍵（アクティブペルソナ）と不一致の WUA は 10104 で、送信しない', async () => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
    const now = nowSeconds();
    const wallet = await setupWalletWithWua(
      { eudiFetchImpl: stub.fetchImpl },
      { iat: now - 60, exp: now + 3_600, cnfJwk: toP256Jwk(new Uint8Array(32).fill(5)) },
    );
    await wallet.receivePID(offerURI());

    const failure = await failureOf(() => wallet.presentPID(requestURI(), ['family_name']));

    expect(failure.code).toBe('10104');
    expect(stub.calls.filter((call) => call.url === RESPONSE_URI)).toHaveLength(0);
  });

  it('WUA の取得後にアクティブペルソナを切り替えると、提示は 10104 で拒否される（再取得はしない）', async () => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
    const wallet = await setupWalletWithWua({ eudiFetchImpl: stub.fetchImpl });
    const pid = await wallet.receivePID(offerURI());
    await wallet.presentPID(requestURI(), ['family_name'], { credential: pid });
    const before = stub.calls.length;

    // WUA は最初のペルソナの鍵にバインドされている。別ペルソナへ切り替えて提示する。
    const other = await wallet.createPersona({ index: 1 });
    await wallet.setActivePersona(other.id);
    const failure = await failureOf(() => wallet.presentPID(requestURI(), ['family_name']));

    expect(failure.code).toBe('10104');
    expect(stub.calls).toHaveLength(before);
  });

  it('有効な WUA があれば wallet_attestation（WUA と Verifier 向けの WUA-PoP）を自動で添付する', async () => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
    const wallet = await setupWalletWithWua({ eudiFetchImpl: stub.fetchImpl });
    await wallet.receivePID(offerURI());

    await wallet.presentPID(requestURI(), ['family_name']);

    const submitted = stub.calls.find((call) => call.url === RESPONSE_URI);
    const params = new URLSearchParams(submitted?.body ?? '');
    const [wua, pop] = (params.get('wallet_attestation') ?? '').split('~');
    expect(wua).toBe(wallet.getWalletAttestation()?.jwt as string);
    const claims = JSON.parse(
      new TextDecoder().decode(base64urlnopad.decode((pop as string).split('.')[1] as string)),
    ) as Record<string, unknown>;
    expect(claims.aud).toBe(VERIFIER_CLIENT_ID);
    expect(claims.nonce).toBe('n-0S6_WzA2Mj-0123456789');
    // presentation_submission の既定（DCQL なし → PEx）の有無は従来どおり。付け足した項目は wallet_attestation だけ。
    expect([...params.keys()].filter((key) => key !== 'presentation_submission').sort()).toEqual([
      'state',
      'vp_token',
      'wallet_attestation',
    ]);
  });
});

describe('Wallet EUDI Wallet Attestation 添付', () => {
  it('現行 WUA を保持しない walletAttestation: true は WUA_FETCH_FAILED(10101)', async () => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
    const wallet = await setupWallet({ eudiFetchImpl: stub.fetchImpl });

    expect(await codeOf(() => wallet.receivePID(offerURI(), { walletAttestation: true }))).toBe(
      '10101',
    );
    // WUA 不在は通信前に判定する（access_token を取りに行かない）。
    expect(stub.calls).toHaveLength(0);
  });

  it('walletAttestation を省略した受領は client_assertion を送らない', async () => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
    const wallet = await setupWallet({ eudiFetchImpl: stub.fetchImpl });

    await wallet.receivePID(offerURI());
    const tokenCall = stub.calls.find((call) => call.url === TOKEN_URL);
    const params = new URLSearchParams(tokenCall?.body ?? '');
    expect(params.has('client_assertion')).toBe(false);
  });
});
