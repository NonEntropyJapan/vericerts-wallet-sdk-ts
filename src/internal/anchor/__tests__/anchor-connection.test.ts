/**
 * `createAnchorConnection`（#37）。実鍵・実 Wallet（`createWallet`）で、アンカーの Credential Offer の受領と
 * ログイン要求の宛先確認を確かめる。
 *
 * 検証観点:
 * - 正しい運営 VC（envelope クレーム付き）は受領できる。
 * - 発行者が `anchorDid` でない・`VeriCertsOperatorCredential` でない・`credentialSubject.id` が holder DID でない VC は失敗する。
 * - 受領の既定検査（署名・envelope）は緩めない: envelope クレーム欠落・`exp` 不一致は 3002、署名改竄は 3010。
 * - 応答先 / `client_id` の origin がアンカーと異なるログイン要求は失敗する。
 */

import { describe, expect, test } from 'bun:test';
import { preAuthorizedOfferURI } from '../../auth/oid4vci/facade/__tests__/facade-fixtures.js';
import {
  ANCHOR_DID,
  ANCHOR_PRIVATE_KEY,
  buildOperatorVc,
  OPERATOR_DCQL_QUERY,
  OPERATOR_VC_TYPE,
  OTHER_ANCHOR_DID,
  OTHER_ANCHOR_PRIVATE_KEY,
} from '../../auth/siop/__tests__/operator-vc.fixtures.js';
import { processSIOPv2Request } from '../../auth/siop/process.js';
import { createSdJwt } from '../../credential/index.js';
import { createPrivateKeySigner } from '../../credential/vc/signer.js';
import { ErrorCodes } from '../../errors.js';
import { createAnchorConnection } from '../connection.js';
import { anchorLoginRequest, setupAnchorWallet } from './anchor.fixtures.js';

const ANCHOR_ORIGIN = 'https://anchor.example.com';
const connection = createAnchorConnection({ anchorDid: ANCHOR_DID, anchorOrigin: ANCHOR_ORIGIN });
const offerUri = preAuthorizedOfferURI();

describe('createAnchorConnection: 作成時の検査', () => {
  test.each([
    ['anchorDid が DID 形式でない', { anchorDid: 'anchor', anchorOrigin: ANCHOR_ORIGIN }],
    ['anchorDid に query が付く', { anchorDid: `${ANCHOR_DID}?a=b`, anchorOrigin: ANCHOR_ORIGIN }],
    ['anchorDid に制御文字が付く', { anchorDid: `${ANCHOR_DID}\n`, anchorOrigin: ANCHOR_ORIGIN }],
    ['anchorDid に fragment が付く', { anchorDid: `${ANCHOR_DID}#k`, anchorOrigin: ANCHOR_ORIGIN }],
    ['anchorOrigin が http', { anchorDid: ANCHOR_DID, anchorOrigin: 'http://anchor.example.com' }],
    ['anchorOrigin にパスが付く', { anchorDid: ANCHOR_DID, anchorOrigin: `${ANCHOR_ORIGIN}/v1` }],
    ['anchorOrigin 末尾に / が付く', { anchorDid: ANCHOR_DID, anchorOrigin: `${ANCHOR_ORIGIN}/` }],
    [
      'anchorOrigin に userinfo が付く',
      { anchorDid: ANCHOR_DID, anchorOrigin: 'https://user@anchor.example.com' },
    ],
    ['anchorOrigin が URL でない', { anchorDid: ANCHOR_DID, anchorOrigin: 'anchor.example.com' }],
    ['anchorOrigin が無い', { anchorDid: ANCHOR_DID }],
  ])('%s は 10201 で失敗する', (_name, options) => {
    expect(() => createAnchorConnection(options as never)).toThrow(
      expect.objectContaining({ code: ErrorCodes.RP_IDENTIFIER_INVALID }),
    );
  });

  test('正しい設定では接続を作れる', () => {
    expect(
      createAnchorConnection({
        anchorDid: 'did:web:anchor.example.com',
        anchorOrigin: 'https://anchor.example.com:8443',
      }),
    ).toBeDefined();
  });
});

describe('receiveOperatorCredential: 運営 VC の受領', () => {
  test('正しい運営 VC（envelope クレーム付き）を受領できる', async () => {
    const { wallet, holderDid, stubFor } = await setupAnchorWallet();
    const received = await connection.receiveOperatorCredential(wallet, offerUri, {
      fetchImpl: stubFor(buildOperatorVc({ subjectDid: holderDid })).fetchImpl,
    });
    expect(received.format).toBe('jwt');
    expect(received.issuer).toBe(ANCHOR_DID);
    expect(received.type).toContain('VeriCertsOperatorCredential');
  });

  test('flat 形（vc で包まない VC 2.0 の JWT-VC）の運営 VC も受領できる', async () => {
    const { wallet, holderDid, stubFor } = await setupAnchorWallet();
    const received = await connection.receiveOperatorCredential(wallet, offerUri, {
      fetchImpl: stubFor(buildOperatorVc({ subjectDid: holderDid, flat: true })).fetchImpl,
    });
    expect(received.issuer).toBe(ANCHOR_DID);
    expect(received.type).toContain('VeriCertsOperatorCredential');
  });

  test('受領した運営 VC でログインできる（受領 → 宛先確認 → processSIOPv2Request の一連）', async () => {
    const { wallet, holderDid, loginSigner, stubFor } = await setupAnchorWallet();
    const received = await connection.receiveOperatorCredential(wallet, offerUri, {
      fetchImpl: stubFor(buildOperatorVc({ subjectDid: holderDid })).fetchImpl,
    });
    const request = anchorLoginRequest(ANCHOR_ORIGIN, OPERATOR_DCQL_QUERY);
    connection.assertAnchorLoginRequest(request);
    const response = await processSIOPv2Request(request, holderDid, loginSigner, {
      nowSeconds: Math.floor(Date.now() / 1000),
      credential: received.raw,
    });
    expect(response.vpToken).toBeDefined();
  });

  test('発行者が anchorDid でない VC は失敗する（3080 / issuer_not_anchor）', async () => {
    const { wallet, holderDid, stubFor } = await setupAnchorWallet();
    const vc = buildOperatorVc({
      subjectDid: holderDid,
      issuerDid: OTHER_ANCHOR_DID,
      signingKey: OTHER_ANCHOR_PRIVATE_KEY,
    });
    await expect(
      connection.receiveOperatorCredential(wallet, offerUri, { fetchImpl: stubFor(vc).fetchImpl }),
    ).rejects.toMatchObject({
      code: ErrorCodes.VC_REQUIREMENT_MISMATCH,
      context: { reason: 'issuer_not_anchor' },
    });
  });

  test('VeriCertsOperatorCredential でない VC は失敗する（3080 / type_not_operator_credential）', async () => {
    const { wallet, holderDid, stubFor } = await setupAnchorWallet();
    const vc = buildOperatorVc({
      subjectDid: holderDid,
      types: ['VerifiableCredential', 'SomethingElse'],
    });
    await expect(
      connection.receiveOperatorCredential(wallet, offerUri, { fetchImpl: stubFor(vc).fetchImpl }),
    ).rejects.toMatchObject({
      code: ErrorCodes.VC_REQUIREMENT_MISMATCH,
      context: { reason: 'type_not_operator_credential' },
    });
  });

  test('credentialSubject.id が holder DID でない VC は失敗する（3012）', async () => {
    const { wallet, stubFor } = await setupAnchorWallet();
    const vc = buildOperatorVc({ subjectDid: 'did:example:someone-else' });
    await expect(
      connection.receiveOperatorCredential(wallet, offerUri, { fetchImpl: stubFor(vc).fetchImpl }),
    ).rejects.toMatchObject({
      code: ErrorCodes.HOLDER_BIND_MISMATCH,
      context: { reason: 'subject_not_holder' },
    });
  });

  test('SD-JWT VC など jwt_vc_json でない VC は失敗する（3080 / format_not_jwt_vc_json）', async () => {
    const { wallet, stubFor } = await setupAnchorWallet();
    // アンカーの鍵で正しく署名した SD-JWT VC（署名・envelope は通り、形式だけが運営 VC ではない）。
    const sdJwt = createSdJwt(createPrivateKeySigner(ANCHOR_PRIVATE_KEY, 'ES256K'), {
      vct: OPERATOR_VC_TYPE,
      disclosureClaims: ['role'],
      claims: { role: 'operator' },
      issuer: ANCHOR_DID,
    });
    await expect(
      connection.receiveOperatorCredential(wallet, offerUri, {
        fetchImpl: stubFor(sdJwt).fetchImpl,
      }),
    ).rejects.toMatchObject({
      code: ErrorCodes.VC_REQUIREMENT_MISMATCH,
      context: { reason: 'format_not_jwt_vc_json' },
    });
  });

  test('アクティブペルソナが無いと失敗する（2005）', async () => {
    const { createWallet } = await import('../../../wallet/factory.js');
    const { MemoryStorage } = await import('../../../storage/storage.js');
    const wallet = await createWallet({ storage: new MemoryStorage() });
    await expect(connection.receiveOperatorCredential(wallet, offerUri)).rejects.toMatchObject({
      code: ErrorCodes.PERSONA_NOT_FOUND,
    });
  });

  test('opts が null だと TypeError ではなく 10201 で失敗する', async () => {
    const { wallet } = await setupAnchorWallet();
    await expect(
      connection.receiveOperatorCredential(wallet, offerUri, null as never),
    ).rejects.toMatchObject({ code: ErrorCodes.RP_IDENTIFIER_INVALID });
  });

  test('verifyReceived で既定の受領検査を置き換えさせない（10201）', async () => {
    const { wallet, holderDid, stubFor } = await setupAnchorWallet();
    await expect(
      connection.receiveOperatorCredential(wallet, offerUri, {
        fetchImpl: stubFor(buildOperatorVc({ subjectDid: holderDid })).fetchImpl,
        verifyReceived: () => {},
      } as never),
    ).rejects.toMatchObject({ code: ErrorCodes.RP_IDENTIFIER_INVALID });
  });
});

describe('receiveOperatorCredential: 既存の受領検査を緩めていない', () => {
  test.each([
    ['sub を欠く', { omit: ['sub'] as const }],
    ['exp を欠く（VC 本体に expirationDate がある）', { omit: ['exp'] as const }],
    ['jti を欠く（VC 本体に id がある）', { omit: ['jti'] as const }],
    ['exp が VC 本体の expirationDate と食い違う', { exp: Math.floor(Date.now() / 1000) + 3600 }],
  ])('envelope クレーム: %s は 3002（VC_SCHEMA_INVALID）で拒否する', async (_name, envelope) => {
    const { wallet, holderDid, stubFor } = await setupAnchorWallet();
    const vc = buildOperatorVc({ subjectDid: holderDid, envelope });
    await expect(
      connection.receiveOperatorCredential(wallet, offerUri, { fetchImpl: stubFor(vc).fetchImpl }),
    ).rejects.toMatchObject({ code: ErrorCodes.VC_SCHEMA_INVALID });
  });

  test.each([
    ['iss を欠く', { omit: ['iss'] as const }],
    ['nbf を欠く', { omit: ['nbf'] as const }],
  ])('envelope クレーム: %s は受領の解釈で 8020 として拒否する（受領できない）', async (_name, envelope) => {
    const { wallet, holderDid, stubFor } = await setupAnchorWallet();
    const vc = buildOperatorVc({ subjectDid: holderDid, envelope });
    await expect(
      connection.receiveOperatorCredential(wallet, offerUri, { fetchImpl: stubFor(vc).fetchImpl }),
    ).rejects.toMatchObject({ code: ErrorCodes.CREDENTIAL_REQUEST_FAILED });
  });

  test('署名を改竄した運営 VC は 3010 で拒否する', async () => {
    const { wallet, holderDid, stubFor } = await setupAnchorWallet();
    const { tamperIssuerSignature } = await import(
      '../../../wallet/__tests__/credential/receive-credential-fixtures.js'
    );
    const vc = tamperIssuerSignature(buildOperatorVc({ subjectDid: holderDid }));
    await expect(
      connection.receiveOperatorCredential(wallet, offerUri, { fetchImpl: stubFor(vc).fetchImpl }),
    ).rejects.toMatchObject({ code: ErrorCodes.SIG_INVALID });
  });
});

describe('assertAnchorLoginRequest: ログイン要求の宛先', () => {
  test('応答先と client_id の origin がアンカーと一致する要求は通る', () => {
    expect(() =>
      connection.assertAnchorLoginRequest(anchorLoginRequest(ANCHOR_ORIGIN)),
    ).not.toThrow();
  });

  test('siopv2:// の URI 形式でも同じ検査をする', () => {
    const request = anchorLoginRequest(ANCHOR_ORIGIN);
    const uri = `siopv2://?${new URLSearchParams(
      Object.entries(request).map(([key, value]) => [
        key,
        typeof value === 'string' ? value : JSON.stringify(value),
      ]),
    )}`;
    expect(() => connection.assertAnchorLoginRequest(uri)).not.toThrow();
    const other = uri.replace(/anchor\.example\.com/g, 'other.example.com');
    expect(() => connection.assertAnchorLoginRequest(other)).toThrow(
      expect.objectContaining({ code: ErrorCodes.SIOPV2_REQUEST_PARSE_FAILED }),
    );
  });

  test('応答先（redirect_uri）と client_id の origin がどちらも別だと失敗する', () => {
    expect(() =>
      connection.assertAnchorLoginRequest(anchorLoginRequest('https://other.example.com')),
    ).toThrow(
      expect.objectContaining({
        code: ErrorCodes.SIOPV2_REQUEST_PARSE_FAILED,
        context: { reason: 'anchor_redirect_uri_origin_mismatch' },
      }),
    );
  });

  test('同じホストでもポートが違えば別 origin として失敗する', () => {
    expect(() =>
      connection.assertAnchorLoginRequest(anchorLoginRequest('https://anchor.example.com:8443')),
    ).toThrow(expect.objectContaining({ code: ErrorCodes.SIOPV2_REQUEST_PARSE_FAILED }));
  });

  test('response_uri がアンカーと別 origin なら失敗する', () => {
    expect(() =>
      connection.assertAnchorLoginRequest({
        ...anchorLoginRequest(ANCHOR_ORIGIN),
        response_uri: 'https://evil.example.net/collect',
      }),
    ).toThrow(
      expect.objectContaining({
        code: ErrorCodes.SIOPV2_REQUEST_PARSE_FAILED,
        context: { reason: 'anchor_response_uri_origin_mismatch' },
      }),
    );
  });

  test.each([
    ['数値', 42],
    ['空白のみ', '   '],
    ['オブジェクト', { a: 1 }],
  ])('response_uri が %s だと検査を素通りさせず失敗する', (_name, responseUri) => {
    expect(() =>
      connection.assertAnchorLoginRequest({
        ...anchorLoginRequest(ANCHOR_ORIGIN),
        response_uri: responseUri,
      }),
    ).toThrow(
      expect.objectContaining({
        code: ErrorCodes.SIOPV2_REQUEST_PARSE_FAILED,
        context: { reason: 'anchor_response_uri_invalid' },
      }),
    );
  });

  test('client_id と redirect_uri が別 origin の要求は解析の段階で失敗する（既存の 4001）', () => {
    expect(() =>
      connection.assertAnchorLoginRequest({
        ...anchorLoginRequest(ANCHOR_ORIGIN),
        client_id: 'https://other.example.com/login',
      }),
    ).toThrow(expect.objectContaining({ code: ErrorCodes.SIOPV2_REQUEST_PARSE_FAILED }));
  });
});
