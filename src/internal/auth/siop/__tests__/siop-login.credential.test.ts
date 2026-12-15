/**
 * anchor ログインの要求が `dcql_query` で運営 VC を求めたとき、VC を Enveloped VC で載せた `vp+jwt` を返す（#38）。
 *
 * 検証観点:
 * - 合致する VC を渡すと、`typ=vp+jwt` の `verifiableCredential` に Enveloped VC（`id = data:application/vc+jwt,<jwt>`）が載る。
 *   JWT の `vp` / `vc` クレームは無く、`holder` / `aud` / `nonce` は id_token と束縛される。
 * - `dcql_query` があるのに VC が無い・合致しない・読めないときは `3080` で失敗し、VC なしの VP を返さず、何にも署名しない。
 * - `dcql_query` が無い要求は従来どおり（VC を渡されても載せない）。
 */

import { describe, expect, test } from 'bun:test';
import { base64url } from '@scure/base';
import { issueVpJwtAsync } from '../../../credential/presentation/issue-vp-jwt.js';
import { createPrivateKeySigner } from '../../../credential/vc/signer.js';
import { ErrorCodes } from '../../../errors.js';
import { makeCertificate } from '../../../trust/etsi-tsl/__tests__/fixtures.js';
import { parseSIOPv2Request } from '../parse.js';
import { processSIOPv2Request } from '../process.js';
import { buildOperatorVc, OPERATOR_DCQL_QUERY, OPERATOR_VC_TYPE } from './operator-vc.fixtures.js';
import {
  anchorRequest,
  CLIENT_ID,
  decodeJwt,
  HOLDER_DID,
  KID,
  NOW,
} from './siop-login.fixtures.js';

const privateKey = new Uint8Array(32).fill(11);
const signer = { ...createPrivateKeySigner(privateKey, 'ES256'), kid: KID };

/** `sign` の呼び出し回数を数える署名鍵（「合わないなら何にも署名しない」を確かめる）。 */
function countingSigner() {
  const calls = { sign: 0 };
  return {
    calls,
    signer: {
      ...signer,
      sign: (input: Uint8Array) => {
        calls.sign += 1;
        return signer.sign(input);
      },
    },
  };
}

const operatorVc = buildOperatorVc({ subjectDid: HOLDER_DID });
const loginWithDcql = (overrides: Record<string, unknown> = {}) =>
  anchorRequest({ dcql_query: OPERATOR_DCQL_QUERY, ...overrides });

describe('anchor ログイン: dcql_query に合致する VC を Enveloped VC で載せる', () => {
  test('typ=vp+jwt の verifiableCredential に Enveloped VC が載り、vp / vc クレームは無い', async () => {
    const response = await processSIOPv2Request(loginWithDcql(), HOLDER_DID, signer, {
      nowSeconds: NOW,
      credential: operatorVc,
    });
    if (response.vpToken === undefined) throw new Error('vp_token が返っていない');

    const vpToken = decodeJwt(response.vpToken);
    expect(vpToken.header).toEqual({ alg: 'ES256', kid: KID, typ: 'vp+jwt' });
    expect(vpToken.payload['@context']).toEqual(['https://www.w3.org/ns/credentials/v2']);
    expect(vpToken.payload.type).toEqual(['VerifiablePresentation']);
    // vc-jose-cose §3.1.1: JWT の vp / vc クレームを持たない（anchor は拒否する）。
    expect('vp' in vpToken.payload).toBe(false);
    expect('vc' in vpToken.payload).toBe(false);
    // VC は再署名・再エンコードせず、渡した JWT がそのまま Enveloped VC の id に入る。
    expect(vpToken.payload.verifiableCredential).toEqual([
      {
        '@context': ['https://www.w3.org/ns/credentials/v2'],
        type: ['EnvelopedVerifiableCredential'],
        id: `data:application/vc+jwt,${operatorVc}`,
      },
    ]);
  });

  test('flat 形（vc で包まない VC 2.0 の JWT-VC）の運営 VC でも合致し、そのまま載る', async () => {
    const flatVc = buildOperatorVc({ subjectDid: HOLDER_DID, flat: true });
    const response = await processSIOPv2Request(loginWithDcql(), HOLDER_DID, signer, {
      nowSeconds: NOW,
      credential: flatVc,
    });
    if (response.vpToken === undefined) throw new Error('vp_token が返っていない');
    const [envelope] = decodeJwt(response.vpToken).payload.verifiableCredential as { id: string }[];
    expect(envelope?.id).toBe(`data:application/vc+jwt,${flatVc}`);
  });

  test('holder / aud / nonce が id_token と束縛される', async () => {
    const response = await processSIOPv2Request(loginWithDcql(), HOLDER_DID, signer, {
      nowSeconds: NOW,
      credential: operatorVc,
    });
    if (response.vpToken === undefined) throw new Error('vp_token が返っていない');

    const idToken = decodeJwt(response.idToken);
    const vpToken = decodeJwt(response.vpToken);
    expect(vpToken.payload.holder).toBe(HOLDER_DID);
    expect(vpToken.payload.holder).toBe(idToken.payload.sub);
    expect(vpToken.payload.aud).toBe(CLIENT_ID);
    expect(vpToken.payload.aud).toBe(idToken.payload.aud);
    expect(vpToken.payload.nonce).toBe('nonce-AbCdEf0123456789');
    expect(vpToken.payload.nonce).toBe(idToken.payload.nonce);
    expect(response.state).toBe('state-0123456789AbCdEf');
  });

  test('dcql_query は JSON 文字列（siopv2:// の URI 形式のクエリ）でも解釈される', async () => {
    const params = new URLSearchParams({
      scope: 'openid',
      response_type: 'vp_token id_token',
      response_mode: 'direct_post',
      client_id: CLIENT_ID,
      redirect_uri: CLIENT_ID,
      nonce: 'nonce-AbCdEf0123456789',
      state: 'state-0123456789AbCdEf',
      client_metadata: JSON.stringify(anchorRequest().client_metadata),
      dcql_query: JSON.stringify(OPERATOR_DCQL_QUERY),
    });
    const response = await processSIOPv2Request(`siopv2://?${params}`, HOLDER_DID, signer, {
      nowSeconds: NOW,
      credential: operatorVc,
    });
    if (response.vpToken === undefined) throw new Error('vp_token が返っていない');
    const credentials = decodeJwt(response.vpToken).payload.verifiableCredential;
    expect(credentials).toHaveLength(1);
  });

  test('parseSIOPv2Request は dcql_query を本文として保持する（載っているかのフラグだけではない）', () => {
    const request = parseSIOPv2Request(loginWithDcql());
    expect(request.dcqlQuery).toEqual(OPERATOR_DCQL_QUERY);
    expect(request.requestsCredentials).toBeUndefined();
  });
});

describe('anchor ログイン: dcql_query があるのに合致する VC が無いときは 3080 で失敗する', () => {
  test.each([
    ['VC を渡さない', undefined],
    [
      '型が違う VC（VeriCertsOperatorCredential でない）',
      buildOperatorVc({ subjectDid: HOLDER_DID, types: ['VerifiableCredential', 'Other'] }),
    ],
    ['JWT として読めない文字列', 'not-a-jwt'],
  ])('%s', async (_name, credential) => {
    const counted = countingSigner();
    await expect(
      processSIOPv2Request(loginWithDcql(), HOLDER_DID, counted.signer, {
        nowSeconds: NOW,
        ...(credential === undefined ? {} : { credential }),
      }),
    ).rejects.toMatchObject({ code: ErrorCodes.VC_REQUIREMENT_MISMATCH });
    // VC なしの VP に縮退せず、id_token にも署名しない。
    expect(counted.calls.sign).toBe(0);
  });

  test('claims の条件（path / values）に合わない VC は 3080', async () => {
    const request = loginWithDcql({
      dcql_query: {
        credentials: [
          {
            id: 'operator',
            format: 'jwt_vc_json',
            meta: { type_values: [[OPERATOR_VC_TYPE]] },
            claims: [{ path: ['credentialSubject', 'role'], values: ['auditor'] }],
          },
        ],
      },
    });
    await expect(
      processSIOPv2Request(request, HOLDER_DID, signer, {
        nowSeconds: NOW,
        credential: operatorVc,
      }),
    ).rejects.toMatchObject({ code: ErrorCodes.VC_REQUIREMENT_MISMATCH });
  });

  test('未対応 format の要件（mso_mdoc）に VC を渡すと 8050 で失敗する（現在の挙動を固定）', async () => {
    const request = loginWithDcql({
      dcql_query: { credentials: [{ id: 'mdl', format: 'mso_mdoc' }] },
    });
    await expect(
      processSIOPv2Request(request, HOLDER_DID, signer, {
        nowSeconds: NOW,
        credential: operatorVc,
      }),
    ).rejects.toMatchObject({ code: ErrorCodes.FORMAT_NEGOTIATION_FAILED });
  });

  test('SD-JWT VC（~ を含む）は jwt_vc_json の要件に合致せず 3080', async () => {
    await expect(
      processSIOPv2Request(loginWithDcql(), HOLDER_DID, signer, {
        nowSeconds: NOW,
        credential: `${operatorVc}~`,
      }),
    ).rejects.toMatchObject({ code: ErrorCodes.VC_REQUIREMENT_MISMATCH });
  });

  test('空の dcql_query は「載っていない」扱いで、VC なしの vp+jwt を返す', async () => {
    const response = await processSIOPv2Request(
      loginWithDcql({ dcql_query: '' }),
      HOLDER_DID,
      signer,
      { nowSeconds: NOW, credential: operatorVc },
    );
    if (response.vpToken === undefined) throw new Error('vp_token が返っていない');
    expect(decodeJwt(response.vpToken).payload.verifiableCredential).toBeUndefined();
  });

  test('要件が複数で、1 件でも満たせなければ 3080（1 つの VC で全要件を満たすことを求める）', async () => {
    const request = loginWithDcql({
      dcql_query: {
        credentials: [
          ...OPERATOR_DCQL_QUERY.credentials,
          { id: 'other', format: 'jwt_vc_json', meta: { type_values: [['OtherCredential']] } },
        ],
      },
    });
    await expect(
      processSIOPv2Request(request, HOLDER_DID, signer, {
        nowSeconds: NOW,
        credential: operatorVc,
      }),
    ).rejects.toMatchObject({ code: ErrorCodes.VC_REQUIREMENT_MISMATCH });
  });
});

describe('anchor ログイン: dcql_query の解析失敗は拒否する', () => {
  test('JSON として読めない dcql_query は 4001', () => {
    expect(() => parseSIOPv2Request(loginWithDcql({ dcql_query: '{not json' }))).toThrow(
      expect.objectContaining({ code: ErrorCodes.SIOPV2_REQUEST_PARSE_FAILED }),
    );
  });

  test('配列などオブジェクトでない dcql_query は 4001', () => {
    expect(() => parseSIOPv2Request(loginWithDcql({ dcql_query: [] }))).toThrow(
      expect.objectContaining({ code: ErrorCodes.SIOPV2_REQUEST_PARSE_FAILED }),
    );
  });

  test('評価できない条件（credential_sets）を含む DCQL は 8030（黙って捨てない）', () => {
    const query = { ...OPERATOR_DCQL_QUERY, credential_sets: [] };
    expect(() => parseSIOPv2Request(loginWithDcql({ dcql_query: query }))).toThrow(
      expect.objectContaining({ code: ErrorCodes.OID4VP_REQUEST_PARSE_FAILED }),
    );
  });

  // SIOP ログイン経路は今のまま（#31 の D1）。OID4VP / EUDI 用に `credential_sets` / `multiple` を受理するようになっても、
  // SIOP では全 Credential Query の AND に黙って倒さず、従来どおり `unsupported_dcql_member` で拒否する。
  test('形式として正しい credential_sets も SIOP 経路では unsupported_dcql_member の 8030', () => {
    const [first] = OPERATOR_DCQL_QUERY.credentials;
    const query = {
      ...OPERATOR_DCQL_QUERY,
      credential_sets: [{ options: [[(first as { id: string }).id]], required: false }],
    };
    expect(() => parseSIOPv2Request(loginWithDcql({ dcql_query: query }))).toThrow(
      expect.objectContaining({
        code: ErrorCodes.OID4VP_REQUEST_PARSE_FAILED,
        context: { reason: 'unsupported_dcql_member' },
      }),
    );
  });

  test('multiple: true の Credential Query も SIOP 経路では unsupported_dcql_member の 8030', () => {
    const query = {
      ...OPERATOR_DCQL_QUERY,
      credentials: OPERATOR_DCQL_QUERY.credentials.map((credential) => ({
        ...credential,
        multiple: true,
      })),
    };
    expect(() => parseSIOPv2Request(loginWithDcql({ dcql_query: query }))).toThrow(
      expect.objectContaining({
        code: ErrorCodes.OID4VP_REQUEST_PARSE_FAILED,
        context: { reason: 'unsupported_dcql_member' },
      }),
    );
  });

  // `trusted_authorities`（aki）は保持 VC の `x5c`（原本の JWS ヘッダ）で評価する。`credential_sets` / `multiple: true` とは違い 8030 にしない。
  const AKI_MATCHING = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
  const AKI_OTHER = [0x99, 0x98, 0x97];
  const akiValue = (bytes: readonly number[]): string =>
    base64url.encode(Uint8Array.from(bytes)).replace(/=+$/, '');
  const x5cOf = (authorityKeyId: readonly number[]): string[] => [
    Buffer.from(makeCertificate({ cn: 'Leaf', kind: 'ec', authorityKeyId }).der).toString('base64'),
  ];
  /** 署名済み VC の JOSE ヘッダへ `x5c` を足す（選択は署名を検証しないので再署名しない）。 */
  const withX5c = (compact: string, x5c: readonly string[]): string => {
    const [headerSeg, ...rest] = compact.split('.');
    const header = JSON.parse(Buffer.from(headerSeg as string, 'base64url').toString('utf8'));
    const newHeader = Buffer.from(JSON.stringify({ ...header, x5c }), 'utf8').toString('base64url');
    return [newHeader, ...rest].join('.');
  };
  const queryWithAki = (values: readonly string[]) => ({
    credentials: OPERATOR_DCQL_QUERY.credentials.map((credential) => ({
      ...credential,
      trusted_authorities: [{ type: 'aki', values }],
    })),
  });
  const loginWithAki = (values: readonly string[], vc: string | undefined) =>
    processSIOPv2Request(loginWithDcql({ dcql_query: queryWithAki(values) }), HOLDER_DID, signer, {
      nowSeconds: NOW,
      ...(vc !== undefined ? { credential: vc } : {}),
    });

  test('trusted_authorities（aki）を含む dcql_query は SIOP 経路でも受理する', () => {
    expect(() =>
      parseSIOPv2Request(loginWithDcql({ dcql_query: queryWithAki([akiValue(AKI_MATCHING)]) })),
    ).not.toThrow();
  });

  test('aki が一致する x5c を持つ VC は選ばれ、Enveloped VC として載る', async () => {
    const vc = withX5c(operatorVc, x5cOf(AKI_MATCHING));
    const response = await loginWithAki([akiValue(AKI_OTHER), akiValue(AKI_MATCHING)], vc);
    if (response.vpToken === undefined) throw new Error('vp_token が返っていない');
    const [envelope] = decodeJwt(response.vpToken).payload.verifiableCredential as { id: string }[];
    expect(envelope?.id).toBe(`data:application/vc+jwt,${vc}`);
  });

  test('aki が一致しない x5c を持つ VC は 3080 credential_not_matching で、何にも署名しない', async () => {
    const counting = countingSigner();
    await expect(
      processSIOPv2Request(
        loginWithDcql({ dcql_query: queryWithAki([akiValue(AKI_MATCHING)]) }),
        HOLDER_DID,
        counting.signer,
        { nowSeconds: NOW, credential: withX5c(operatorVc, x5cOf(AKI_OTHER)) },
      ),
    ).rejects.toMatchObject({
      code: ErrorCodes.VC_REQUIREMENT_MISMATCH,
      context: { reason: 'credential_not_matching' },
    });
    expect(counting.calls.sign).toBe(0);
  });

  test('x5c を持たない VC は aki 条件に一致せず 3080 credential_not_matching', async () => {
    await expect(loginWithAki([akiValue(AKI_MATCHING)], operatorVc)).rejects.toMatchObject({
      code: ErrorCodes.VC_REQUIREMENT_MISMATCH,
      context: { reason: 'credential_not_matching' },
    });
  });

  test('aki と credential_sets を併せた dcql_query は credential_sets のため 8030', () => {
    const [first] = OPERATOR_DCQL_QUERY.credentials;
    const query = {
      ...queryWithAki([akiValue(AKI_MATCHING)]),
      credential_sets: [{ options: [[(first as { id: string }).id]], required: false }],
    };
    expect(() => parseSIOPv2Request(loginWithDcql({ dcql_query: query }))).toThrow(
      expect.objectContaining({
        code: ErrorCodes.OID4VP_REQUEST_PARSE_FAILED,
        context: { reason: 'unsupported_dcql_member' },
      }),
    );
  });

  test('multiple: false は従来どおり受理する', () => {
    const query = {
      ...OPERATOR_DCQL_QUERY,
      credentials: OPERATOR_DCQL_QUERY.credentials.map((credential) => ({
        ...credential,
        multiple: false,
      })),
    };
    expect(() => parseSIOPv2Request(loginWithDcql({ dcql_query: query }))).not.toThrow();
  });

  test('presentation_definition は従来どおり 4001 で拒否する（dcql_query があっても）', async () => {
    await expect(
      processSIOPv2Request(
        loginWithDcql({ presentation_definition: { id: 'pd', input_descriptors: [] } }),
        HOLDER_DID,
        signer,
        { nowSeconds: NOW, credential: operatorVc },
      ),
    ).rejects.toMatchObject({ code: ErrorCodes.SIOPV2_REQUEST_PARSE_FAILED });
  });
});

describe('anchor ログイン: dcql_query が無い要求は VC を載せない（既存の挙動）', () => {
  test('VC を渡されても VC なしの vp+jwt を返す', async () => {
    const response = await processSIOPv2Request(anchorRequest(), HOLDER_DID, signer, {
      nowSeconds: NOW,
      credential: operatorVc,
    });
    if (response.vpToken === undefined) throw new Error('vp_token が返っていない');
    expect(decodeJwt(response.vpToken).payload.verifiableCredential).toBeUndefined();
  });

  test('id_token だけの要求は dcql_query が載っていても解析せず、VC なしの応答のまま', async () => {
    const response = await processSIOPv2Request(
      loginWithDcql({
        response_type: 'id_token',
        response_mode: undefined,
        state: undefined,
        id_token_type: undefined,
        dcql_query: '{not json',
      }),
      HOLDER_DID,
      signer,
      { nowSeconds: NOW, credential: operatorVc },
    );
    expect(response.vpToken).toBeUndefined();
  });

  test('issueVpJwtAsync（VC なし）の出力は変わらない', async () => {
    const jwt = await issueVpJwtAsync(HOLDER_DID, signer, { audience: CLIENT_ID, nonce: 'n' });
    expect(decodeJwt(jwt).payload).toEqual({
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiablePresentation'],
      holder: HOLDER_DID,
      aud: CLIENT_ID,
      nonce: 'n',
    });
  });
});
