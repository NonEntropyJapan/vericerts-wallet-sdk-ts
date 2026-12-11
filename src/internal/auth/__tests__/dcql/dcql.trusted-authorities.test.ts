/**
 * DCQL `trusted_authorities`（type `aki`）の解析と評価（HAIP §5 / OID4VP §6.1.1.1）。
 *
 * 供給元は保持 VC 原本の JOSE ヘッダ `x5c` の各証明書の AuthorityKeyIdentifier（`keyIdentifier`）。
 * 実発行の SD-JWT / JWS のヘッダへ実証明書の `x5c` を載せて、`toQueryableFromSdJwt` / `toQueryableFromVc` から
 * `evaluateDcql` までを通す（署名は検証しないので再署名しない）。
 *
 * 検証内容:
 * - 解析: 形式不正は `invalid_trusted_authorities`、`aki` 以外の type は `unsupported_dcql_member`（いずれも 8030）、
 *   上限超過は `dcql_too_large`。例外の `context` に値を含めない。
 * - 評価: いずれかの証明書の AKI がいずれかの `values` に一致すれば候補、他条件と AND、
 *   `x5c` を持たない VC は一致しない。
 * - `aki` を使わない既存クエリの挙動は変わらない。
 */

import { describe, expect, it } from 'bun:test';
import { base64url } from '@scure/base';
import { createSdJwt } from '../../../credential/sdjwt/sdjwt.js';
import { createPrivateKeySigner } from '../../../credential/vc/signer.js';
import type { VerifiableCredential } from '../../../credential/vc/vc.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { makeCertificate } from '../../../trust/etsi-tsl/__tests__/fixtures.js';
import {
  evaluateDcql,
  findMatchingCredentialIndexes,
  parseDcqlQuery,
  type QueryableCredential,
} from '../../dcql/dcql.js';
import { MAX_DCQL_ARRAY_LENGTH } from '../../dcql/limits.js';
import { matchCredentialsAgainstRequest } from '../../match-credentials/index.js';
import { toQueryableFromSdJwt, toQueryableFromVc } from '../../matcher.js';
import type { PresentationRequest } from '../../request.js';

const signer = createPrivateKeySigner(new Uint8Array(32).fill(7), 'ES256');
const VCT = 'https://example.com/pid';

const AKI_LEAF = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
const AKI_INTERMEDIATE = [0xaa, 0xbb, 0xcc, 0xdd];
const AKI_OTHER = [0x99, 0x98, 0x97];

const b64url = (bytes: readonly number[]): string =>
  base64url.encode(Uint8Array.from(bytes)).replace(/=+$/, '');
const x5cEntry = (der: Uint8Array): string => Buffer.from(der).toString('base64');

const leafCert = makeCertificate({ cn: 'Leaf', kind: 'ec', authorityKeyId: AKI_LEAF });
const intermediateCert = makeCertificate({
  cn: 'Mid',
  kind: 'ec',
  authorityKeyId: AKI_INTERMEDIATE,
});
const noAkiCert = makeCertificate({ cn: 'NoAki', kind: 'ec' });

/** 実発行 SD-JWT / JWS のヘッダを差し替える（署名は検証しないため再署名しない）。 */
function withHeader(compact: string, header: Record<string, unknown>): string {
  const [issuerJwt, ...rest] = compact.split('~');
  const [, payloadSeg, signatureSeg] = (issuerJwt as string).split('.');
  const headerSeg = Buffer.from(JSON.stringify(header), 'utf8').toString('base64url');
  return [`${headerSeg}.${payloadSeg}.${signatureSeg}`, ...rest].join('~');
}

function issueSdJwt(): string {
  return createSdJwt(signer, {
    vct: VCT,
    issuer: 'https://issuer.example.com',
    disclosureClaims: ['nickname'],
    claims: { nickname: 'ali', sub: 'did:example:holder', jti: 'urn:sdjwt:1' },
    salts: { nickname: 'salt-nick' },
  });
}

/** x5c を載せた SD-JWT を `QueryableCredential` にする。 */
function sdJwtWithX5c(x5c: unknown): QueryableCredential {
  return toQueryableFromSdJwt(withHeader(issueSdJwt(), { alg: 'ES256', typ: 'dc+sd-jwt', x5c }));
}

const CHAIN = [x5cEntry(leafCert.der), x5cEntry(intermediateCert.der)];

function akiQuery(
  values: readonly string[],
  extra: Record<string, unknown> = {},
): ReturnType<typeof parseDcqlQuery> {
  return parseDcqlQuery({
    credentials: [
      {
        id: 'pid',
        format: 'dc+sd-jwt',
        trusted_authorities: [{ type: 'aki', values }],
        ...extra,
      },
    ],
  });
}

function parseError(raw: Record<string, unknown>): VericertsError {
  try {
    parseDcqlQuery(raw);
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    return error as VericertsError;
  }
  throw new Error('parseDcqlQuery が拒否しなかった');
}

function withAuthorities(trustedAuthorities: unknown): Record<string, unknown> {
  return {
    credentials: [{ id: 'pid', format: 'dc+sd-jwt', trusted_authorities: trustedAuthorities }],
  };
}

describe('trusted_authorities の解析', () => {
  it('aki の values を解析して DcqlCredential に載せる', () => {
    const query = akiQuery([b64url(AKI_LEAF), b64url(AKI_OTHER)]);
    expect(query.credentials[0]?.trusted_authorities).toEqual([
      { type: 'aki', values: [b64url(AKI_LEAF), b64url(AKI_OTHER)] },
    ]);
  });

  it('trusted_authorities を持たない要件は従来どおり（メンバを生やさない）', () => {
    const query = parseDcqlQuery({ credentials: [{ id: 'pid', format: 'dc+sd-jwt' }] });
    expect(Object.hasOwn(query.credentials[0] as object, 'trusted_authorities')).toBe(false);
  });

  it.each<[string, unknown]>([
    ['配列でない', { type: 'aki', values: ['EQ'] }],
    ['空配列', []],
    ['要素がオブジェクトでない（文字列）', ['aki']],
    ['要素が null', [null]],
    ['要素が配列', [['aki']]],
    ['type 欠落', [{ values: ['EQ'] }]],
    ['type が非文字列', [{ type: 1, values: ['EQ'] }]],
    ['values 欠落', [{ type: 'aki' }]],
    ['values が配列でない', [{ type: 'aki', values: 'EQ' }]],
    ['values が空配列', [{ type: 'aki', values: [] }]],
    ['values に非文字列', [{ type: 'aki', values: ['EQ', 1] }]],
    ['values の要素が空文字列', [{ type: 'aki', values: [''] }]],
    ['values が base64url でない（+ と /）', [{ type: 'aki', values: ['ab+/'] }]],
    ['values がパディング付き', [{ type: 'aki', values: ['EQ=='] }]],
    ['values が不正な長さ（5 文字）', [{ type: 'aki', values: ['abcde'] }]],
    // biome-ignore lint/suspicious/noSparseArray: 穴あき配列そのものが検証対象。
    ['values が穴あき配列', [{ type: 'aki', values: [, 'EQ'] }]],
  ])('形式の不正（%s）は 8030 invalid_trusted_authorities', (_label, authorities) => {
    const error = parseError(withAuthorities(authorities));
    expect(error.code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
    expect(error.context).toEqual({ reason: 'invalid_trusted_authorities' });
  });

  it('末尾ビットが 0 でない非正準な base64url は拒否する（同じバイト列の別表記を通さない）', () => {
    // 'EQ' = 0x11。'ER' は同じ 1 バイトに復号されるが末尾ビットが非ゼロ。
    const error = parseError(withAuthorities([{ type: 'aki', values: ['ER'] }]));
    expect(error.context).toEqual({ reason: 'invalid_trusted_authorities' });
  });

  it.each([
    'etsi_tl',
    'openid_federation',
    'AKI',
    'x509',
  ])('aki 以外の type（%s）は 8030 unsupported_dcql_member', (type) => {
    const error = parseError(withAuthorities([{ type, values: ['EQ'] }]));
    expect(error.code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
    expect(error.context).toEqual({ reason: 'unsupported_dcql_member' });
  });

  it('aki と未対応 type が混在するクエリは要求全体を拒否する（その要素だけ不一致にしない）', () => {
    const error = parseError(
      withAuthorities([
        { type: 'aki', values: ['EQ'] },
        { type: 'etsi_tl', values: ['x'] },
      ]),
    );
    expect(error.context).toEqual({ reason: 'unsupported_dcql_member' });
  });

  it('trusted_authorities の件数が上限を超えると 8030 dcql_too_large', () => {
    const authorities = Array.from({ length: MAX_DCQL_ARRAY_LENGTH + 1 }, () => ({
      type: 'aki',
      values: ['EQ'],
    }));
    expect(parseError(withAuthorities(authorities)).context).toEqual({ reason: 'dcql_too_large' });
  });

  it('values の件数が上限を超えると 8030 dcql_too_large', () => {
    const values = Array.from({ length: MAX_DCQL_ARRAY_LENGTH + 1 }, () => 'EQ');
    expect(parseError(withAuthorities([{ type: 'aki', values }])).context).toEqual({
      reason: 'dcql_too_large',
    });
  });

  it('values の件数がちょうど上限なら受理する（境界）', () => {
    const values = Array.from({ length: MAX_DCQL_ARRAY_LENGTH }, () => 'EQ');
    expect(() => parseDcqlQuery(withAuthorities([{ type: 'aki', values }]))).not.toThrow();
  });

  it('1 値の長さが上限を超えると 8030（巨大な文字列はデコードせず拒否する）', () => {
    const error = parseError(withAuthorities([{ type: 'aki', values: ['A'.repeat(100_000)] }]));
    expect(error.code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
  });

  it('例外の context に values・証明書本文を含めない', () => {
    const secret = 'c2VjcmV0LXZhbHVl';
    const error = parseError(withAuthorities([{ type: 'etsi_tl', values: [secret] }]));
    expect(JSON.stringify(error.context)).not.toContain(secret);
    const invalid = parseError(withAuthorities([{ type: 'aki', values: [secret, 1] }]));
    expect(JSON.stringify(invalid.context)).not.toContain(secret);
  });
});

describe('trusted_authorities の評価（x5c の AKI）', () => {
  it('leaf の AKI が values のいずれかと一致すれば候補になる', () => {
    const credential = sdJwtWithX5c(CHAIN);
    const query = akiQuery([b64url(AKI_OTHER), b64url(AKI_LEAF)]);
    expect(findMatchingCredentialIndexes(query, [credential])).toEqual([0]);
    expect(evaluateDcql(query, [credential]).map((m) => m.credentialId)).toEqual(['urn:sdjwt:1']);
  });

  it('x5c の中間証明書の AKI にも一致する（いずれかの証明書）', () => {
    const credential = sdJwtWithX5c(CHAIN);
    expect(
      findMatchingCredentialIndexes(akiQuery([b64url(AKI_INTERMEDIATE)]), [credential]),
    ).toEqual([0]);
  });

  it('どの証明書の AKI とも一致しなければ「マッチしない」（エラーではない）', () => {
    const credential = sdJwtWithX5c(CHAIN);
    expect(findMatchingCredentialIndexes(akiQuery([b64url(AKI_OTHER)]), [credential])).toEqual([]);
    expect(evaluateDcql(akiQuery([b64url(AKI_OTHER)]), [credential])).toEqual([]);
  });

  it('比較は大文字小文字を区別する（完全一致）', () => {
    const credential = sdJwtWithX5c(CHAIN);
    const lowered = b64url(AKI_LEAF).toLowerCase();
    // 小文字化して別のバイト列になる値だけを対象にする（偶然の一致を避ける）。
    expect(lowered).not.toBe(b64url(AKI_LEAF));
    expect(findMatchingCredentialIndexes(akiQuery([lowered]), [credential])).toEqual([]);
  });

  it('trusted_authorities は format / meta / claims と AND', () => {
    const credential = sdJwtWithX5c(CHAIN);
    const aki = b64url(AKI_LEAF);
    // AKI は一致するが vct が違う。
    expect(
      findMatchingCredentialIndexes(akiQuery([aki], { meta: { vct_values: ['urn:other'] } }), [
        credential,
      ]),
    ).toEqual([]);
    // AKI は一致するが要求クレームが無い。
    expect(
      findMatchingCredentialIndexes(akiQuery([aki], { claims: [{ path: ['missing'] }] }), [
        credential,
      ]),
    ).toEqual([]);
    // すべて満たす。
    expect(
      findMatchingCredentialIndexes(
        akiQuery([aki], { meta: { vct_values: [VCT] }, claims: [{ path: ['nickname'] }] }),
        [credential],
      ),
    ).toEqual([0]);
  });

  it('複数の保持 VC から AKI が一致するものだけを選ぶ', () => {
    const matching = sdJwtWithX5c(CHAIN);
    const other = sdJwtWithX5c([
      x5cEntry(makeCertificate({ cn: 'X', kind: 'ec', authorityKeyId: AKI_OTHER }).der),
    ]);
    const noX5c = toQueryableFromSdJwt(issueSdJwt());
    expect(
      findMatchingCredentialIndexes(akiQuery([b64url(AKI_LEAF)]), [other, noX5c, matching]),
    ).toEqual([2]);
  });

  it('x5c を持たない VC は aki 条件に一致しない（条件を黙って無視して通さない）', () => {
    const credential = toQueryableFromSdJwt(issueSdJwt());
    expect(credential.authorityKeyIds).toBeUndefined();
    expect(findMatchingCredentialIndexes(akiQuery([b64url(AKI_LEAF)]), [credential])).toEqual([]);
  });

  it.each<[string, unknown]>([
    ['x5c が配列でない', 'not-an-array'],
    ['x5c が空配列', []],
    ['x5c に非文字列', [1]],
    ['x5c が base64 として不正', ['!!!not-base64!!!']],
    ['x5c の 1 件が壊れている（部分採用しない）', [CHAIN[0], '!!!']],
    ['x5c が枚数上限超過', Array.from({ length: 64 }, () => CHAIN[0])],
    ['証明書が DER として壊れている', [Buffer.from([0x30, 0x03, 0x01, 0x02]).toString('base64')]],
  ])('x5c が不正（%s）なら AKI なしで、aki 条件に一致しない', (_label, x5c) => {
    const credential = sdJwtWithX5c(x5c);
    expect(credential.authorityKeyIds).toBeUndefined();
    expect(findMatchingCredentialIndexes(akiQuery([b64url(AKI_LEAF)]), [credential])).toEqual([]);
  });

  it('AKI 拡張を持たない証明書の分は含めず、持つ証明書の分だけが残る', () => {
    const credential = sdJwtWithX5c([x5cEntry(noAkiCert.der), x5cEntry(intermediateCert.der)]);
    expect(credential.authorityKeyIds).toEqual([b64url(AKI_INTERMEDIATE)]);
  });

  it('AKI を持つ証明書が 1 件も無ければ authorityKeyIds を載せず、一致しない', () => {
    const credential = sdJwtWithX5c([x5cEntry(noAkiCert.der)]);
    expect(credential.authorityKeyIds).toBeUndefined();
    expect(findMatchingCredentialIndexes(akiQuery([b64url(AKI_LEAF)]), [credential])).toEqual([]);
  });

  it('authorityKeyIds が空配列の VC は一致しない', () => {
    const credential: QueryableCredential = { ...sdJwtWithX5c(CHAIN), authorityKeyIds: [] };
    expect(findMatchingCredentialIndexes(akiQuery([b64url(AKI_LEAF)]), [credential])).toEqual([]);
  });

  it('パースを経ない手組みのクエリで aki 以外の type は一致させない（fail-closed）', () => {
    const credential = sdJwtWithX5c(CHAIN);
    const handBuilt = {
      credentials: [
        {
          id: 'pid',
          format: 'dc+sd-jwt',
          trusted_authorities: [{ type: 'etsi_tl', values: [b64url(AKI_LEAF)] }],
        },
      ],
    } as unknown as Parameters<typeof evaluateDcql>[0];
    expect(findMatchingCredentialIndexes(handBuilt, [credential])).toEqual([]);
  });

  it('aki を使わない既存クエリの挙動は変わらない（x5c の有無に依らず一致する）', () => {
    const query = parseDcqlQuery({ credentials: [{ id: 'pid', format: 'dc+sd-jwt' }] });
    expect(
      findMatchingCredentialIndexes(query, [
        sdJwtWithX5c(CHAIN),
        toQueryableFromSdJwt(issueSdJwt()),
      ]),
    ).toEqual([0, 1]);
  });
});

describe('toQueryableFromVc の raw（JWS 原本）', () => {
  const vc = {
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    type: ['VerifiableCredential'],
    id: 'urn:vc:1',
    issuer: 'https://issuer.example.com',
    credentialSubject: { id: 'did:example:holder' },
  } as unknown as VerifiableCredential;

  /** x5c ヘッダを持つ JWS 原本（署名は検証しないので形だけ）。 */
  function rawJws(header: Record<string, unknown>): string {
    const seg = (value: unknown): string =>
      Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');
    return `${seg(header)}.${seg({ vc })}.c2ln`;
  }

  const query = parseDcqlQuery({
    credentials: [
      {
        id: 'vc',
        format: 'jwt_vc_json',
        meta: { type_values: [['VerifiableCredential']] },
        trusted_authorities: [{ type: 'aki', values: [b64url(AKI_LEAF)] }],
      },
    ],
  });

  it('raw の x5c から AKI を載せ、aki 条件に一致する', () => {
    const credential = toQueryableFromVc(vc, 'jwt_vc_json', rawJws({ alg: 'ES256', x5c: CHAIN }));
    expect(credential.authorityKeyIds).toEqual([b64url(AKI_LEAF), b64url(AKI_INTERMEDIATE)]);
    expect(findMatchingCredentialIndexes(query, [credential])).toEqual([0]);
  });

  it('raw を省略すると AKI を持たず、aki 条件に一致しない', () => {
    const credential = toQueryableFromVc(vc);
    expect(credential.authorityKeyIds).toBeUndefined();
    expect(findMatchingCredentialIndexes(query, [credential])).toEqual([]);
  });

  it.each([
    '',
    'not-a-jws',
    'a.b.c',
    '!!!.payload.sig',
    `${Buffer.from('[]').toString('base64url')}.x.y`,
  ])('形式不正の raw（%p）は例外にせず AKI なしへ倒す', (raw) => {
    expect(() => toQueryableFromVc(vc, 'jwt_vc_json', raw)).not.toThrow();
    expect(toQueryableFromVc(vc, 'jwt_vc_json', raw).authorityKeyIds).toBeUndefined();
  });

  it('raw の x5c が無ければ AKI なし', () => {
    expect(
      toQueryableFromVc(vc, 'jwt_vc_json', rawJws({ alg: 'ES256' })).authorityKeyIds,
    ).toBeUndefined();
  });
});

describe('matchCredentialsAgainstRequest（公開シグネチャは raw を受け取らない）', () => {
  const vc = {
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    type: ['VerifiableCredential'],
    id: 'urn:vc:1',
    issuer: 'https://issuer.example.com',
    credentialSubject: { id: 'did:example:holder' },
  } as unknown as VerifiableCredential;

  function request(dcqlQuery: ReturnType<typeof parseDcqlQuery>): PresentationRequest {
    return {
      responseType: 'vp_token',
      clientId: 'https://verifier.example.com',
      responseMode: 'direct_post',
      responseUri: 'https://verifier.example.com/cb',
      nonce: 'n-0S6_WzA2Mj-0123456789',
      state: 'st',
      dcqlQuery,
    };
  }

  it('引数は (request, heldCredentials) の 2 つのまま', () => {
    expect(matchCredentialsAgainstRequest.length).toBe(2);
  });

  it('aki を含むクエリでは原本が無いので「一致なし」になる', async () => {
    const query = parseDcqlQuery({
      credentials: [
        {
          id: 'vc',
          format: 'jwt_vc_json',
          trusted_authorities: [{ type: 'aki', values: [b64url(AKI_LEAF)] }],
        },
      ],
    });
    expect(await matchCredentialsAgainstRequest(request(query), [vc])).toEqual([]);
  });

  it('aki を含まないクエリは従来どおり一致する', async () => {
    const query = parseDcqlQuery({ credentials: [{ id: 'vc', format: 'jwt_vc_json' }] });
    expect(await matchCredentialsAgainstRequest(request(query), [vc])).toEqual([vc]);
  });
});
