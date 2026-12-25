/**
 * Entity Statement の §3.2 クレーム・ヘッダ検証（OpenID Federation 1.1）。実鍵 P-256 で署名する。
 * 拒否はすべて `TRUST_CHAIN_INVALID`（5010）で、例外に入力データを載せない。
 */

import { describe, expect, it } from 'bun:test';
import { ErrorCodes, VericertsError } from '../../../../errors.js';
import { decodeAndVerifyStatement } from '../../statement/statement.js';
import { LEAF_KEY, signStatement, toJwk, validPeriod } from '../federation-fixtures.js';

const ENTITY = 'https://leaf.example.eu';
const SUPERIOR = 'https://intermediate.example.eu:8443/federation';
const JWKS = { keys: [toJwk(LEAF_KEY, 'leaf-1')] };
const MARK_TYPE = 'https://marks.example.eu/certified';

type Claims = Record<string, unknown>;

/** `iss === sub` なら Entity Configuration、違えば Subordinate Statement を署名して検証する。 */
function verify(iss: string, claims: Claims, header: Claims = {}) {
  const jwt = signStatement(
    LEAF_KEY,
    { iss, sub: ENTITY, ...validPeriod(), jwks: JWKS, ...claims },
    header,
  );
  return decodeAndVerifyStatement(jwt, JWKS);
}

const verifyConfiguration = (claims: Claims) => verify(ENTITY, claims);
const verifySubordinate = (claims: Claims) => verify(SUPERIOR, claims);

function expectRejected(run: () => unknown): void {
  let caught: unknown;
  try {
    run();
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(VericertsError);
  const error = caught as VericertsError;
  expect(error.code).toBe(ErrorCodes.TRUST_CHAIN_INVALID);
  expect(error.context).toBeUndefined();
  expect(error.cause).toBeUndefined();
  expect(error.message).not.toContain('example.eu');
}

/** Trust Mark JWT（§3.2 は署名を検証しないので署名部はダミー）。 */
function markJwt(payload: Claims, header: Claims = { alg: 'ES256', typ: 'trust-mark+jwt' }) {
  const segment = (value: Claims) => Buffer.from(JSON.stringify(value)).toString('base64url');
  return `${segment(header)}.${segment(payload)}.c2ln`;
}

const MARK = { trust_mark_type: MARK_TYPE, trust_mark: markJwt({ trust_mark_type: MARK_TYPE }) };
const OWNER = { sub: 'https://owner.example.eu', jwks: JWKS };

const INVALID_IDENTIFIERS: readonly [string, unknown][] = [
  ['http', 'http://a.example.eu'],
  ['URL でない文字列', 'leaf'],
  ['別スキーム', 'urn:example:leaf'],
  ['ホストなし', 'https://'],
  ['スラッシュ欠落', 'https:a.example.eu'],
  ['空の authority', 'https:///a.example.eu'],
  ['query', 'https://a.example.eu/?x=1'],
  ['空の query', 'https://a.example.eu?'],
  ['fragment', 'https://a.example.eu/#x'],
  ['userinfo', 'https://user@a.example.eu'],
  ['前後の空白', ' https://a.example.eu'],
  ['改行', 'https://a.exa\nmple.eu'],
  ['バックスラッシュ', 'https://a.example.eu\\x'],
  ['不正な port', 'https://a.example.eu:99999'],
  ['空文字', ''],
  ['数値', 1],
];

describe('§3.2 項目 5: iss は Entity Identifier', () => {
  it.each([
    'https://a.example.eu',
    'https://a.example.eu:8443/path/',
    'HTTPS://A.example.eu',
  ])('%s を受理する', (iss) => {
    expect(verify(iss, {}).iss).toBe(iss);
  });

  it.each(INVALID_IDENTIFIERS)('%s の iss を拒否する', (_label, iss) => {
    expectRejected(() => verify(iss as string, {}));
  });
});

describe('§3.2 項目 9: jwks は JWK Set', () => {
  const key = toJwk(LEAF_KEY, 'leaf-1');
  const withKeys = (...keys: unknown[]) => ({ jwks: { keys: [key, ...keys] } });

  it('共通パラメータを持つ鍵と、未知の kty・メンバを受理する', () => {
    const extra = { kty: 'future', use: 'sig', alg: 'X', key_ops: ['verify'], x5c: ['AA'], a: 1 };
    expect(verifyConfiguration(withKeys(extra)).jwks.keys.length).toBe(2);
  });

  it.each([
    ['jwks が配列', { jwks: [key] }],
    ['keys が無い', { jwks: {} }],
    ['要素が配列', withKeys([])],
    ['要素が null', withKeys(null)],
    ['kty なし', withKeys({ kid: 'x' })],
    ['kty が空文字', withKeys({ kty: '' })],
    ['kty が数値', withKeys({ kty: 1 })],
    ['kid が数値', withKeys({ kty: 'EC', kid: 1 })],
    ['use が配列', withKeys({ kty: 'EC', use: ['sig'] })],
    ['alg が数値', withKeys({ kty: 'EC', alg: 1 })],
    ['key_ops が文字列', withKeys({ kty: 'EC', key_ops: 'verify' })],
    ['key_ops が重複', withKeys({ kty: 'EC', key_ops: ['verify', 'verify'] })],
    ['x5c が空配列', withKeys({ kty: 'EC', x5c: [] })],
    ['x5c の要素が数値', withKeys({ kty: 'EC', x5c: [1] })],
  ])('%s を拒否する', (_label, claims) => {
    expectRejected(() => verifyConfiguration(claims));
  });
});

describe('§3.2 項目 14・15: authority_hints / trust_anchor_hints', () => {
  describe.each(['authority_hints', 'trust_anchor_hints'])('%s', (claim) => {
    it('Entity Configuration の Entity Identifier 配列を受理する', () => {
      expect(() => verifyConfiguration({ [claim]: [SUPERIOR] })).not.toThrow();
    });

    it('Subordinate Statement では拒否する', () => {
      expectRejected(() => verifySubordinate({ [claim]: [SUPERIOR] }));
    });

    it.each([
      ['空配列', []],
      ['配列でない', SUPERIOR],
      ['null', null],
      ['不正な要素の混在', [SUPERIOR, 'http://a.example.eu']],
    ])('%s を拒否する', (_label, value) => {
      expectRejected(() => verifyConfiguration({ [claim]: value }));
    });
  });
});

describe('§3.2 項目 16: metadata', () => {
  it('直下より深い null と空の Entity Type を受理する', () => {
    const metadata = { openid_provider: {}, federation_entity: { extra: { nested: null } } };
    expect(() => verifyConfiguration({ metadata })).not.toThrow();
    expect(() => verifySubordinate({ metadata })).not.toThrow();
  });

  it.each([
    ['null', null],
    ['配列', []],
    ['Entity Type が null', { openid_provider: null }],
    ['Entity Type が配列', { openid_provider: [] }],
    ['Entity Type が文字列', { openid_provider: 'x' }],
    ['パラメータが null', { openid_provider: { issuer: null } }],
  ])('%s を両種別で拒否する', (_label, metadata) => {
    expectRejected(() => verifyConfiguration({ metadata }));
    expectRejected(() => verifySubordinate({ metadata }));
  });
});

describe('§3.2 項目 17・18・19: Subordinate Statement 専用クレーム', () => {
  it('Subordinate Statement の metadata_policy / constraints を受理する', () => {
    expect(() => verifySubordinate({ metadata_policy: {}, constraints: {} })).not.toThrow();
  });

  it.each([
    ['metadata_policy', {}],
    ['metadata_policy_crit', ['regexp']],
    ['constraints', {}],
  ])('Entity Configuration の %s を拒否する', (claim, value) => {
    expectRejected(() => verifyConfiguration({ [claim]: value }));
  });
});

describe('§3.2 項目 20・21・22: Trust Mark 関連クレーム', () => {
  const valid: readonly [string, unknown][] = [
    ['trust_marks', [MARK]],
    ['trust_mark_issuers', { [MARK_TYPE]: [SUPERIOR], 'https://open.example.eu': [] }],
    ['trust_mark_owners', { [MARK_TYPE]: OWNER }],
  ];

  it.each(valid)('Entity Configuration の %s を受理する', (claim, value) => {
    expect(() => verifyConfiguration({ [claim]: value })).not.toThrow();
  });

  it.each(valid)('Subordinate Statement の %s を拒否する', (claim, value) => {
    expectRejected(() => verifySubordinate({ [claim]: value }));
  });

  const marked = (patch: Claims) => [{ ...MARK, ...patch }];

  it.each([
    ['配列でない', MARK],
    ['要素が文字列', [MARK.trust_mark]],
    ['trust_mark_type なし', [{ trust_mark: MARK.trust_mark }]],
    ['trust_mark_type が JWT と不一致', marked({ trust_mark_type: 'https://other.example.eu' })],
    ['JWT に trust_mark_type が無い', marked({ trust_mark: markJwt({}) })],
    ['trust_mark なし', [{ trust_mark_type: MARK_TYPE }]],
    ['trust_mark が JWT でない', marked({ trust_mark: 'not-a-jwt' })],
    ['trust_mark の payload が JSON でない', marked({ trust_mark: 'e30.!!!.c2ln' })],
    [
      'trust_mark が alg=none',
      marked({ trust_mark: markJwt({ trust_mark_type: MARK_TYPE }, { alg: 'none' }) }),
    ],
    [
      'trust_mark に alg が無い',
      marked({ trust_mark: markJwt({ trust_mark_type: MARK_TYPE }, {}) }),
    ],
    ['2 件目が不正', [MARK, {}]],
  ])('trust_marks: %s を拒否する', (_label, value) => {
    expectRejected(() => verifyConfiguration({ trust_marks: value }));
  });

  it.each([
    ['配列', []],
    ['null', null],
    ['空のメンバ名', { '': [] }],
    ['値が配列でない', { [MARK_TYPE]: SUPERIOR }],
    ['不正な Entity Identifier', { [MARK_TYPE]: ['leaf'] }],
  ])('trust_mark_issuers: %s を拒否する', (_label, value) => {
    expectRejected(() => verifyConfiguration({ trust_mark_issuers: value }));
  });

  it.each([
    ['配列', []],
    ['空のメンバ名', { '': OWNER }],
    ['値が object でない', { [MARK_TYPE]: 'x' }],
    ['sub なし', { [MARK_TYPE]: { jwks: JWKS } }],
    ['sub が不正', { [MARK_TYPE]: { ...OWNER, sub: 'owner' } }],
    ['jwks なし', { [MARK_TYPE]: { sub: OWNER.sub } }],
    ['jwks が不正', { [MARK_TYPE]: { ...OWNER, jwks: { keys: [{}] } } }],
  ])('trust_mark_owners: %s を拒否する', (_label, value) => {
    expectRejected(() => verifyConfiguration({ trust_mark_owners: value }));
  });
});

describe('§3.2 項目 23: source_endpoint', () => {
  it.each([
    'https://a.example.eu/fetch',
    'https://a.example.eu:8443/fetch?v=1',
  ])('Subordinate Statement の %s を受理する', (url) => {
    expect(() => verifySubordinate({ source_endpoint: url })).not.toThrow();
  });

  it('Entity Configuration では拒否する', () => {
    expectRejected(() => verifyConfiguration({ source_endpoint: 'https://a.example.eu/fetch' }));
  });

  it.each([
    ['http', 'http://a.example.eu/fetch'],
    ['相対 URL', '/fetch'],
    ['fragment', 'https://a.example.eu/fetch#x'],
    ['userinfo', 'https://u:p@a.example.eu/fetch'],
    ['数値', 1],
    ['null', null],
  ])('%s を拒否する', (_label, url) => {
    expectRejected(() => verifySubordinate({ source_endpoint: url }));
  });
});

describe('§3.2 項目 24・25: trust_chain / peer_trust_chain ヘッダ', () => {
  it.each(['trust_chain', 'peer_trust_chain'])('%s ヘッダは値に関係なく拒否する', (name) => {
    for (const value of [['a.b.c'], [], null]) {
      expectRejected(() => verify(ENTITY, {}, { [name]: value }));
      expectRejected(() => verify(SUPERIOR, {}, { [name]: value }));
    }
  });
});
