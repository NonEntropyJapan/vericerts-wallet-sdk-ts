/**
 * `assertAlg` と `SUPPORTED_CREDENTIAL_ALGS` の公開契約（`./credential` とメインバレル）。
 *
 * 利用者は、DID を解決して鍵を取り出す前に、JWS ヘッダの `alg` を確かめるために使う。
 * 内部パス（`internal/credential/vc/jws.ts`）ではなく公開 entry 経由で呼び、公開したつもりの面が
 * 実際に通っていることを確かめる。
 */

import { describe, expect, test } from 'bun:test';
import * as sdk from '../../../index.js';
import { ErrorCodes, VericertsError } from '../../common.js';
import { assertAlg, SUPPORTED_CREDENTIAL_ALGS } from '../../credential.js';

function codeOf(fn: () => unknown): string {
  try {
    fn();
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    return (error as VericertsError).code;
  }
  throw new Error('expected throw');
}

describe('SUPPORTED_CREDENTIAL_ALGS', () => {
  test('IANA 登録済みの ES256 / ES256K / EdDSA だけを含み、標準外の ES256K-R や none を含まない', () => {
    expect([...SUPPORTED_CREDENTIAL_ALGS].sort()).toEqual(['ES256', 'ES256K', 'EdDSA']);
  });

  test('公開する集合は読み取り専用で、forEach も同じ公開面を渡す', () => {
    const algorithms = SUPPORTED_CREDENTIAL_ALGS;
    expect(Object.isFrozen(algorithms)).toBe(true);
    for (const method of ['add', 'delete', 'clear']) expect(method in algorithms).toBe(false);
    expect(algorithms.size).toBe(3);
    expect([...algorithms.keys()]).toEqual([...algorithms.values()]);
    expect([...algorithms.entries()]).toEqual([...algorithms].map((alg) => [alg, alg]));
    const seen: string[] = [];
    algorithms.forEach((value, key, set) => {
      expect(set).toBe(algorithms);
      expect(key).toBe(value);
      expect(set.has(value)).toBe(true);
      seen.push(value);
    });
    expect(seen).toEqual([...algorithms]);
  });

  test('メインバレルと同一参照である', () => {
    expect(sdk.SUPPORTED_CREDENTIAL_ALGS).toBe(SUPPORTED_CREDENTIAL_ALGS);
    expect(sdk.assertAlg).toBe(assertAlg);
  });
});

describe('assertAlg', () => {
  test.each(['ES256', 'ES256K', 'EdDSA'])('対応 alg %s を返す', (alg) => {
    expect(assertAlg({ alg })).toBe(alg);
  });

  test('alg=none は 3011（ALG_NONE）で拒否する', () => {
    expect(codeOf(() => assertAlg({ alg: 'none' }))).toBe(ErrorCodes.ALG_NONE);
  });

  test.each([
    ['未対応 alg', { alg: 'RS256' }],
    ['alg なし', {}],
    ['alg が文字列でない', { alg: 1 }],
    ['大文字小文字違い', { alg: 'es256' }],
  ])('%s は 3010（SIG_INVALID）で拒否する', (_label, header) => {
    expect(codeOf(() => assertAlg(header))).toBe(ErrorCodes.SIG_INVALID);
  });

  test('ES256K-R は allowEs256kR を渡したときだけ受理する（既定は拒否）', () => {
    expect(codeOf(() => assertAlg({ alg: 'ES256K-R' }))).toBe(ErrorCodes.SIG_INVALID);
    expect(codeOf(() => assertAlg({ alg: 'ES256K-R' }, { allowEs256kR: undefined as never }))).toBe(
      ErrorCodes.SIG_INVALID,
    );
    expect(assertAlg({ alg: 'ES256K-R' }, { allowEs256kR: true })).toBe('ES256K-R');
    expect(assertAlg({ alg: 'ES256' }, { allowEs256kR: true })).toBe('ES256');
  });
});
