/**
 * `verifyCredential` の `opts` 省略・非オブジェクトに対する回帰テスト。
 *
 * 型の無い JS から `opts` を省くと、修正前は `Object.hasOwn(undefined, …)` の内部 TypeError
 * （V8: `Cannot convert undefined or null to object`）がそのまま漏れていた。
 * 呼び出し側の誤りなので、関数名と引数名が分かる TypeError で拒否する。
 */

import { describe, expect, it } from 'bun:test';
import { verifyCredential } from '../../verify.js';

const untypedVerifyCredential = verifyCredential as unknown as (
  jwt: string,
  opts?: unknown,
) => unknown;

describe('verifyCredential の opts 形状', () => {
  it.each([
    ['省略', undefined],
    ['null', null],
    ['文字列', 'opts'],
  ])('opts が %s なら関数名と引数名を示す TypeError', (_label, opts) => {
    expect(() => untypedVerifyCredential('a.b.c', opts)).toThrow(
      new TypeError('verifyCredential の opts はオブジェクトが必要です'),
    );
  });
});
