/**
 * `Resolver.resolveAt`（時点解決の capability）のディスパッチ検証。
 *
 * - プラグインが `resolveAt` を持てばそれを（`this` を保って）呼ぶ。
 * - 持たなければ `resolve` に倒す（did:web / did:key などは従来どおり）。
 * - `Object.prototype` 汚染で全メソッドが「時点解決に対応」に化けない。
 */

import { describe, expect, it } from 'bun:test';
import { withPollutedPrototypeAsync } from '../../__tests__/prototype-pollution.fixtures.js';
import { ErrorCodes, VericertsError } from '../../errors.js';
import type { DIDDocument } from '../did.js';
import { MethodKey } from '../method-key.js';
import { Resolver } from '../resolver.js';

const KEY_DID = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
const AT = '2026-03-01T00:00:00Z';

/** 呼び出しを記録するプラグイン。`resolveAt` を持つかどうかを選べる。 */
class SpyMethod extends MethodKey {
  readonly calls: string[] = [];
  readonly tag = 'spy-instance';

  override async resolve(did: string): Promise<DIDDocument> {
    this.calls.push('resolve');
    return super.resolve(did);
  }
}

class SpyMethodAt extends SpyMethod {
  async resolveAt(did: string, validAt: string): Promise<DIDDocument> {
    // `this` が保たれていること（プラグインのインスタンス状態を読める）。
    // `resolve` の記録を経由しないよう、基底の実装を直接呼ぶ。
    this.calls.push(`resolveAt:${this.tag}:${validAt}`);
    return MethodKey.prototype.resolve.call(this, did);
  }
}

describe('Resolver.resolveAt', () => {
  it('プラグインが resolveAt を持つとき、その実装を this を保って呼び、resolve は呼ばない', async () => {
    const method = new SpyMethodAt();
    const resolver = new Resolver();
    resolver.register(method);

    const document = await resolver.resolveAt(KEY_DID, AT);

    expect(document.id).toBe(KEY_DID);
    expect(method.calls).toEqual([`resolveAt:spy-instance:${AT}`]);
  });

  it('resolveAt を持たないプラグイン（did:key など）は resolve に倒れる', async () => {
    const method = new SpyMethod();
    const resolver = new Resolver();
    resolver.register(method);

    const document = await resolver.resolveAt(KEY_DID, AT);

    expect(document.id).toBe(KEY_DID);
    expect(method.calls).toEqual(['resolve']);
  });

  it('未登録メソッドは 2002、形式違反は 2001（resolve と同じ）', async () => {
    const resolver = new Resolver();
    resolver.register(new SpyMethod());
    await expect(resolver.resolveAt('did:web:example.com', AT)).rejects.toThrow(
      new VericertsError(ErrorCodes.METHOD_NOT_SUPPORTED),
    );
    await expect(resolver.resolveAt('not-a-did', AT)).rejects.toThrow(
      new VericertsError(ErrorCodes.INVALID_DID),
    );
  });

  it('Object.prototype に resolveAt を汚染しても、持たないプラグインは resolve に倒れる', async () => {
    const method = new SpyMethod();
    const resolver = new Resolver();
    resolver.register(method);
    const hijacked: string[] = [];

    const document = await withPollutedPrototypeAsync(
      {
        resolveAt: async (did: string) => {
          hijacked.push(did);
          throw new Error('汚染された resolveAt は呼ばれてはならない');
        },
      },
      () => resolver.resolveAt(KEY_DID, AT),
    );

    expect(document.id).toBe(KEY_DID);
    expect(hijacked).toEqual([]);
    expect(method.calls).toEqual(['resolve']);
  });
});
