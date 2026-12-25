/**
 * 複数 Trust Anchor（`buildTrustChainWithAnchors`）のテスト。
 *
 * エンティティと `authority_hints` のグラフから実署名の応答マップを組み立て、優先順位・他経路への
 * 切り替え・失敗の正規化・循環と探索量の打ち切り・キャッシュキーの分離を固定する。
 */

import { describe, expect, it } from 'bun:test';
import { ErrorCodes } from '../../../../errors.js';
import {
  createFederationEntityCache,
  federationEntityCacheKey,
  federationEntityCacheTtlSeconds,
  toFederationEntityCache,
} from '../../cache/entity-cache.js';
import {
  buildTrustChainWithAnchors,
  MAX_TRUST_ANCHORS,
  type TrustAnchorConfig,
} from '../../multi-anchor.js';
import { buildTrustChain } from '../../trust-chain.js';
import {
  makeFetchMock,
  NOW_SECONDS,
  nowFn,
  signStatement,
  toJwk,
  validPeriod,
} from '../federation-fixtures.js';

const id = (name: string): string => `https://${name}.example.eu`;
const keyOf = (name: string): Uint8Array => {
  const key = new Uint8Array(32).fill(1);
  key.set(new TextEncoder().encode(name).subarray(0, 31), 1);
  return key;
};
const jwksOf = (name: string) => ({ keys: [toJwk(keyOf(name), name)] });
const signAs = (name: string, payload: Record<string, unknown>): string =>
  signStatement(keyOf(name), payload, { kid: name });

interface Options {
  /** 上位が下位について出す Subordinate Statement の追加クレーム（キーは `上位>下位`）。 */
  readonly claims?: Readonly<Record<string, Record<string, unknown>>>;
  /** Subordinate Statement を配信しない組（`上位>下位`）。 */
  readonly missing?: readonly string[];
}

/** `graph[name]` を `name` の `authority_hints` とする連合を組み立てる。 */
function federation(graph: Record<string, readonly string[]>, options: Options = {}) {
  const responses = new Map<string, string>();
  for (const [name, hints] of Object.entries(graph)) {
    responses.set(
      `${id(name)}/.well-known/openid-federation`,
      signAs(name, {
        iss: id(name),
        sub: id(name),
        ...validPeriod(),
        jwks: jwksOf(name),
        ...(hints.length === 0 ? {} : { authority_hints: hints.map(id) }),
        metadata: { federation_entity: { federation_fetch_endpoint: `${id(name)}/fetch` } },
      }),
    );
    for (const parent of hints) {
      const edge = `${parent}>${name}`;
      if (options.missing?.includes(edge)) {
        continue;
      }
      responses.set(
        `${id(parent)}/fetch?sub=${encodeURIComponent(id(name))}`,
        signAs(parent, {
          iss: id(parent),
          sub: id(name),
          ...validPeriod(),
          jwks: jwksOf(name),
          ...options.claims?.[edge],
        }),
      );
    }
  }
  const fetched: string[] = [];
  const mock = makeFetchMock(responses);
  const fetchFn = ((input: string | URL | Request) => {
    fetched.push(String(input));
    return mock(input);
  }) as typeof fetch;
  return { deps: { fetchFn, now: nowFn }, fetched, responses };
}

const anchors = (...names: string[]): TrustAnchorConfig[] =>
  names.map((name) => ({ entityId: id(name) }));
const path = (chain: { nodes: readonly { iss: string }[] }) => chain.nodes.map((node) => node.iss);

/** `leaf` が 2 つの Trust Anchor `a`（直下）と `b`（`i` 経由）に属する連合。 */
const DUAL = { leaf: ['a', 'i'], i: ['b'], a: [], b: [] };

describe('buildTrustChainWithAnchors: 優先順位と決定性', () => {
  it('指定順で最初に成立する Trust Anchor を選ぶ（チェーン長は比べない）', async () => {
    const { deps } = federation(DUAL);
    const preferB = await buildTrustChainWithAnchors(id('leaf'), anchors('b', 'a'), deps);
    expect(preferB.trustAnchor).toBe(id('b'));
    expect(path(preferB)).toEqual([id('leaf'), id('i'), id('b'), id('b')]);
    const preferA = await buildTrustChainWithAnchors(id('leaf'), anchors('a', 'b'), deps);
    expect(preferA.trustAnchor).toBe(id('a'));
    expect(preferA.length).toBe(3);
  });

  it('1 つ目へ到達できなければ 2 つ目の Trust Anchor で構築する', async () => {
    const { deps } = federation(DUAL);
    const chain = await buildTrustChainWithAnchors(id('leaf'), anchors('unrelated', 'b'), deps);
    expect(chain.trustAnchor).toBe(id('b'));
  });

  it.each([
    ['Subordinate Statement の取得に失敗', { missing: ['a>leaf'] }],
    [
      'metadata_policy に違反',
      {
        claims: {
          'a>leaf': { metadata_policy: { federation_entity: { x: { essential: true } } } },
        },
      },
    ],
    [
      'constraints に違反',
      {
        claims: {
          'a>leaf': {
            constraints: {
              allowed_entity_types: [],
              naming_constraints: { excluded: ['.example.eu'] },
            },
          },
        },
      },
    ],
    ['有効期限切れ', { claims: { 'a>leaf': { exp: NOW_SECONDS - 1 } } }],
  ])('1 つ目が%sなら 2 つ目を試す', async (_label, options) => {
    const { deps } = federation(DUAL, options);
    const chain = await buildTrustChainWithAnchors(id('leaf'), anchors('a', 'b'), deps);
    expect(chain.trustAnchor).toBe(id('b'));
  });

  it('先頭以外の authority_hint の先にも到達し、行き止まりからは戻る', async () => {
    const { deps } = federation({ leaf: ['dead', 'i'], dead: [], i: ['a'], a: [] });
    const chain = await buildTrustChainWithAnchors(id('leaf'), anchors('a'), deps);
    expect(path(chain)).toEqual([id('leaf'), id('i'), id('a'), id('a')]);
  });

  it('Anchor ごとのピン留め鍵を使い、合わなければ次の Anchor へ進む', async () => {
    const { deps } = federation(DUAL);
    const chain = await buildTrustChainWithAnchors(
      id('leaf'),
      [
        { entityId: id('a'), trustAnchorJwks: jwksOf('wrong') },
        { entityId: id('b'), trustAnchorJwks: jwksOf('b') },
      ],
      deps,
    );
    expect(chain.trustAnchor).toBe(id('b'));
    expect(chain.anchorPinned).toBe(true);
  });

  it('Anchor をまたいで同じ Statement を取り直さない', async () => {
    // Anchor `a` の探索で中間として取得した `b` を、`b` を目標にする探索でも使う。
    const { deps, fetched } = federation({ leaf: ['i'], i: ['b'], b: [] });
    await buildTrustChainWithAnchors(id('leaf'), anchors('a', 'b'), deps);
    expect(new Set(fetched).size).toBe(fetched.length);
  });
});

describe('buildTrustChainWithAnchors: fail-closed', () => {
  const rejectsWith = (code: string) => expect.objectContaining({ code });

  it('全 Anchor が到達不能なら TRUST_CHAIN_INVALID', async () => {
    const { deps } = federation(DUAL);
    await expect(buildTrustChainWithAnchors(id('leaf'), anchors('x', 'y'), deps)).rejects.toEqual(
      rejectsWith(ErrorCodes.TRUST_CHAIN_INVALID),
    );
  });

  it('全 Anchor で検証に失敗すれば TRUST_CHAIN_INVALID', async () => {
    const { deps } = federation(DUAL, {
      claims: { 'a>leaf': { exp: NOW_SECONDS - 1 }, 'b>i': { exp: NOW_SECONDS - 1 } },
    });
    await expect(buildTrustChainWithAnchors(id('leaf'), anchors('a', 'b'), deps)).rejects.toEqual(
      rejectsWith(ErrorCodes.TRUST_CHAIN_INVALID),
    );
  });

  it.each([
    [['a', 'b']],
    [['b', 'a']],
  ])('取得失敗が 1 件でもあれば、順序 %p に依らず FEDERATION_FETCH_FAILED', async (order) => {
    const { deps } = federation(DUAL, {
      missing: ['a>leaf'],
      claims: { 'b>i': { exp: NOW_SECONDS - 1 } },
    });
    await expect(buildTrustChainWithAnchors(id('leaf'), anchors(...order), deps)).rejects.toEqual(
      rejectsWith(ErrorCodes.FEDERATION_FETCH_FAILED),
    );
  });

  it('鍵無効化に当たったら別の Trust Anchor へ迂回しない', async () => {
    const { deps } = federation(DUAL, {
      claims: { 'a>leaf': { revoked_keys: [{ kid: 'leaf', revoked_at: NOW_SECONDS - 10 }] } },
    });
    await expect(buildTrustChainWithAnchors(id('leaf'), anchors('a', 'b'), deps)).rejects.toEqual(
      rejectsWith(ErrorCodes.FEDERATION_KEY_REVOKED),
    );
  });

  it('失効させた鍵を jwks からも外した Statement は、別の経路へ進まず FEDERATION_KEY_REVOKED', async () => {
    const { deps } = federation(DUAL, {
      claims: {
        'a>leaf': {
          jwks: jwksOf('rotated'),
          revoked_keys: [{ kid: 'leaf', revoked_at: NOW_SECONDS - 10 }],
        },
      },
    });
    const revoked = rejectsWith(ErrorCodes.FEDERATION_KEY_REVOKED);
    await expect(buildTrustChainWithAnchors(id('leaf'), anchors('a', 'b'), deps)).rejects.toEqual(
      revoked,
    );
    await expect(buildTrustChain(id('leaf'), id('a'), deps)).rejects.toEqual(revoked);
  });

  it('失効宣言と constraints 違反を併せ持つ Statement は、別の経路へ進まず FEDERATION_KEY_REVOKED', async () => {
    const { deps } = federation(DUAL, {
      claims: {
        'a>leaf': {
          revoked_keys: [{ kid: 'leaf', revoked_at: NOW_SECONDS - 10 }],
          constraints: { naming_constraints: { excluded: ['.example.eu'] } },
        },
      },
    });
    await expect(buildTrustChainWithAnchors(id('leaf'), anchors('a', 'b'), deps)).rejects.toEqual(
      rejectsWith(ErrorCodes.FEDERATION_KEY_REVOKED),
    );
  });

  it.each([
    ['空配列', []],
    ['重複した entityId', anchors('a', 'a')],
    ['entityId 欠落', [{}]],
    ['null 要素', [null]],
    ['穴のある配列', Object.assign(new Array(2), { 1: anchors('a')[0] })],
    ['不正なピン留め鍵', [{ entityId: id('a'), trustAnchorJwks: { keys: [] } }]],
    ['上限超過', anchors(...Array.from({ length: MAX_TRUST_ANCHORS + 1 }, (_, i) => `t${i}`))],
  ])('Trust Anchor 設定が%sなら取得せずに拒否する', async (_label, config) => {
    const { deps, fetched } = federation(DUAL);
    await expect(
      buildTrustChainWithAnchors(id('leaf'), config as TrustAnchorConfig[], deps),
    ).rejects.toEqual(rejectsWith(ErrorCodes.TRUST_CHAIN_INVALID));
    expect(fetched).toEqual([]);
  });

  it('循環する authority_hints は辿らない', async () => {
    const { deps, fetched } = federation({ leaf: ['i'], i: ['j'], j: ['leaf', 'i'] });
    await expect(buildTrustChainWithAnchors(id('leaf'), anchors('a'), deps)).rejects.toEqual(
      rejectsWith(ErrorCodes.TRUST_CHAIN_INVALID),
    );
    // Leaf の EC、i の EC と Statement、j の EC と Statement だけ。経路上へ戻る取得はしない。
    expect(fetched.length).toBe(5);
  });

  it('大量の authority_hints は探索回数の上限で打ち切る', async () => {
    const hints = Array.from({ length: 100 }, (_, i) => `n${i}`);
    const { deps, fetched } = federation({
      leaf: hints,
      ...Object.fromEntries(hints.map((name) => [name, []])),
    });
    await expect(buildTrustChainWithAnchors(id('leaf'), anchors('a'), deps)).rejects.toEqual(
      rejectsWith(ErrorCodes.TRUST_CHAIN_INVALID),
    );
    // Leaf の EC + 試した上位ごとに EC と Subordinate Statement。
    expect(fetched.length).toBeLessThanOrEqual(1 + 16 * 2);
  });

  it('5 段を超える経路は拒否する', async () => {
    const { deps } = federation({
      e0: ['e1'],
      e1: ['e2'],
      e2: ['e3'],
      e3: ['e4'],
      e4: ['a'],
      a: [],
    });
    await expect(buildTrustChainWithAnchors(id('e0'), anchors('a'), deps)).rejects.toEqual(
      rejectsWith(ErrorCodes.TRUST_CHAIN_INVALID),
    );
  });
});

describe('単一 Trust Anchor との互換とキャッシュキー', () => {
  it('buildTrustChain は Anchor 1 件の buildTrustChainWithAnchors と同じチェーンを返す', async () => {
    const { deps } = federation({ leaf: ['i'], i: ['a'], a: [] });
    const single = await buildTrustChain(id('leaf'), id('a'), deps);
    expect(await buildTrustChainWithAnchors(id('leaf'), anchors('a'), deps)).toEqual(single);
  });

  it('Trust Anchor・優先順・ピン留め鍵が違えば別のキーになり、混ざらない', async () => {
    const { deps } = federation(DUAL);
    const cache = createFederationEntityCache(() => NOW_SECONDS);
    for (const name of ['a', 'b']) {
      const chain = await buildTrustChainWithAnchors(id('leaf'), anchors(name), deps);
      const cached = toFederationEntityCache(chain, NOW_SECONDS);
      cache.set(
        federationEntityCacheKey(id('leaf'), anchors(name)),
        cached,
        federationEntityCacheTtlSeconds(cached, NOW_SECONDS),
        NOW_SECONDS,
      );
    }
    for (const name of ['a', 'b']) {
      const entry = cache.get(federationEntityCacheKey(id('leaf'), anchors(name)), NOW_SECONDS);
      expect(entry?.value.trustAnchors).toEqual([id(name)]);
    }
    const keys = [
      anchors('a'),
      anchors('b'),
      anchors('a', 'b'),
      anchors('b', 'a'),
      [{ entityId: id('a'), trustAnchorJwks: jwksOf('a') }],
      [{ entityId: id('a'), trustAnchorJwks: jwksOf('b') }],
    ].map((config) => federationEntityCacheKey(id('leaf'), config));
    expect(new Set(keys).size).toBe(keys.length);
  });

  it('ピン留め鍵の kid と順序はキーに影響しない', () => {
    const keys = [...jwksOf('a').keys, ...jwksOf('b').keys];
    const relabeled = keys.map((key) => ({ ...key, kid: 'other' })).reverse();
    expect(
      federationEntityCacheKey(id('leaf'), [
        { entityId: id('a'), trustAnchorJwks: { keys: relabeled } },
      ]),
    ).toBe(
      federationEntityCacheKey(id('leaf'), [{ entityId: id('a'), trustAnchorJwks: { keys } }]),
    );
  });
});
