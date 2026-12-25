/**
 * エンティティと `authority_hints` のグラフから実署名の応答マップを組み立てるテスト用フィクスチャ。
 */

import type { TrustAnchorConfig } from '../../multi-anchor.js';
import { makeFetchMock, nowFn, signStatement, toJwk, validPeriod } from '../federation-fixtures.js';

export const id = (name: string): string => `https://${name}.example.eu`;
export const keyOf = (name: string): Uint8Array => {
  const key = new Uint8Array(32).fill(1);
  key.set(new TextEncoder().encode(name).subarray(0, 31), 1);
  return key;
};
export const jwksOf = (name: string) => ({ keys: [toJwk(keyOf(name), name)] });
const signAs = (name: string, payload: Record<string, unknown>): string =>
  signStatement(keyOf(name), payload, { kid: name });

export interface Options {
  /** 上位が下位について出す Subordinate Statement の追加クレーム（キーは `上位>下位`）。 */
  readonly claims?: Readonly<Record<string, Record<string, unknown>>>;
  /** Subordinate Statement を配信しない組（`上位>下位`）。 */
  readonly missing?: readonly string[];
}

/** `graph[name]` を `name` の `authority_hints` とする連合を組み立てる。 */
export function federation(graph: Record<string, readonly string[]>, options: Options = {}) {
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

export const anchors = (...names: string[]): TrustAnchorConfig[] =>
  names.map((name) => ({ entityId: id(name) }));
