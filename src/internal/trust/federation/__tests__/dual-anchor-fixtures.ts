/**
 * Leaf が 2 つの Trust Anchor（A・B）の直下に属する連合のフィクスチャ（実鍵 P-256）。
 */

import {
  LEAF_KEY,
  makeFetchMock,
  NOW_SECONDS,
  nowFn,
  signStatement,
  toJwk,
  validPeriod,
} from './federation-fixtures.js';

export const ANCHOR_A = 'https://anchor-a.example.eu';
export const ANCHOR_B = 'https://anchor-b.example.eu';
export const ANCHOR_A_KEY = new Uint8Array(32).fill(41);
export const ANCHOR_B_KEY = new Uint8Array(32).fill(43);

export interface DualAnchorOptions {
  /** Leaf の Entity Identifier。 */
  readonly leafId?: string;
  /** Leaf の JWK に足すメンバ（`x5c` など）。 */
  readonly leafJwkExtra?: Readonly<Record<string, unknown>>;
  /** Leaf についての Subordinate Statement を配信しない Trust Anchor。 */
  readonly missing?: readonly string[];
  /** Leaf の鍵の無効化を宣言する Trust Anchor。 */
  readonly revokedBy?: readonly string[];
}

/** Leaf の `authority_hints` は `[A, B]`。`fetched` には取得した URL が順に積まれる。 */
export function dualAnchorFederation(options: DualAnchorOptions = {}) {
  const leafId = options.leafId ?? 'https://leaf.example.eu';
  const leafJwks = { keys: [{ ...toJwk(LEAF_KEY, 'leaf-1'), ...options.leafJwkExtra }] };
  const responses = new Map<string, string>();
  responses.set(
    `${leafId}/.well-known/openid-federation`,
    signStatement(LEAF_KEY, {
      iss: leafId,
      sub: leafId,
      ...validPeriod(),
      jwks: leafJwks,
      authority_hints: [ANCHOR_A, ANCHOR_B],
    }),
  );
  for (const [anchorId, key] of [
    [ANCHOR_A, ANCHOR_A_KEY],
    [ANCHOR_B, ANCHOR_B_KEY],
  ] as const) {
    const header = { kid: 'anchor' };
    responses.set(
      `${anchorId}/.well-known/openid-federation`,
      signStatement(
        key,
        {
          iss: anchorId,
          sub: anchorId,
          ...validPeriod(),
          jwks: { keys: [toJwk(key, 'anchor')] },
          metadata: { federation_entity: { federation_fetch_endpoint: `${anchorId}/fetch` } },
        },
        header,
      ),
    );
    if (options.missing?.includes(anchorId)) {
      continue;
    }
    responses.set(
      `${anchorId}/fetch?sub=${encodeURIComponent(leafId)}`,
      signStatement(
        key,
        {
          iss: anchorId,
          sub: leafId,
          ...validPeriod(),
          jwks: leafJwks,
          ...(options.revokedBy?.includes(anchorId)
            ? { revoked_keys: [{ kid: 'leaf-1', revoked_at: NOW_SECONDS - 10 }] }
            : {}),
        },
        header,
      ),
    );
  }
  const fetched: string[] = [];
  const mock = makeFetchMock(responses);
  const fetchFn = ((input: string | URL | Request) => {
    fetched.push(String(input));
    return mock(input);
  }) as typeof fetch;
  return { leafId, deps: { fetchFn, now: nowFn }, fetched };
}
