/**
 * `vp_token` の型。
 *
 * `dcql_query` に答える提示の `vp_token` は DCQL 形（OID4VP 1.0 §8.1）: Credential Query の `id` をキーとする
 * JSON オブジェクトで、`multiple: true` の Query の値は提示の配列、`multiple: false` の Query の値は提示 1 件の
 * 文字列。旧形（提示が 1 件なら文字列、複数なら文字列配列）は `dcql_query` への応答では送らない。
 *
 * `presentation_definition`（Presentation Exchange）と、`dcql_query` も `presentation_definition` も持たない
 * 要求への応答は、従来どおり文字列（1 件）/ 文字列配列（複数）のまま。SIOP ログインの `vp_token` も別経路で、
 * VC を含まない VP の単一の文字列である（`siop/vp-token.ts`）。
 */

/**
 * DCQL 形の `vp_token`。キーは Credential Query の `id`（`Object.prototype` を継承しない）。
 */
export type DcqlVpToken = Readonly<Record<string, string | readonly string[]>>;

/** `buildVPToken` が返し `submitPresentation` が送る `vp_token`。 */
export type VpToken = string | string[] | DcqlVpToken;

/** `vp_token` が DCQL 形（オブジェクト）か。 */
export function isDcqlVpToken(vpToken: VpToken): vpToken is DcqlVpToken {
  return typeof vpToken === 'object' && !Array.isArray(vpToken);
}

/** `vp_token` に含まれる提示（文字列）をすべて取り出す（DCQL 形はキー順・各キーの値の順）。 */
export function vpTokenPresentations(vpToken: VpToken): string[] {
  if (typeof vpToken === 'string') {
    return [vpToken];
  }
  if (Array.isArray(vpToken)) {
    return [...vpToken];
  }
  return Object.values(vpToken).flat();
}
