/**
 * Wallet で Token Status List を解決し、Fail-open 判定を監査ログに記録するための API。
 */

import type { StatusListResolver } from '../../internal/credential/index.js';
import type {
  StatusListKeyOptions,
  StatusListResolverBaseOptions,
} from '../../internal/issuer/index.js';

/**
 * `StatusApi.createStatusListResolver` のオプション。
 *
 * `StatusListResolverOptions` のうち、Wallet では `onPolicyEvent` の指定を省略できる。
 * 既定の記録先は Wallet の Dashboard ログ。独自の監査記録先を使う場合は `onPolicyEvent` を指定する。
 * 鍵は `StatusListResolverOptions` と同じく `issuerPublicKey`、または `issuerTrustAnchors` +
 * `expectedIssuer` のどちらか一方で指定する。
 *
 * `Omit` は共用体を 1 つに潰して鍵指定の排他を失うので、鍵の指定（`StatusListKeyOptions`）を除いた
 * `StatusListResolverBaseOptions` から `onPolicyEvent` を外し、鍵の指定を交差させる。
 */
export type CreateStatusListResolverOptions = Omit<
  StatusListResolverBaseOptions,
  'onPolicyEvent'
> & {
  readonly onPolicyEvent?: StatusListResolverBaseOptions['onPolicyEvent'];
} & StatusListKeyOptions;

/** Token Status List の解決器を生成する API。 */
export interface StatusApi {
  /**
   * `StatusListResolver` を生成する。
   *
   * `onPolicyEvent` を省略すると、Fail-open 判定（FO-1 / FO-2）をアクティブペルソナの鍵で
   * 署名し、Wallet の Dashboard ログに追記する。署名鍵は解決器の生成時に取得するため、
   * アクティブペルソナが未設定の場合は生成時に `2005`（`PERSONA_NOT_FOUND`）で失敗する。
   *
   * @param opts `fetchToken` / `purpose` / 鍵の指定（`issuerPublicKey`、または `issuerTrustAnchors` +
   *        `expectedIssuer` のどちらか一方）等（`onPolicyEvent` のみ任意）。
   * @returns 生成済みの `StatusListResolver`。
   */
  createStatusListResolver(opts: CreateStatusListResolverOptions): Promise<StatusListResolver>;
}
