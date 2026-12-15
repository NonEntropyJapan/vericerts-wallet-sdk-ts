/**
 * `authorization_code` 経路の認可要求（PAR）に載せる `scope` の決定（HAIP 1.0 §4.2 / §4.3）。
 *
 * `credential_configuration_ids` の**各 id について** `opts.scope` > Offer の `scope` > Issuer Metadata の
 * `credential_configurations_supported[id].scope` の順で最初に使える値を採り、重複を除いて空白区切りで連結する。
 * 使える値とは空白を含まない非空文字列（{@link isScopeToken}）で、使えない値（空白入り等）はその段を飛ばして次へ進む。
 * どの段からも取れない id が 1 つでもあれば、PAR を送る前に `8010`（`reason: "scope_unavailable"`）で拒否する。
 * **configuration id を scope の代わりに送らない**（HAIP の MUST に反する値を送らないため）。
 *
 * Metadata に `scope` が無いだけでは拒否しない（`opts.scope` か Offer から取れればよい）。Issuer が `scope` を告知しない
 * Configuration を `authorization_details`（RFC 9396）で要求する代替は実装しない。
 */

import { isScopeToken } from '../../../primitives/oid4vci-input-limits.js';
import type { IssuerEndpoints } from '../../eudi/issuance/metadata.js';
import type { CredentialOffer } from '../offer/oid4vci-offer.js';
import { facadeFailure } from './deps.js';

/**
 * Offer の全 `credential_configuration_ids` について `scope` を決め、連結した値を返す。
 *
 * @param offer 解析済みの Offer。
 * @param issuer Issuer Metadata（`credentialScopes` に要求対象 id の `scope` が解決済み）。
 * @param callerScope 呼び出し側が渡した `scope`（`ReceiveCredentialDeps.scope`）。
 * @returns 重複を除いて空白で連結した `scope`。
 * @throws どれか 1 つの id でも `scope` を決められない場合（VericertsError、code `8010`、`reason: "scope_unavailable"`）。
 */
export function resolveAuthorizationScope(
  offer: CredentialOffer,
  issuer: IssuerEndpoints,
  callerScope: string | undefined,
): string {
  const scopes = new Set<string>();
  for (const id of offer.credential_configuration_ids) {
    const scope = [callerScope, offer.scope, issuer.credentialScopes?.get(id)].find(isScopeToken);
    if (scope === undefined) {
      throw facadeFailure('scope_unavailable');
    }
    scopes.add(scope);
  }
  return [...scopes].join(' ');
}
