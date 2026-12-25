/**
 * 提示前の RP 認可判定: Verifier が要求した属性を、RP Access Certificate の認可スコープと突き合わせる。
 *
 * 判定そのもの（属性・purpose・category の突合）は `trust/rp-access` の `authorizeClaims` /
 * `allClaimsAuthorized` が担う。本モジュールは提示フロー側の材料（要求 claim の命名・purpose・category）
 * を作って渡し、結果を `10310` / `10311` に写すだけで、判定ロジックを複製しない。
 *
 * ## 適用条件（fail-closed の範囲）
 *
 * `PresentationRequest.rpAuthorizedScope` を持つ要求（JAR の署名者 leaf を TSL 層で信頼でき、認可スコープを
 * 取り出せた要求）**だけ**を判定する。持たない要求（直接形式、OIDF / ARF 層のみで信頼した JAR）では
 * `authorizeClaims` を呼ばず、RP の権限は検査されない（`{ applied: false }`）。RP Access Certificate を
 * 必須にする判断ではない。そのため、Verifier の身元を信頼する層（OIDF / ARF / 直接形式の同意画面）が
 * それぞれの責務で RP を確かめる。スコープを持つ要求は、未認可の属性が 1 つでもあれば署名・送信の前に拒否する。
 * スコープが空（`attributes` が無い）の要求は「スコープ無し」ではなく「全属性が未認可」で拒否される。
 *
 * ## 要求 claim の作り方
 *
 * - 判定対象は RP が要求した claim（`dcql_query` の `credentials[].claims[].path`）。開示する claim
 *   （`disclosedClaims`）は判定しない。開示範囲は呼び出し側の同意範囲であり、本関数は広げも絞りもしない。
 * - `claimPath`: `<vct>:<path[0]>`。`path[0]`（最上位のクレーム名）を、Credential Query の
 *   `meta.vct_values` の各 `vct` で修飾する（`vct_values` が複数なら全件を要求とみなす。1 つでも未認可なら拒否）。
 *   `vct_values` が無い要求（W3C VC 等）は修飾せず属性名のみ。W3C VC の `path` は `credentialSubject` で始まるため、
 *   その次の要素を属性名にする。属性名が文字列でない claim は名前を作れないため対象にしない。
 * - `purpose`: JAR の `purpose` クレーム（`PresentationRequest.purpose`）。無ければ空文字。証明書が purposes を
 *   宣言していれば空文字は `purposeAligned=false` で拒否され、宣言が無ければ無制約になる（`authorizeClaims` の挙動）。
 * - `category`: 要求から導けないため `'other'`（{@link DEFAULT_REQUESTED_CLAIM_CATEGORY}）。証明書が categories
 *   を宣言していれば `other` を含まない限り拒否される（未分類を暗黙に許可しない）。
 *
 * セキュリティ上の注意:
 * - 例外の `context` には要求 claim 名（`claimPath`）だけを載せ、証明書本文・属性値を載せない。
 * - Verifier 由来のデータは own 限定で読む。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import {
  allClaimsAuthorized,
  authorizeClaims,
  type RequestedClaim,
  type RpClaimCategory,
} from '../../trust/rp-access/index.js';
import type { DcqlClaim, DcqlCredential, DcqlMeta, DcqlQuery } from '../dcql/dcql.js';
import type { PresentationRequest } from '../request-common.js';

/** 要求から導けない `category` の既定値（`RpClaimCategory` の「その他」）。 */
export const DEFAULT_REQUESTED_CLAIM_CATEGORY: RpClaimCategory = 'other';

/** 判定の結果。 */
export interface RequestedClaimsAuthorization {
  /**
   * 認可判定を行ったか。認可スコープを持たない要求（直接形式、OIDF / ARF 層のみで信頼した JAR）は
   * `false`（何も判定していない。拒否もしない）。`true` で戻ったとき、要求 claim はすべて認可されている。
   */
  readonly applied: boolean;
}

/** Credential Query 1 件の `claims[].path[0]` を `vct_values` で修飾した属性名にする。 */
function claimPathsOf(credential: DcqlCredential): string[] {
  const meta = ownProperty<DcqlMeta>(credential, 'meta');
  const vcts = meta === undefined ? undefined : ownProperty<readonly string[]>(meta, 'vct_values');
  const prefixes = Array.isArray(vcts) && vcts.length > 0 ? vcts.map((vct) => `${vct}:`) : [''];
  const claims = ownProperty<readonly DcqlClaim[]>(credential, 'claims');
  const paths: string[] = [];
  for (const claim of Array.isArray(claims) ? claims : []) {
    const path = ownProperty<readonly unknown[]>(claim, 'path');
    // W3C VC（`jwt_vc_json`）の属性は `credentialSubject` の下にあるので、その次の要素を属性名にする。
    const head = Array.isArray(path) ? path[0] : undefined;
    const name = head === 'credentialSubject' && Array.isArray(path) ? path[1] : head;
    if (typeof name === 'string') {
      paths.push(...prefixes.map((prefix) => `${prefix}${name}`));
    }
  }
  return paths;
}

/**
 * 要求 claim（`dcql_query` 由来）を `RequestedClaim` にする。`dcql_query` を持たない要求は空。
 * 重複する `claimPath` は 1 件にまとめる。
 */
export function requestedClaimsOf(
  request: Pick<PresentationRequest, 'dcqlQuery' | 'purpose'>,
): RequestedClaim[] {
  const dcqlQuery = ownProperty<DcqlQuery>(request, 'dcqlQuery');
  const credentials =
    dcqlQuery === undefined
      ? undefined
      : ownProperty<readonly DcqlCredential[]>(dcqlQuery, 'credentials');
  const purpose = ownProperty<string>(request, 'purpose') ?? '';
  const claimPaths = new Set<string>();
  for (const credential of Array.isArray(credentials) ? credentials : []) {
    for (const claimPath of claimPathsOf(credential)) {
      claimPaths.add(claimPath);
    }
  }
  return [...claimPaths].map((claimPath) => ({
    claimPath,
    purpose,
    category: DEFAULT_REQUESTED_CLAIM_CATEGORY,
  }));
}

/**
 * 要求 claim を RP Access Certificate の認可スコープと突き合わせ、未認可なら署名・送信の前に拒否する。
 *
 * @param request パース済みの提示要求（`parsePresentationRequest` の結果）。
 * @returns 判定を行ったか。認可スコープが無い要求は `{ applied: false }`（判定せず、拒否もしない）。
 * @throws 要求 claim が属性・category の認可外のとき `RP_ACCESS_SCOPE_VIOLATION`（`10310`）、
 *         purpose のみ不整合のとき `RP_ACCESS_PURPOSE_VIOLATION`（`10311`）（VericertsError。
 *         `context.claimPaths` に拒否された要求 claim 名）。
 */
export function authorizeRequestedClaims(
  request: Pick<PresentationRequest, 'dcqlQuery' | 'purpose' | 'rpAuthorizedScope'>,
): RequestedClaimsAuthorization {
  const scope = ownProperty<NonNullable<PresentationRequest['rpAuthorizedScope']>>(
    request,
    'rpAuthorizedScope',
  );
  if (scope === undefined) {
    return { applied: false };
  }
  const results = authorizeClaims(requestedClaimsOf(request), scope);
  if (!allClaimsAuthorized(results)) {
    const denied = results.filter((r) => !(r.authorized && r.purposeAligned && r.categoryAllowed));
    // 属性 / category の拒否（10310）を purpose のみの拒否（10311）より優先する（`authorizeClaims` の `denialReason` と同じ順）。
    const code = denied.some((r) => !r.authorized || !r.categoryAllowed)
      ? ErrorCodes.RP_ACCESS_SCOPE_VIOLATION
      : ErrorCodes.RP_ACCESS_PURPOSE_VIOLATION;
    throw new VericertsError(code, {
      context: { claimPaths: denied.map((r) => r.claimPath) },
    });
  }
  return { applied: true };
}
