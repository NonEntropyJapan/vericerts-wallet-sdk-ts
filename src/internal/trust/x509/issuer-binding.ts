/**
 * `iss` ↔ leaf 証明書 SubjectAltName の束縛規則（Issue #4085）。
 *
 * **なぜ `trust/x509/` に置くか。** SD-JWT VC の `x5c` 鍵解決（`wallet/issuer-trust/x5c.ts`）・
 * Status List Token・署名付き Issuer Metadata は、いずれも「`x5c` の leaf が `iss` の鍵を持つ」ことを
 * 同じ規則で確かめる必要がある。規則が経路ごとに複製されると、一方の経路でだけ通る `iss` の
 * なりすましが生まれる。`internal` 配下の経路が `wallet/` を import しない向きを保つため、
 * 規則は SAN の読み取り（`san.ts`）と同じここに置く。
 *
 * **束縛の規則。** Trust Anchor へ連鎖しただけの証明書を受理すると、同じ Trust Anchor 配下の任意の
 * 証明書保持者が任意の `iss` を騙れる。したがって次のどちらかを要求する。
 * 1. `iss` が leaf の URI SAN と（正規化したうえで）完全一致する。
 * 2. `iss` が https で**パスが空**（origin のみ。末尾スラッシュは許容）、query / fragment /
 *    userinfo を持たず、ホスト名が leaf の `dNSName` のいずれかと大文字小文字を区別せず完全一致する。
 *    ポート番号は無視する。ワイルドカード `dNSName`（`*.example.eu`）は一致に使わない。
 *
 * dNSName による束縛を origin のみに限るのは、dNSName がホスト名しか表せず、同一ホスト内の
 * パス（テナント）を区別できないためである。パスつきの `iss` を許すと、`https://ex.com/tenant-a`
 * の証明書保持者が `https://ex.com/tenant-b` を名乗る「同一 origin 内のなりすまし」が復活する。
 */

import { subjectAltNamesOfCertificate } from './san.js';

/**
 * URI を比較用に正規化する（scheme / host は小文字・既定ポートは省略・末尾スラッシュは 1 つ落とす）。
 *
 * 揺れを吸収するのは表記だけで、**パス・query・fragment・userinfo は落とさない**。パスまで捨てて
 * origin で比べると、`https://ex.com/tenant-a` の証明書保持者が `https://ex.com/tenant-b` を
 * 名乗れてしまう（{@link issuerMatchesSan} 参照）。userinfo も同じ理由で残す — `URL.host` には
 * 含まれないため、明示的に組み戻さないと異なる `iss` が同じ SAN に束縛され得る。
 *
 * `new URL` がパースできない値だけ `undefined` を返し、呼び出し側の完全一致だけに委ねる。
 * **これは「HTTPS URL 以外」とは違う。** `new URL('did:web:ex.eu')` は成功する（scheme `did:`、
 * host 無し、pathname `web:ex.eu`）ので、DID の `iss` も正規化経路を通り `did://web:ex.eu` の
 * ような文字列になる。同じ規則を SAN URI 側にも掛けるため突き合わせは対称で、`iss` が DID の
 * 場合に照合が緩むことはない（そもそも DID の `iss` は `resolve.ts` の分岐で DID 解決経路へ
 * 進むため、本経路へ来るのは `x5c` を持つ VC だけである）。
 */
function normalizedUri(value: string): string | undefined {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return undefined;
  }
  // `new URL` は scheme / host の小文字化と既定ポートの省略までを行う。末尾スラッシュだけは
  // 残るので、ルート以外のパスから 1 つだけ落として `/tenant-a/` と `/tenant-a` を揃える。
  const path = url.pathname.endsWith('/') ? url.pathname.slice(0, -1) : url.pathname;
  // userinfo（`https://a@ex.com/t` の `a`）は `URL.host` に含まれないので明示的に戻す。落とすと
  // `https://a@ex.com/t` / `https://b@ex.com/t` / `https://ex.com/t` が同じ文字列に畳まれ、
  // パスを落とさないと決めたのと同じ理由（異なる `iss` を同じ SAN へ束ねない）に反する。
  const userinfo =
    url.username === '' && url.password === '' ? '' : `${url.username}:${url.password}@`;
  return `${url.protocol}//${userinfo}${url.host}${path}${url.search}${url.hash}`;
}

/**
 * origin のみの https URL（`https://host[:port][/]`）の字面。userinfo（`@`）・パス・query・
 * fragment・バックスラッシュ・空白を含む `iss` は通さない。
 *
 * `new URL` は dot セグメント（`/.` / `/..`）・タブ・改行・前後の空白・バックスラッシュを黙って
 * 正規化し、`https://ex.com/.` を `https://ex.com/` に畳む。パースの結果ではなく**入力の字面**で
 * 「パスが空」を判定し、正規化に頼った束縛をさせない。
 */
const ORIGIN_ONLY_HTTPS = /^https:\/\/([^/?#@\\\s]+)\/?$/i;

/** origin のみの https URL なら、そのホスト名（小文字。ポートを含まない）。それ以外は `undefined`。 */
function originOnlyHttpsHostname(iss: string): string | undefined {
  if (!ORIGIN_ONLY_HTTPS.test(iss)) {
    return undefined;
  }
  try {
    const url = new URL(iss);
    return url.protocol === 'https:' && url.hostname !== '' ? url.hostname : undefined;
  } catch {
    return undefined;
  }
}

/**
 * ホスト名が dNSName のいずれかと一致するか（大文字小文字を区別しない完全一致）。
 *
 * ワイルドカード（`*` を含む）dNSName は比較に使わない。`new URL` は `*` をホストに許す
 * （`https://*.example.eu` や `%2A` の復号）ので、ホスト側の `*` も同じく拒否する。
 */
function hostnameMatchesDnsName(hostname: string, dnsNames: readonly string[]): boolean {
  if (hostname.includes('*')) {
    return false;
  }
  return dnsNames.some((dns) => !dns.includes('*') && dns.toLowerCase() === hostname);
}

/**
 * `iss` が leaf 証明書の SubjectAltName に束縛されるか（規則は本ファイル冒頭）。
 *
 * URI SAN は draft-ietf-oauth-sd-jwt-vc の**完全一致**を踏襲する。origin 一致まで認めると、
 * 同じ origin の証明書保持者がパスの異なる別 `iss` を騙れる（SAN `https://ex.com/tenant-a` の
 * 証明書で `iss: https://ex.com/tenant-b` を主張できる）。末尾スラッシュ・既定ポート表記といった
 * **表記の揺れ**は {@link normalizedUri} の正規化で吸収する。揺れを吸収するのにパスを捨てる必要は無い。
 * dNSName は、パスを持たない `iss` に限って補う。
 *
 * @param iss 突き合わせる識別子（Issuer-signed JWT の `iss` 等）。
 * @param leafDer leaf 証明書の DER。
 * @returns 束縛されれば `true`。DER を読めない / SAN が無い場合は `false`（fail-closed）。
 */
export function issuerMatchesSan(iss: string, leafDer: Uint8Array): boolean {
  const san = subjectAltNamesOfCertificate(leafDer);
  if (san.uris.some((uri) => uri === iss)) {
    return true;
  }
  const normalizedIss = normalizedUri(iss);
  if (normalizedIss !== undefined && san.uris.some((uri) => normalizedUri(uri) === normalizedIss)) {
    return true;
  }
  const hostname = originOnlyHttpsHostname(iss);
  return hostname !== undefined && hostnameMatchesDnsName(hostname, san.dnsNames);
}
