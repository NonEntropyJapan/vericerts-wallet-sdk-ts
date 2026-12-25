/**
 * did:webvh の watcher からの読み取り（`GET /log?scid=` / `GET /witness?scid=`）。
 *
 * spec: DIF didwebvh v1.0「DID Watchers」と `watcherOpenAPI/watcher-v1.0.0.yml`。watcher の応答は未信頼入力で、
 * DID の場所から取得した場合と**同じ**検証（件数・サイズの上限、ハッシュチェーン、proof、witness）を通す。
 * 検証を省く取得 API は提供しない。通知（`POST`）や resource の API は対象外。
 *
 * watcher が古いログを返しても検証では分からない（後続の版や失効を知らないだけで、チェーンとしては正しい）。
 * どの watcher を信頼して新しさを任せるかは呼び出し側が決める。`resolveDidWebVh` 等の既定の解決は watcher を使わない。
 *
 * 例外メッセージ・`context` に DID 文字列・URL・本文を含めない。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { isPublicHttpsUrl } from '../../http/public-https-url.js';
import type { ResolutionWorkBudget } from '../resolution-budget.js';
import { parseWebVh } from './did-url.js';
import {
  allowsInvalidLaterEntries,
  resolveWithHooks,
  type WebVhResolveWithMetadataOptions,
} from './resolve.js';
import type { WebVhResolution } from './resolve-metadata.js';

/**
 * watcher の基底 URL を検査して、末尾の `/` を除いて返す。公開ホストの https だけを受け付け、userinfo・query・
 * fragment は拒否する。
 */
function watcherBaseUrl(watcherUrl: unknown): string {
  if (typeof watcherUrl === 'string' && !/[?#]/.test(watcherUrl) && isPublicHttpsUrl(watcherUrl)) {
    const url = new URL(watcherUrl);
    if (url.username === '' && url.password === '') {
      return url.href.replace(/\/+$/, '');
    }
  }
  throw new VericertsError(ErrorCodes.INVALID_DID);
}

/**
 * watcher からログ（と、承認を要する版があれば witness の proof）を取得して、did:webvh を解決する。
 *
 * OpenAPI 定義の `/witness` の応答は 1 項目のオブジェクト、仕様本文は `did-witness.json`（配列）なので、
 * 両方の形を受け付ける（どちらも proof を検証する）。
 *
 * @param did did:webvh 文字列。
 * @param watcherUrl watcher の基底 URL（例: 解決メタデータの `watchers` の 1 件）。
 * @param options 解決オプション（版の指定・fetchFn・allowInvalidLaterEntries）。
 * @param scope 解決スコープ全体の仕事量予算。
 * @throws DID / watcher の URL が不正・検証失敗の場合（VericertsError、code `2001`）、取得失敗（HTTP エラー・
 *         Content-Type 不正・上限超過を含む）の場合（code `2003`）。
 */
export async function resolveDidWebVhFromWatcher(
  did: string,
  watcherUrl: string,
  options?: WebVhResolveWithMetadataOptions,
  scope?: ResolutionWorkBudget,
): Promise<WebVhResolution> {
  const base = watcherBaseUrl(watcherUrl);
  const query = `?scid=${encodeURIComponent(parseWebVh(did).scid)}`;
  return resolveWithHooks(did, options, scope, undefined, {
    allowInvalidLaterEntries: allowsInvalidLaterEntries(options),
    source: {
      logUrl: `${base}/log${query}`,
      witnessUrl: `${base}/witness${query}`,
      witnessText: (body) => (body.trimStart().startsWith('{') ? `[${body}]` : body),
    },
  });
}
