/**
 * did:webvh の DID URL（path / query / fragment）の分解。
 *
 * spec: DIF didwebvh v1.0「Reading did:webvh DID URLs」「DID URL Resolution」。受け付ける query は `versionId` /
 * `versionTime` / `versionNumber` のいずれか 1 つだけで、未知の名前・重複・空の値・複数の指定は拒否する（fail-closed）。
 * DID 本体だけを受ける `parseWebVh` は DID URL を拒否したままにする（`state.id` の検証と共有するため）。
 *
 * 例外メッセージ・`context` に DID 文字列・URL を含めない。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { parseWebVh } from './did-url.js';
import { parseVersionTime } from './lifecycle/version-time.js';

/** DID URL の版指定（いずれか 1 つ）。 */
export interface WebVhDidUrlQuery {
  readonly versionId?: string;
  readonly versionTime?: string;
  readonly versionNumber?: number;
}

/** 分解した DID URL。 */
export interface ParsedWebVhDidUrl {
  /** DID 本体。 */
  readonly did: string;
  /** `/` で始まる path（パーセントエンコードのまま）。無ければ `undefined`。 */
  readonly path: string | undefined;
  readonly query: WebVhDidUrlQuery;
  /** `#` を除いた fragment。無ければ `undefined`。 */
  readonly fragment: string | undefined;
}

/** RFC 3986 の `pchar`（`%XX` を含む）。 */
const PCHAR = "(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%[0-9A-Fa-f]{2})";
/** 空セグメントの無い path（末尾の `/` は 1 つまで）。 */
const PATH = new RegExp(`^(?:/${PCHAR}+)+/?$`);
/** RFC 3986 の fragment。 */
const FRAGMENT = new RegExp(`^(?:${PCHAR}|[/?])+$`);
/** DID URL の後ろ側を path / query / fragment に分ける。 */
const DID_URL_SUFFIX = /^(\/[^?#]*)?(?:\?([^#]*))?(?:#([\s\S]*))?$/;

function invalid(): VericertsError {
  return new VericertsError(ErrorCodes.INVALID_DID);
}

/** `%XX` を 1 回だけデコードする（UTF-8 として不正なら拒否）。 */
function decode(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    throw invalid();
  }
}

/** path を検査する。デコード後に取得先のディレクトリを抜けるセグメントは拒否する。 */
function assertSafePath(path: string): void {
  if (!PATH.test(path)) {
    throw invalid();
  }
  for (const segment of path.split('/')) {
    const decoded = decode(segment);
    if (['.', '..'].includes(decoded) || ['/', '\\', '\u0000'].some((c) => decoded.includes(c))) {
      throw invalid();
    }
  }
}

/**
 * DID URL や解決オプションが指す版・リソースが無い（仕様の `notFound`）。取得失敗の `2003`（再試行で直り得る）と区別できるように
 * `context.reason` を付ける。
 */
export function didUrlResourceNotFound(): VericertsError {
  return new VericertsError(ErrorCodes.DID_NOT_FOUND, {
    context: { reason: 'resource_not_found' },
  });
}

/**
 * query を版指定にする。`+` は `+` のまま扱う（`versionTime` のオフセット）。異なる版指定の併用と `versionNumber=0` は
 * 公式の解決スイートと同じく `notFound`、未知の名前・同じ名前の重複・不正な値は `invalidDid`。
 */
function parseQuery(query: string): WebVhDidUrlQuery {
  const selectors = query.split('&').map(parseSelector);
  const names = new Set(selectors.flatMap((selector) => Object.keys(selector)));
  if (names.size !== selectors.length) {
    throw invalid();
  }
  const [selector] = selectors;
  if (selectors.length !== 1 || selector?.versionNumber === 0) {
    throw didUrlResourceNotFound();
  }
  return selector as WebVhDidUrlQuery;
}

/** `name=value` の 1 組を版指定にする。 */
function parseSelector(pair: string): WebVhDidUrlQuery {
  const separator = pair.indexOf('=');
  const name = pair.slice(0, separator);
  const value = separator < 0 ? '' : decode(pair.slice(separator + 1));
  if (value.length === 0) {
    throw invalid();
  }
  if (name === 'versionId') {
    return { versionId: value };
  }
  if (name === 'versionTime') {
    parseVersionTime(value);
    return { versionTime: value };
  }
  if (name === 'versionNumber' && /^(?:0|[1-9][0-9]*)$/.test(value)) {
    const versionNumber = Number(value);
    if (Number.isSafeInteger(versionNumber)) {
      return { versionNumber };
    }
  }
  throw invalid();
}

/**
 * did:webvh の DID / DID URL を分解する。
 *
 * @throws DID 本体が不正・path / query / fragment が不正（空・未知の query・重複を含む）の場合
 *         （VericertsError、code `2001`）。版指定の併用・`versionNumber=0` は code `2003`。
 */
export function parseDidWebVhUrl(didUrl: string): ParsedWebVhDidUrl {
  if (typeof didUrl !== 'string') {
    throw invalid();
  }
  const end = didUrl.search(/[/?#]/);
  const did = end < 0 ? didUrl : didUrl.slice(0, end);
  parseWebVh(did);
  const parts = DID_URL_SUFFIX.exec(didUrl.slice(did.length));
  if (parts === null) {
    throw invalid();
  }
  const [, path, query, fragment] = parts;
  if (path !== undefined) {
    assertSafePath(path);
  }
  if (fragment !== undefined && !FRAGMENT.test(fragment)) {
    throw invalid();
  }
  return { did, path, query: query === undefined ? {} : parseQuery(query), fragment };
}
