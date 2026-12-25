/**
 * did:webvh の DID URL の解決・dereference。
 *
 * spec: DIF didwebvh v1.0「DID URL Resolution」。
 * - path も fragment も無い: 版指定（query）に従う DID Document。
 * - fragment: その版の DID Document の検証メソッド / サービス。
 * - path `/whois`: `#whois` サービスの `serviceEndpoint`。それ以外の path: `#files` サービスの `serviceEndpoint` に
 *   path を付けた URL。どちらも明示サービスが暗黙サービスより優先する。
 *
 * 取得先は DID の管理者が選ぶ値なので、公開ホストの https に限り（リダイレクトも 1 ホップずつ検査）、本文の上限
 * （1 MiB）とタイムアウトを課す。取得した本文は検証しない（whois の Verifiable Presentation の署名検証は呼び出し側）。
 *
 * `did:webvh:2.0`（v2.0-alpha）は暗黙の `#files` / `#whois` を廃止して `PathHandler` サービスに置き換える方向で
 * 検討中。本モジュールは v1.0 の規則だけを実装する。
 *
 * 例外メッセージ・`context` に DID 文字列・URL・本文を含めない。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { declaresOversizedBody, discardBody, readBytesWithinLimit } from '../../http/body-limit.js';
import { isPublicHttpsUrl } from '../../http/public-https-url.js';
import { fetchFollowingPublicRedirects } from '../../http/public-redirect-fetch.js';
import { nonObjectPrototypeProperty, ownProperty } from '../../prototype-safety/own-property.js';
import type { DIDDocument, Service, VerificationMethod } from '../did.js';
import {
  RELATIONSHIP_KEYS,
  relationshipEntriesOf,
  servicesOf,
  verificationMethodsOf,
} from '../did-document-read.js';
import { didUrlResourceNotFound, parseDidWebVhUrl } from './did-url-parse.js';
import { allowsInvalidLaterEntries, resolveWithHooks } from './resolve.js';
import type { WebVhDidMetadata } from './resolve-metadata.js';

/** 取得のタイムアウト（ミリ秒、DID Log の取得と同じ値）。 */
const FETCH_TIMEOUT_MS = 10_000;

/** {@link dereferenceDidWebVh} のオプション。版は DID URL の query で指定する。 */
export interface WebVhDereferenceOptions {
  /** DID Log・witness・path のリソースの取得に使う `fetch`。未指定ならグローバル `fetch`。 */
  readonly fetchFn?: typeof fetch;
  /** 後続の不正エントリを許す（`WebVhResolveWithMetadataOptions.allowInvalidLaterEntries` と同じ）。 */
  readonly allowInvalidLaterEntries?: boolean;
}

/** {@link dereferenceDidWebVh} の結果。`metadata` は DID Document の解決メタデータ。 */
export type WebVhDereferenceResult =
  | {
      readonly kind: 'document';
      readonly document: DIDDocument;
      readonly metadata: WebVhDidMetadata;
    }
  | {
      readonly kind: 'verificationMethod';
      readonly verificationMethod: VerificationMethod;
      readonly metadata: WebVhDidMetadata;
    }
  | { readonly kind: 'service'; readonly service: Service; readonly metadata: WebVhDidMetadata }
  | {
      readonly kind: 'resource';
      /** 取得した URL（リダイレクト前）。 */
      readonly url: string;
      /** 応答の `Content-Type`（無ければ `null`）。 */
      readonly contentType: string | null;
      readonly body: Uint8Array;
      readonly metadata: WebVhDidMetadata;
    };

function invalid(): VericertsError {
  return new VericertsError(ErrorCodes.INVALID_DID);
}

function notFound(): VericertsError {
  return new VericertsError(ErrorCodes.DID_NOT_FOUND);
}

/** `items` のうち id が `#fragment` / `<did>#fragment` のもの。 */
function withFragment<T extends { readonly id: string }>(
  items: readonly T[],
  did: string,
  fragment: string,
): T[] {
  return items.filter((item) => {
    const id = ownProperty<unknown>(item, 'id');
    return id === `#${fragment}` || id === `${did}#${fragment}`;
  });
}

/** fragment を DID Document の中の 1 つのリソースにする。該当が無ければ `2003`（`resource_not_found`）、複数あれば `2001`。 */
function selectFragment(
  document: DIDDocument,
  did: string,
  fragment: string,
  metadata: WebVhDidMetadata,
): WebVhDereferenceResult {
  const embedded = RELATIONSHIP_KEYS.flatMap((key) =>
    (relationshipEntriesOf(document, key) ?? []).filter((entry) => typeof entry !== 'string'),
  );
  const methods = withFragment([...verificationMethodsOf(document), ...embedded], did, fragment);
  const services = withFragment(servicesOf(document), did, fragment);
  if (methods.length + services.length !== 1) {
    throw methods.length + services.length === 0 ? didUrlResourceNotFound() : invalid();
  }
  const [verificationMethod] = methods;
  return verificationMethod !== undefined
    ? { kind: 'verificationMethod', verificationMethod, metadata }
    : { kind: 'service', service: services[0] as Service, metadata };
}

/** path を指す URL を、`#whois` / `#files` サービスから組み立てる。 */
function resourceUrl(document: DIDDocument, did: string, path: string): string {
  const whois = path === '/whois';
  const matches = withFragment(servicesOf(document), did, whois ? 'whois' : 'files');
  const endpoint =
    matches.length === 1
      ? ownProperty<unknown>(matches[0] as Service, 'serviceEndpoint')
      : undefined;
  // 対応するのは https の文字列 1 つだけ（それ以外の scheme・形は仕様の `invalidDid`）。
  if (typeof endpoint !== 'string' || !endpoint.startsWith('https://')) {
    throw invalid();
  }
  if (whois) {
    return endpoint;
  }
  if (/[?#]/.test(endpoint)) {
    throw invalid();
  }
  const base = endpoint.replace(/\/+$/, '');
  let url: string;
  let root: string;
  try {
    url = new URL(`${base}${path}`).href;
    root = new URL(`${base}/`).href;
  } catch {
    throw invalid();
  }
  if (!url.startsWith(root)) {
    throw invalid();
  }
  return url;
}

/** path のリソースを取得する。取得できない・上限超過は `2003`。404 は `context.reason: 'resource_not_found'` を付ける。 */
async function fetchResource(
  url: string,
  accept: string,
  fetchFn: typeof fetch,
): Promise<{ contentType: string | null; body: Uint8Array }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  let response: Response | undefined;
  try {
    let body: Uint8Array | undefined;
    try {
      response = await fetchFollowingPublicRedirects(fetchFn, url, {
        method: 'GET',
        signal: controller.signal,
        headers: { Accept: accept },
      });
      if (
        response.ok &&
        (response.url.length === 0 || isPublicHttpsUrl(response.url)) &&
        !declaresOversizedBody(response)
      ) {
        body = await readBytesWithinLimit(response);
      }
    } catch {
      throw notFound();
    }
    if (body === undefined) {
      throw response.status === 404 ? didUrlResourceNotFound() : notFound();
    }
    return { contentType: response.headers.get('content-type'), body };
  } finally {
    clearTimeout(timer);
    discardBody(response);
  }
}

/**
 * did:webvh の DID URL を解決・dereference する。
 *
 * DID Log の検証は `resolveDidWebVhWithMetadata` と同じ。失効した版は拒否する。
 *
 * @param didUrl DID または DID URL（`?versionId=` / `?versionTime=` / `?versionNumber=`、path、fragment）。
 * @throws DID URL が不正・path と fragment の併用・fragment が複数に当たる・サービスの endpoint が非対応の場合
 *         （VericertsError、code `2001`）。指定した版や fragment が無い・版指定がどの版にも当たり得ない・DID Log や
 *         path のリソースを取得できない場合（code `2003`、仕様の `notFound`）。版・fragment・path のリソースが無い
 *         （404）場合は `context.reason: 'resource_not_found'` が付き、取得失敗と区別できる。
 */
export async function dereferenceDidWebVh(
  didUrl: string,
  options?: WebVhDereferenceOptions,
): Promise<WebVhDereferenceResult> {
  const { did, path, query, fragment } = parseDidWebVhUrl(didUrl);
  // 取得したリソースの中の fragment は SDK が解釈できないので、黙って無視せず拒否する。
  if (path !== undefined && fragment !== undefined) {
    throw invalid();
  }
  const fetchFn = options
    ? nonObjectPrototypeProperty<typeof fetch>(options, 'fetchFn')
    : undefined;
  const { document, metadata } = await resolveWithHooks(
    did,
    { ...query, ...(fetchFn === undefined ? {} : { fetchFn }) },
    undefined,
    undefined,
    {
      allowInvalidLaterEntries: allowsInvalidLaterEntries(options),
      missingVersionIsNotFound: true,
    },
  );
  if (fragment !== undefined) {
    return selectFragment(document, did, fragment, metadata);
  }
  if (path === undefined) {
    return { kind: 'document', document, metadata };
  }
  const url = resourceUrl(document, did, path);
  const resource = await fetchResource(
    url,
    path === '/whois' ? 'application/vp' : '*/*',
    fetchFn ?? fetch,
  );
  return { kind: 'resource', url, ...resource, metadata };
}
