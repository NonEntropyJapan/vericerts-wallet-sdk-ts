/**
 * did:webvh v1.0 の暗黙サービス `#files` / `#whois`。
 *
 * spec: DIF didwebvh v1.0「DID URL Resolution」。解決結果の DID Document と、並列 did:web の生成
 * （「Publishing a Parallel did:web DID」2.）で、同じ id（`#files` / `<did>#files` など）の明示サービスが無ければ補う。
 * 明示サービスは常に優先する。DID Log の `state` は変えない。
 *
 * `did:webvh:2.0`（v2.0-alpha）はこの暗黙サービスを廃止し、`PathHandler` サービスに置き換える方向で検討中
 * （`docs/webvh-spec-tracking.md`）。SDK は `did:webvh:1.0` だけを受理するので、常に補う。
 */

import { ownProperty } from '../../prototype-safety/own-property.js';
import type { DIDDocument, Service } from '../did.js';
import { servicesOf } from '../did-document-read.js';
import { parseWebVh, webVhLogUrl } from './did-url.js';

/** linked-vp の JSON-LD コンテキスト（仕様の `#whois` 既定サービス）。 */
const LINKED_VP_CONTEXT = 'https://identity.foundation/linked-vp/contexts/v1';

/**
 * DID の場所を指す HTTPS ディレクトリ URL（末尾 `/` あり、`.well-known` なし）。
 *
 * @param did did:webvh 文字列。
 */
function webVhRootUrl(did: string): string {
  return webVhLogUrl(parseWebVh(did)).replace(/(?:\.well-known\/)?did\.jsonl$/, '');
}

/**
 * 暗黙の `#files` / `#whois` サービスを補った DID Document を返す（補うものが無ければ入力のまま）。
 *
 * @param document `did` の DID Document。
 * @param did `document.id` の did:webvh 文字列。
 */
export function withImplicitServices(document: DIDDocument, did: string): DIDDocument {
  const services = servicesOf(document);
  const declared = new Set(services.map((service) => ownProperty<unknown>(service, 'id')));
  const missing = (name: string) => !declared.has(`#${name}`) && !declared.has(`${did}#${name}`);
  const added: Service[] = [];
  if (missing('files')) {
    added.push({ id: `${did}#files`, type: 'relativeRef', serviceEndpoint: webVhRootUrl(did) });
  }
  if (missing('whois')) {
    const whois = {
      '@context': LINKED_VP_CONTEXT,
      id: `${did}#whois`,
      type: 'LinkedVerifiablePresentation',
      serviceEndpoint: `${webVhRootUrl(did)}whois.vp`,
    };
    added.push(whois);
  }
  return added.length === 0 ? document : { ...document, service: [...services, ...added] };
}
