/**
 * DID URL の解決・dereference と、暗黙の `#files` / `#whois` サービス（did:webvh v1.0「DID URL Resolution」）。
 */

import { afterEach, describe, expect, it } from 'bun:test';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import {
  createParallelDidWeb,
  dereferenceDidWebVh,
  parseDidWebVhUrl,
  resolveDidWebVhWithMetadata,
} from '../method-webvh.js';
import { INVALID_DID, signedGenesis } from './v1/log-builders.js';
import { restoreFetch, toJsonl } from './webvh-fixtures.js';

afterEach(() => {
  restoreFetch();
});

const NOT_FOUND = new VericertsError(ErrorCodes.DID_NOT_FOUND);

/** ログと、`resources`（URL → 本文）を返す DID。 */
function host(
  options: Parameters<typeof signedGenesis>[0] = {},
  resources: Record<string, string> = {},
) {
  const { did, genesis } = signedGenesis({ domain: 'example.com', ...options });
  const requested: string[] = [];
  const fetchFn = (async (url: string) => {
    requested.push(url);
    if (url.endsWith('/did.jsonl')) {
      return new Response(toJsonl([genesis]), { headers: { 'content-type': 'text/jsonl' } });
    }
    const body = resources[url];
    return body === undefined
      ? new Response('', { status: 404 })
      : new Response(body, { headers: { 'content-type': 'application/vp' } });
  }) as unknown as typeof fetch;
  return {
    did,
    genesis,
    requested,
    deref: (suffix: string) => dereferenceDidWebVh(`${did}${suffix}`, { fetchFn }),
    fetchFn,
  };
}

const DOCUMENT = {
  '@context': ['https://www.w3.org/ns/did/v1'],
  verificationMethod: [
    { id: '#key-1', type: 'Multikey', controller: '{SCID}', publicKeyMultibase: 'z' },
  ],
  authentication: [
    { id: '#auth', type: 'Multikey', controller: '{SCID}', publicKeyMultibase: 'z' },
  ],
  assertionMethod: ['#key-1'],
  service: [{ id: '#linked', type: 'LinkedDomains', serviceEndpoint: 'https://example.org' }],
};

describe('暗黙の #files / #whois サービス', () => {
  it.each([
    [undefined, 'https://example.com/'],
    ['dids:issuer', 'https://example.com/dids/issuer/'],
  ])('path=%s では %s を指すサービスを補い、ログの state は変えない', async (path, root) => {
    const { did, genesis, fetchFn } = host(path === undefined ? {} : { path });
    const { document } = await resolveDidWebVhWithMetadata(did, { fetchFn });
    expect(document.service).toEqual([
      { id: `${did}#files`, type: 'relativeRef', serviceEndpoint: root },
      {
        '@context': 'https://identity.foundation/linked-vp/contexts/v1',
        id: `${did}#whois`,
        type: 'LinkedVerifiablePresentation',
        serviceEndpoint: `${root}whois.vp`,
      } as never,
    ]);
    expect(genesis.state.service).toBeUndefined();
  });

  it.each(['#files', '{SCID}#whois'])('明示の %s があれば、その id は補わない', async (id) => {
    const absolute = id.startsWith('{SCID}');
    const { did, fetchFn } = host({
      document: {
        ...DOCUMENT,
        service: [
          {
            id: absolute ? `did:webvh:{SCID}:example.com#whois` : id,
            type: 'x',
            serviceEndpoint: 'https://files.example.org/base',
          },
        ],
      },
    });
    const { document } = await resolveDidWebVhWithMetadata(did, { fetchFn });
    expect(document.service).toHaveLength(2);
    expect(document.service?.[0]?.serviceEndpoint).toBe('https://files.example.org/base');
  });
});

describe('dereferenceDidWebVh: fragment', () => {
  it('検証メソッド（relationship への埋め込みを含む）とサービスを返す', async () => {
    const { deref } = host({ document: DOCUMENT });
    for (const [fragment, id] of [
      ['#key-1', '#key-1'],
      ['#auth', '#auth'],
    ]) {
      const result = await deref(fragment as string);
      expect(result.kind).toBe('verificationMethod');
      expect(result.kind === 'verificationMethod' && result.verificationMethod.id).toBe(
        id as string,
      );
    }
    const service = await deref('#linked');
    expect(service.kind === 'service' && service.service.type).toBe('LinkedDomains');
    const files = await deref('#files');
    expect(files.kind === 'service' && files.service.serviceEndpoint).toBe('https://example.com/');
  });

  it('存在しない fragment は 2003、複数に当たる fragment は 2001', async () => {
    const { deref } = host({
      document: {
        ...DOCUMENT,
        service: [{ id: '#key-1', type: 'x', serviceEndpoint: 'https://example.org' }],
      },
    });
    await expect(deref('#missing')).rejects.toThrow(NOT_FOUND);
    await expect(deref('#key-1')).rejects.toThrow(INVALID_DID);
  });
});

describe('暗黙サービスと件数上限', () => {
  const services = (count: number) =>
    Array.from({ length: count }, (_, i) => ({
      id: `#s${i}`,
      type: 'x',
      serviceEndpoint: 'https://example.org',
    }));

  it('足した後に上限（256）を超える文書は返さない', async () => {
    const atLimit = host({ document: { ...DOCUMENT, service: services(254) } });
    const { document } = await resolveDidWebVhWithMetadata(atLimit.did, {
      fetchFn: atLimit.fetchFn,
    });
    expect(document.service).toHaveLength(256);
    const over = host({ document: { ...DOCUMENT, service: services(255) } });
    await expect(resolveDidWebVhWithMetadata(over.did, { fetchFn: over.fetchFn })).rejects.toThrow(
      new VericertsError(ErrorCodes.DID_DOC_INVALID),
    );
    expect(() => createParallelDidWeb({ log: [over.genesis] })).toThrow(
      new VericertsError(ErrorCodes.DID_DOC_INVALID),
    );
  });
});

describe('dereferenceDidWebVh: 版指定', () => {
  it.each([
    '?versionNumber=0',
    '?versionNumber=2',
    '?versionId=1-invalid',
    '?versionTime=2000-01-01T00:00:00Z',
    '?versionNumber=1&versionId=1-invalid',
  ])('どの版にも当たらない %s は 2003', async (suffix) => {
    const { deref } = host();
    await expect(deref(suffix)).rejects.toThrow(NOT_FOUND);
  });
});

describe('dereferenceDidWebVh: 不在と取得失敗の区別（context.reason）', () => {
  const reasonOf = (promise: Promise<unknown>) =>
    promise.then(
      () => 'resolved',
      (error: VericertsError) => [error.code, error.context?.reason],
    );
  const ABSENT = [NOT_FOUND.code, 'resource_not_found'];

  it.each([
    '?versionNumber=0',
    '?versionNumber=2',
    '#missing',
    '/missing.json',
    '/whois',
  ])('無いもの %s は resource_not_found', async (suffix) => {
    const { deref } = host();
    expect(await reasonOf(deref(suffix))).toEqual(ABSENT);
  });

  it('DID Log や path のリソースの取得失敗には reason を付けない', async () => {
    const { did, genesis } = signedGenesis({ domain: 'example.com' });
    const failing = (serveLog: boolean) =>
      (async (url: string) =>
        serveLog && url.endsWith('/did.jsonl')
          ? new Response(toJsonl([genesis]), { headers: { 'content-type': 'text/jsonl' } })
          : new Response('', { status: 503 })) as unknown as typeof fetch;
    for (const [suffix, serveLog] of [
      ['', false],
      ['/a.txt', true],
    ] as const) {
      const promise = dereferenceDidWebVh(`${did}${suffix}`, { fetchFn: failing(serveLog) });
      expect(await reasonOf(promise)).toEqual([NOT_FOUND.code, undefined]);
    }
  });
});

describe('dereferenceDidWebVh: path', () => {
  it.each([
    [{}, '/governance/issuers.json', 'https://example.com/governance/issuers.json'],
    [{ path: 'dids:issuer' }, '/a.txt', 'https://example.com/dids/issuer/a.txt'],
    [{}, '/whois', 'https://example.com/whois.vp'],
    [{ path: 'dids:issuer' }, '/whois', 'https://example.com/dids/issuer/whois.vp'],
  ])('%j の %s は %s を取得する', async (options, path, url) => {
    const { deref } = host(options, { [url]: 'body' });
    const result = await deref(path);
    expect(result.kind).toBe('resource');
    if (result.kind === 'resource') {
      expect(result.url).toBe(url);
      expect(new TextDecoder().decode(result.body)).toBe('body');
      expect(result.contentType).toBe('application/vp');
    }
  });

  it('明示の #files / #whois サービスが優先する', async () => {
    const { deref } = host(
      {
        document: {
          ...DOCUMENT,
          service: [
            { id: '#files', type: 'relativeRef', serviceEndpoint: 'https://cdn.example.org/base/' },
            { id: '#whois', type: 'x', serviceEndpoint: 'https://cdn.example.org/me.vp' },
          ],
        },
      },
      { 'https://cdn.example.org/base/a.txt': 'a', 'https://cdn.example.org/me.vp': 'vp' },
    );
    const file = await deref('/a.txt');
    const whois = await deref('/whois');
    expect(file.kind === 'resource' && file.url).toBe('https://cdn.example.org/base/a.txt');
    expect(whois.kind === 'resource' && whois.url).toBe('https://cdn.example.org/me.vp');
  });

  it('リソースが無い（404）場合は 2003', async () => {
    const { deref } = host();
    await expect(deref('/missing.json')).rejects.toThrow(NOT_FOUND);
    await expect(deref('/whois')).rejects.toThrow(NOT_FOUND);
  });

  it.each([
    'http://example.org/',
    'ipfs://example',
    'https://example.org/?q=1',
    { uri: 'https://example.org/' },
  ])('#files の endpoint が %j の場合は拒否し、取得しない', async (serviceEndpoint) => {
    const { deref, requested } = host({
      document: {
        ...DOCUMENT,
        service: [
          { id: '#files', type: 'relativeRef', serviceEndpoint: serviceEndpoint as string },
        ],
      },
    });
    await expect(deref('/a.txt')).rejects.toThrow(INVALID_DID);
    expect(requested).toHaveLength(1);
  });

  it('非公開ホストの endpoint には接続しない', async () => {
    const { deref, requested } = host({
      document: {
        ...DOCUMENT,
        service: [{ id: '#whois', type: 'x', serviceEndpoint: 'https://127.0.0.1/me.vp' }],
      },
    });
    await expect(deref('/whois')).rejects.toThrow(NOT_FOUND);
    expect(requested).toHaveLength(1);
  });
});

describe('DID URL の構文', () => {
  const { did } = signedGenesis({ domain: 'example.com' });

  it('path / query / fragment に分ける', () => {
    expect(parseDidWebVhUrl(`${did}/a/b?versionNumber=2`)).toEqual({
      did,
      path: '/a/b',
      query: { versionNumber: 2 },
      fragment: undefined,
    });
    expect(parseDidWebVhUrl(`${did}?versionTime=2000-01-01T00:00:00+00:00#k`)).toEqual({
      did,
      path: undefined,
      query: { versionTime: '2000-01-01T00:00:00+00:00' },
      fragment: 'k',
    });
  });

  it.each([
    '?',
    '?foo=1',
    '?versionId=',
    '?versionId',
    '?versionNumber=01',
    '?versionNumber=-1',
    '?versionNumber=1.5',
    '?versionTime=yesterday',
    '?versionNumber=1&versionNumber=1',
    '?versionNumber=1&versionTime=yesterday',
    '?versionNumber=1&foo=2',
    '#',
    '#a#b',
    '/',
    '//x',
    '/..',
    '/a/../b',
    '/%2e%2e/secret',
    '/a%2Fb',
    '/a%5Cb',
    '/a%00b',
    '/%FF',
    '/a b',
    '/a\\b',
  ])('%s は拒否し、取得しない', async (suffix) => {
    let fetched = 0;
    const fetchFn = (async () => {
      fetched += 1;
      return new Response('', { status: 404 });
    }) as unknown as typeof fetch;
    await expect(dereferenceDidWebVh(`${did}${suffix}`, { fetchFn })).rejects.toThrow(INVALID_DID);
    expect(fetched).toBe(0);
  });

  it('path と fragment の併用は拒否する', async () => {
    await expect(dereferenceDidWebVh(`${did}/a#b`)).rejects.toThrow(INVALID_DID);
  });
});
