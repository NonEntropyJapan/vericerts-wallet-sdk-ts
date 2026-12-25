/**
 * 並列 did:web の DID Document の生成（did:webvh v1.0「Publishing a Parallel did:web DID」）。
 */

import { describe, expect, it } from 'bun:test';
import { resolveDidWeb } from '../../web/method-web.js';
import { parseWebVh } from '../codec.js';
import { createParallelDidWeb } from '../method-webvh.js';
import {
  appendSigned,
  INVALID_DID,
  signedGenesis,
  witnessKey,
  witnessProofFor,
} from './v1/log-builders.js';
import { forgeGenesis, generateKey, signEntry } from './webvh-fixtures.js';

/** 検証メソッド・相対参照・絶対参照・別名を持つ DID Document。 */
const documentFor = (suffix: string, webSuffix = suffix) => {
  const self = `did:webvh:{SCID}:${suffix}`;
  return {
    '@context': ['https://www.w3.org/ns/did/v1'],
    controller: self,
    verificationMethod: [
      { id: `${self}#key-1`, type: 'Multikey', controller: self, publicKeyMultibase: 'z' },
    ],
    authentication: [`${self}#key-1`],
    assertionMethod: ['#key-1'],
    alsoKnownAs: [`did:web:${webSuffix}`, 'https://example.org/me', 'https://example.org/me'],
  };
};

describe('createParallelDidWeb', () => {
  it.each([
    ['example.com', undefined, 'example.com', 'https://example.com/.well-known/did.json'],
    [
      'example.com%3A8443',
      'dids:issuer',
      'example.com%3A8443',
      'https://example.com:8443/dids/issuer/did.json',
    ],
    ['Example.com', undefined, 'Example.com', 'https://example.com/.well-known/did.json'],
    [
      'b%C3%BCcher.example.com',
      undefined,
      'xn--bcher-kva.example.com',
      'https://xn--bcher-kva.example.com/.well-known/did.json',
    ],
    [
      'B%c3%9cCHER.Example.com%3A8443',
      'dids:issuer',
      'xn--bcher-kva.example.com%3A8443',
      'https://xn--bcher-kva.example.com:8443/dids/issuer/did.json',
    ],
    // 分解形（NFD）は NFC で合成してから A-label にする。
    [
      'bu%CC%88cher.example.com',
      undefined,
      'xn--bcher-kva.example.com',
      'https://xn--bcher-kva.example.com/.well-known/did.json',
    ],
    // ZWJ は IDN の正当な文字（virama の後）。
    [
      '%E0%A4%95%E0%A5%8D%E2%80%8D%E0%A4%B7.example.com',
      undefined,
      'xn--11b2ezcw70k.example.com',
      'https://xn--11b2ezcw70k.example.com/.well-known/did.json',
    ],
    [
      'jp%E7%B4%8D%E8%B1%86.%E4%BE%8B.jp',
      undefined,
      'xn--jp-cd2fp15c.xn--fsq.jp',
      'https://xn--jp-cd2fp15c.xn--fsq.jp/.well-known/did.json',
    ],
  ])('%s (path=%s) の did.json と配置 URL を作る', async (domain, path, webDomain, url) => {
    const suffix = path === undefined ? domain : `${domain}:${path}`;
    const webSuffix = path === undefined ? webDomain : `${webDomain}:${path}`;
    const { key, did, genesis } = signedGenesis({
      domain,
      ...(path === undefined ? {} : { path }),
      document: documentFor(suffix, webSuffix),
    });
    // `createDidWebVh` は `alsoKnownAs` を state に載せないので、次版で追加する。
    const { alsoKnownAs } = documentFor(suffix, webSuffix);
    const second = appendSigned([genesis], key, {
      state: { ...genesis.state, alsoKnownAs: alsoKnownAs.map((a) => a.replace('{SCID}', did)) },
    });
    const web = `did:web:${webSuffix}`;
    const result = createParallelDidWeb({ log: [genesis, second] });
    expect(result.did).toBe(web);
    expect(result.url).toBe(url);
    expect(result.document.id).toBe(web);
    expect(result.document.controller).toBe(web);
    expect(result.document.verificationMethod[0]?.id).toBe(`${web}#key-1`);
    expect(result.document.verificationMethod[0]?.controller).toBe(web);
    expect(result.document.authentication).toEqual([`${web}#key-1`]);
    expect(result.document.assertionMethod).toEqual(['#key-1']);
    expect(result.document.alsoKnownAs).toEqual(['https://example.org/me', did]);
    expect(result.document.service?.map((s) => s.id)).toEqual([`${web}#files`, `${web}#whois`]);
    expect(second.state.id).toBe(did);

    const fetchFn = (async () =>
      new Response(JSON.stringify(result.document), {
        headers: { 'content-type': 'application/did+json' },
      })) as unknown as typeof fetch;
    expect((await resolveDidWeb(web, { fetchFn })).id).toBe(web);
  });

  it('alsoKnownAs が無ければ追加し、最新版から作る', () => {
    const { key, did, genesis } = signedGenesis({ domain: 'example.com' });
    const second = appendSigned([genesis], key, {
      state: { ...genesis.state, assertionMethod: ['#new'] },
    });
    const { document } = createParallelDidWeb({ log: [genesis, second] });
    expect(document.alsoKnownAs).toEqual([did]);
    expect(document.assertionMethod).toEqual(['#new']);
    expect(document.id).toBe(`did:web:example.com`);
    expect(parseWebVh(did).domain).toBe('example.com');
  });

  it('失効・改ざん・proof なし・空のログは拒否する', () => {
    const { key, genesis } = signedGenesis({ domain: 'example.com' });
    const deactivated = appendSigned([genesis], key, { deactivated: true });
    for (const log of [
      [genesis, deactivated],
      [{ ...genesis, versionTime: '2000-01-01T00:00:00Z' }],
      [{ ...genesis, proof: [] }],
      [],
    ]) {
      expect(() => createParallelDidWeb({ log })).toThrow(INVALID_DID);
    }
  });

  it('IDN の場所は、同じ文字列で始まる別の場所の参照を A-label にしない', () => {
    const domain = 'b%C3%BCcher.example.com';
    const others = [`${domain}.au`, `${domain}%3A8443`];
    const { key, genesis } = signedGenesis({ domain });
    const { scid } = parseWebVh(genesis.state.id);
    const second = appendSigned([genesis], key, {
      state: { ...genesis.state, alsoKnownAs: others.map((o) => `did:webvh:${scid}:${o}`) },
    });
    const { document } = createParallelDidWeb({ log: [genesis, second] });
    expect(document.alsoKnownAs).toEqual([...others.map((o) => `did:web:${o}`), genesis.state.id]);
  });

  it.each([
    ['ASCII のパーセントエンコード', '%65xample.com'],
    ['全角英字（ASCII に写る）', '%EF%BD%85xample.com'],
    ['soft hyphen（除去されて ASCII になる）', 'exa%C2%ADmple.com'],
    ['全角文字で綴った A-label', '%EF%BD%98n--bcher-kva.example.com'],
    ['soft hyphen を挟んだ A-label', 'x%C2%ADn--bcher-kva.example.com'],
    ['全角英字が混ざる IDN', '%EF%BD%82%C3%BCcher.example.com'],
    ['soft hyphen が混ざる IDN', 'b%C3%BC%C2%ADcher.example.com'],
    ['全角ドット（ラベル区切りに写る）', 'b%C3%BCcher%E3%80%82example.example.com'],
    ['全角数字の IPv4', '%EF%BC%91%EF%BC%92%EF%BC%97.0.0.1'],
    ['IPv4', '127.0.0.1'],
    ['制御文字', 'exa%00mple.com'],
    ['空白', 'b%C3%BC%20cher.example.com'],
    ['区切り文字', 'b%C3%BC%2Fcher.example.com'],
    ['不正な UTF-8', 'b%C3.example.com'],
    ['小文字の %3a', 'b%C3%BCcher.example.com%3a8443'],
  ])('署名が正しくても非正規・不正なホスト（%s）は拒否する', (_, domain) => {
    const key = generateKey();
    const { entry } = forgeGenesis({ key, domain });
    expect(() => createParallelDidWeb({ log: [signEntry(entry, key)] })).toThrow(INVALID_DID);
  });

  it('path のパーセントエンコードは拒否する', () => {
    const { genesis } = signedGenesis({ domain: 'b%C3%BCcher.example.com', path: '%C3%BC' });
    expect(() => createParallelDidWeb({ log: [genesis] })).toThrow(INVALID_DID);
  });

  it('witness を要するログは、承認のある witnessFile が必須', async () => {
    const witness = witnessKey();
    const { genesis } = signedGenesis({
      domain: 'example.com',
      witness: { threshold: 1, witnesses: [{ id: witness.id }] },
    });
    expect(() => createParallelDidWeb({ log: [genesis] })).toThrow(INVALID_DID);
    const witnessFile = [
      { versionId: genesis.versionId, proof: [await witnessProofFor(genesis.versionId, witness)] },
    ];
    expect(createParallelDidWeb({ log: [genesis], witnessFile }).did).toBe('did:web:example.com');
  });
});
