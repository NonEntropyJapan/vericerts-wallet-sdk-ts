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

/** 検証メソッド・相対参照・絶対参照・別名を持つ DID Document。 */
const documentFor = (suffix: string) => {
  const self = `did:webvh:{SCID}:${suffix}`;
  return {
    '@context': ['https://www.w3.org/ns/did/v1'],
    controller: self,
    verificationMethod: [
      { id: `${self}#key-1`, type: 'Multikey', controller: self, publicKeyMultibase: 'z' },
    ],
    authentication: [`${self}#key-1`],
    assertionMethod: ['#key-1'],
    alsoKnownAs: [`did:web:${suffix}`, 'https://example.org/me', 'https://example.org/me'],
  };
};

describe('createParallelDidWeb', () => {
  it.each([
    ['example.com', undefined, 'https://example.com/.well-known/did.json'],
    ['example.com%3A8443', 'dids:issuer', 'https://example.com:8443/dids/issuer/did.json'],
  ])('%s (path=%s) の did.json と配置 URL を作る', async (domain, path, url) => {
    const suffix = path === undefined ? domain : `${domain}:${path}`;
    const { key, did, genesis } = signedGenesis({
      domain,
      ...(path === undefined ? {} : { path }),
      document: documentFor(suffix),
    });
    // `createDidWebVh` は `alsoKnownAs` を state に載せないので、次版で追加する。
    const { alsoKnownAs } = documentFor(suffix);
    const second = appendSigned([genesis], key, {
      state: { ...genesis.state, alsoKnownAs: alsoKnownAs.map((a) => a.replace('{SCID}', did)) },
    });
    const web = `did:web:${suffix}`;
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

  it('did:web の構文で表せないドメイン（パーセントエンコード）は拒否する', () => {
    const { genesis } = signedGenesis({ domain: 'b%C3%BCcher.example.com' });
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
