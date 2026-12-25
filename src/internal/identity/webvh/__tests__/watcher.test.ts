/**
 * watcher からの読み取り（`GET /log?scid=` / `GET /witness?scid=`）。応答は未信頼入力として検証する。
 */

import { describe, expect, it } from 'bun:test';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { MAX_DOCUMENT_BYTES } from '../../../http/body-limit.js';
import { parseWebVh } from '../codec.js';
import { resolveDidWebVhFromWatcher } from '../method-webvh.js';
import { INVALID_DID, signedGenesis, witnessKey, witnessProofFor } from './v1/log-builders.js';
import { toJsonl } from './webvh-fixtures.js';

const NOT_FOUND = new VericertsError(ErrorCodes.DID_NOT_FOUND);
const WATCHER = 'https://watcher.example.org/api/';

interface Reply {
  readonly body: string;
  readonly contentType?: string;
  readonly status?: number;
}

function watcher(replies: { log: Reply; witness?: Reply }) {
  const requested: string[] = [];
  const fetchFn = (async (url: string) => {
    requested.push(url);
    const isWitness = url.includes('/witness?');
    const reply = isWitness ? replies.witness : replies.log;
    return new Response(reply?.body ?? '', {
      status: reply === undefined ? 404 : (reply.status ?? 200),
      headers: {
        'content-type': reply?.contentType ?? (isWitness ? 'application/json' : 'text/jsonl'),
      },
    });
  }) as unknown as typeof fetch;
  return { requested, fetchFn };
}

describe('resolveDidWebVhFromWatcher', () => {
  const { did, genesis } = signedGenesis({ domain: 'example.com' });
  const scid = parseWebVh(did).scid;
  const log = { body: toJsonl([genesis]) };

  it('GET /log?scid= を取得して検証し、DID の場所には接続しない', async () => {
    const { requested, fetchFn } = watcher({ log });
    const { document, metadata } = await resolveDidWebVhFromWatcher(did, WATCHER, { fetchFn });
    expect(document.id).toBe(did);
    expect(metadata.versionId).toBe(genesis.versionId);
    expect(requested).toEqual([`https://watcher.example.org/api/log?scid=${scid}`]);
  });

  it.each([
    ['改ざんしたログ', toJsonl([{ ...genesis, versionTime: '2000-01-01T00:00:00Z' }])],
    ['proof の無いログ', toJsonl([{ ...genesis, proof: [] }])],
    ['別の DID のログ', toJsonl([signedGenesis({ domain: 'example.com' }).genesis])],
    ['JSON でない本文', '<html></html>'],
  ])('%s は拒否する', async (_name, body) => {
    const { fetchFn } = watcher({ log: { body } });
    await expect(resolveDidWebVhFromWatcher(did, WATCHER, { fetchFn })).rejects.toThrow(
      INVALID_DID,
    );
  });

  it.each([
    ['400', { body: '', status: 400 }],
    ['404', { body: '', status: 404 }],
    ['不正な Content-Type', { ...log, contentType: 'text/html' }],
    ['上限超過', { body: 'x'.repeat(MAX_DOCUMENT_BYTES + 1) }],
  ])('%s は 2003', async (_name, reply) => {
    const { fetchFn } = watcher({ log: reply });
    await expect(resolveDidWebVhFromWatcher(did, WATCHER, { fetchFn })).rejects.toThrow(NOT_FOUND);
  });

  it.each([
    'http://watcher.example.org',
    'https://127.0.0.1',
    'https://user@watcher.example.org',
    'https://watcher.example.org?x=1',
    'https://watcher.example.org#x',
    'not a url',
  ])('watcher URL %s は拒否し、取得しない', async (url) => {
    const { requested, fetchFn } = watcher({ log });
    await expect(resolveDidWebVhFromWatcher(did, url, { fetchFn })).rejects.toThrow(INVALID_DID);
    expect(requested).toEqual([]);
  });

  it('witness を要するログは GET /witness?scid= の proof（配列・単一項目の両形）で検証する', async () => {
    const witness = witnessKey();
    const witnessed = signedGenesis({
      witness: { threshold: 1, witnesses: [{ id: witness.id }] },
    });
    const item = {
      versionId: witnessed.genesis.versionId,
      proof: [await witnessProofFor(witnessed.genesis.versionId, witness)],
    };
    const logReply = { body: toJsonl([witnessed.genesis]) };
    for (const body of [JSON.stringify([item]), JSON.stringify(item)]) {
      const { requested, fetchFn } = watcher({ log: logReply, witness: { body } });
      await resolveDidWebVhFromWatcher(witnessed.did, WATCHER, { fetchFn });
      expect(requested[1]).toBe(
        `https://watcher.example.org/api/witness?scid=${parseWebVh(witnessed.did).scid}`,
      );
    }
    const otherProof = await witnessProofFor(genesis.versionId, witness);
    for (const body of ['[]', JSON.stringify([{ ...item, proof: [otherProof] }]), '{']) {
      const { fetchFn } = watcher({ log: logReply, witness: { body } });
      await expect(resolveDidWebVhFromWatcher(witnessed.did, WATCHER, { fetchFn })).rejects.toThrow(
        INVALID_DID,
      );
    }
    const missing = watcher({ log: logReply });
    await expect(
      resolveDidWebVhFromWatcher(witnessed.did, WATCHER, { fetchFn: missing.fetchFn }),
    ).rejects.toThrow(NOT_FOUND);
  });
});
