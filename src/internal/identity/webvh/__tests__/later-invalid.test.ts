/**
 * 後続エントリが不正なログの、オプトインによる過去版の解決（`allowInvalidLaterEntries`）。
 * 公式の解決スイートとの照合は `conformance/resolver-suite.test.ts`。
 */

import { afterEach, describe, expect, it } from 'bun:test';
import type { WebVhLogEntry } from '../codec.js';
import { resolveDidWebVh, resolveDidWebVhWithMetadata } from '../method-webvh.js';
import {
  appendSigned,
  INVALID_DID,
  resolveLog,
  resolveWithWitnessFile,
  signedGenesis,
  witnessKey,
  witnessProofFor,
} from './v1/log-builders.js';
import { mockFetchOnce, restoreFetch, toJsonl } from './webvh-fixtures.js';

afterEach(() => {
  restoreFetch();
});

const at = (seconds: number) => `2001-01-01T00:00:${String(seconds).padStart(2, '0')}Z`;
const OPT_IN = { allowInvalidLaterEntries: true } as const;

/** 3 版のログ。3 版目は state を改ざんしてある。 */
function tampered() {
  const { key, did, genesis } = signedGenesis({ versionTime: at(0) });
  const second = appendSigned([genesis], key, { versionTime: at(10) });
  const third = appendSigned([genesis, second], key, { versionTime: at(20) });
  const broken = { ...third, state: { ...third.state, alsoKnownAs: ['did:example:evil'] } };
  return { key, did, genesis, second, third, log: [genesis, second, broken] as WebVhLogEntry[] };
}

describe('allowInvalidLaterEntries', () => {
  it('不正エントリより前の版だけを返し、メタデータで不正エントリの位置を示す', async () => {
    const { did, second, third, log } = tampered();
    const { metadata } = await resolveLog(did, log, { ...OPT_IN, versionNumber: 2 });
    expect(metadata.versionId).toBe(second.versionId);
    expect(metadata.updated).toBe(at(10));
    expect(metadata.laterInvalidEntry).toEqual({ versionNumber: 3 });
    for (const selector of [{ versionNumber: 3 }, { versionId: third.versionId }, {}]) {
      await expect(resolveLog(did, log, { ...OPT_IN, ...selector })).rejects.toThrow(INVALID_DID);
    }
  });

  it('versionTime は、次の版も検証できた版だけを返す', async () => {
    const { did, genesis, log } = tampered();
    const { metadata } = await resolveLog(did, log, { ...OPT_IN, versionTime: at(5) });
    expect(metadata.versionId).toBe(genesis.versionId);
    for (const versionTime of [at(10), at(15), at(30)]) {
      await expect(resolveLog(did, log, { ...OPT_IN, versionTime })).rejects.toThrow(INVALID_DID);
    }
  });

  it('不正エントリの後ろに正しい版が続いても採用しない', async () => {
    const { did, genesis, second, third } = tampered();
    const log = [genesis, { ...second, proof: [] }, third];
    const { metadata } = await resolveLog(did, log, { ...OPT_IN, versionNumber: 1 });
    expect(metadata.laterInvalidEntry).toEqual({ versionNumber: 2 });
    await expect(resolveLog(did, log, { ...OPT_IN, versionNumber: 3 })).rejects.toThrow(
      INVALID_DID,
    );
  });

  it('初版が不正なら、オプトインしても拒否する', async () => {
    const { did, genesis } = tampered();
    await expect(
      resolveLog(did, [{ ...genesis, proof: [] }], { ...OPT_IN, versionNumber: 1 }),
    ).rejects.toThrow(INVALID_DID);
  });

  it('上限超過は、不正エントリとして打ち切らずにログ全体を拒否する', async () => {
    const { did, genesis, second } = tampered();
    const proof = (second.proof as NonNullable<WebVhLogEntry['proof']>)[0];
    const oversized = { ...second, proof: Array.from({ length: 9 }, () => proof) };
    await expect(
      resolveLog(did, [genesis, oversized as WebVhLogEntry], { ...OPT_IN, versionNumber: 1 }),
    ).rejects.toThrow(INVALID_DID);
  });

  it('Object.prototype の汚染と resolveDidWebVh では有効にならない', async () => {
    const { did, log } = tampered();
    Object.defineProperty(Object.prototype, 'allowInvalidLaterEntries', {
      value: true,
      configurable: true,
    });
    try {
      mockFetchOnce(toJsonl(log));
      await expect(resolveDidWebVhWithMetadata(did, { versionNumber: 1 })).rejects.toThrow(
        INVALID_DID,
      );
    } finally {
      delete (Object.prototype as { allowInvalidLaterEntries?: boolean }).allowInvalidLaterEntries;
    }
    mockFetchOnce(toJsonl(log));
    await expect(resolveDidWebVh(did, { ...OPT_IN, versionNumber: 1 } as never)).rejects.toThrow(
      INVALID_DID,
    );
  });

  it('Object.prototype の汚染で、不正ログの受理や取得先の差し替えが起きない', async () => {
    const { did, log } = tampered();
    const requested: string[] = [];
    const fetchFn = (async (url: string) => {
      requested.push(url);
      return new Response(toJsonl(log), { headers: { 'content-type': 'text/jsonl' } });
    }) as unknown as typeof fetch;
    const polluted = {
      allowInvalidLaterEntries: true,
      missingVersionIsNotFound: true,
      source: { logUrl: 'https://attacker.example/did.jsonl', witnessUrl: 'x', witnessText: 'x' },
    };
    for (const [name, value] of Object.entries(polluted)) {
      Object.defineProperty(Object.prototype, name, { value, configurable: true });
    }
    try {
      for (const resolve of [resolveDidWebVh, resolveDidWebVhWithMetadata]) {
        await expect(resolve(did, { versionNumber: 1, fetchFn })).rejects.toThrow(INVALID_DID);
      }
    } finally {
      for (const name of Object.keys(polluted)) {
        delete (Object.prototype as Record<string, unknown>)[name];
      }
    }
    expect(requested).toHaveLength(2);
    expect(requested.every((url) => url.endsWith('/.well-known/did.jsonl'))).toBe(true);
  });

  it('witness の承認が無い版以降を打ち切り、初版が未承認なら拒否する', async () => {
    const witness = witnessKey();
    const { key, did, genesis } = signedGenesis({
      witness: { threshold: 1, witnesses: [{ id: witness.id }] },
    });
    const log = [genesis, appendSigned([genesis], key)];
    const approved = JSON.stringify([
      { versionId: genesis.versionId, proof: [await witnessProofFor(genesis.versionId, witness)] },
    ]);
    const { metadata } = await resolveWithWitnessFile(did, log, approved, {
      ...OPT_IN,
      versionNumber: 1,
    }).result;
    expect(metadata.laterInvalidEntry).toEqual({ versionNumber: 2 });
    await expect(
      resolveWithWitnessFile(did, log, '[]', { ...OPT_IN, versionNumber: 1 }).result,
    ).rejects.toThrow(INVALID_DID);
  });
});
