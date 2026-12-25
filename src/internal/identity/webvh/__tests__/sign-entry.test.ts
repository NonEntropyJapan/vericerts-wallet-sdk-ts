/**
 * ログエントリへの proof 付与（`signDidWebVhLogEntry`）と `did.jsonl` の文字列化。
 */

import { afterEach, describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ed25519 } from '@noble/curves/ed25519.js';
import { parseDidLog, updateKeyHash, type WebVhLogEntry } from '../codec.js';
import {
  createDidWebVh,
  signDidWebVhLogEntry,
  stringifyDidWebVhLog,
  updateDidWebVh,
} from '../method-webvh.js';
import { multikeyFromVerificationMethod } from '../proof.js';
import { loadCases, scenarios, type VectorCase } from './conformance/vector-fixtures.js';
import { INVALID_DID, resolveLog, resolveWithWitnessFile } from './v1/log-builders.js';
import { generateKey, keyFromSeed, restoreFetch, type TestKey } from './webvh-fixtures.js';

afterEach(() => {
  restoreFetch();
});

const signerOf = (key: TestKey) => ({
  publicKeyMultibase: key.multikey,
  sign: (hashData: Uint8Array) => ed25519.sign(hashData, key.secretKey),
});

/** 公式ベクタの `script.yaml` が列挙するシードの鍵（全シナリオ）。 */
const SUITE_KEYS = new Map(
  scenarios()
    .flatMap((scenario) => {
      const path = join(
        import.meta.dir,
        'conformance/didwebvh-test-suite/vectors',
        scenario,
        'script.yaml',
      );
      return [...readFileSync(path, 'utf8').matchAll(/seed:\s*"([0-9a-f]{64})"/g)];
    })
    .map((match) => {
      const key = keyFromSeed(Uint8Array.from(Buffer.from(match[1] as string, 'hex')));
      return [key.multikey, key] as const;
    }),
);

function unsigned(entry: WebVhLogEntry): WebVhLogEntry {
  const { proof: _proof, ...rest } = entry;
  return rest as WebVhLogEntry;
}

/** 解決結果（拒否なら `'rejected'`）。 */
async function outcome(c: VectorCase, log: readonly WebVhLogEntry[], did: string) {
  try {
    return await resolveWithWitnessFile(did, log, c.witnessText).result;
  } catch (error) {
    expect((error as { code: string }).code).toBe(INVALID_DID.code);
    return 'rejected';
  }
}

describe('公式ベクタのログを、proof を外して SDK で再署名する', () => {
  it.each(
    loadCases()
      .filter((c) => !c.negative)
      .map((c) => [`${c.scenario}/${c.implementation}`, c] as const),
  )('%s: 同じ解決結果になる', async (_name, c) => {
    const original = parseDidLog(c.logText);
    const resigned: WebVhLogEntry[] = [];
    for (const entry of original) {
      const method = (entry.proof as NonNullable<WebVhLogEntry['proof']>)[0]?.verificationMethod;
      const key = SUITE_KEYS.get(multikeyFromVerificationMethod(method as string));
      expect(key).toBeDefined();
      resigned.push(
        await signDidWebVhLogEntry({
          entry: unsigned(entry),
          previousLog: resigned,
          signer: signerOf(key as TestKey),
        }),
      );
    }
    const dids = [...new Set(original.map((entry) => entry.state.id))];
    for (const did of dids) {
      expect(await outcome(c, resigned, did)).toEqual(await outcome(c, original, did));
    }
    expect(parseDidLog(stringifyDidWebVhLog(resigned))).toEqual(resigned);
  });
});

describe('signDidWebVhLogEntry', () => {
  const genesis = (options: Partial<Parameters<typeof createDidWebVh>[0]> = {}) => {
    const key = generateKey();
    return {
      key,
      ...createDidWebVh({ domain: 'example.com', updateKeys: [key.multikey], ...options }),
    };
  };

  it('署名した初版と次版を stringifyDidWebVhLog で出力し、そのまま解決できる', async () => {
    const { key, did, logEntry } = genesis();
    const first = await signDidWebVhLogEntry({ entry: logEntry, signer: signerOf(key) });
    const next = updateDidWebVh({ previousLog: [first], state: { ...first.state } });
    const second = await signDidWebVhLogEntry({
      entry: next,
      previousLog: [first],
      signer: signerOf(key),
    });
    const text = stringifyDidWebVhLog([first, second]);
    expect(text.endsWith('\n')).toBe(true);
    expect(text.trimEnd().split('\n')).toHaveLength(2);
    const { metadata } = await resolveLog(did, parseDidLog(text));
    expect(metadata.versionId).toBe(second.versionId);
  });

  it('事前コミット中は、当該版の updateKeys の鍵で署名する', async () => {
    const nextKey = generateKey();
    const { key, logEntry } = genesis({ nextKeyHashes: [updateKeyHash(nextKey.multikey)] });
    const first = await signDidWebVhLogEntry({ entry: logEntry, signer: signerOf(key) });
    const next = updateDidWebVh({
      previousLog: [first],
      state: { ...first.state },
      updateKeys: [nextKey.multikey],
      nextKeyHashes: [],
    });
    const options = { entry: next, previousLog: [first] };
    await expect(signDidWebVhLogEntry({ ...options, signer: signerOf(key) })).rejects.toThrow(
      INVALID_DID,
    );
    const signed = await signDidWebVhLogEntry({ ...options, signer: signerOf(nextKey) });
    expect(signed.proof).toHaveLength(1);
  });

  it('updateKeys に無い鍵では失敗する', async () => {
    const { logEntry } = genesis();
    await expect(
      signDidWebVhLogEntry({ entry: logEntry, signer: signerOf(generateKey()) }),
    ).rejects.toThrow(INVALID_DID);
  });

  it.each([
    ['署名が 63 バイト', () => new Uint8Array(63)],
    ['署名が 65 バイト', () => new Uint8Array(65)],
    ['検証できない 64 バイト', () => new Uint8Array(64)],
  ])('%s の場合は失敗する', async (_name, sign) => {
    const { key, logEntry } = genesis();
    await expect(
      signDidWebVhLogEntry({ entry: logEntry, signer: { publicKeyMultibase: key.multikey, sign } }),
    ).rejects.toThrow(INVALID_DID);
  });

  it('Ed25519 Multikey でない鍵は、署名コールバックを呼ぶ前に拒否する', async () => {
    const { logEntry } = genesis();
    let called = false;
    const sign = () => {
      called = true;
      return new Uint8Array(64);
    };
    await expect(
      signDidWebVhLogEntry({ entry: logEntry, signer: { publicKeyMultibase: 'z6Mk', sign } }),
    ).rejects.toThrow(INVALID_DID);
    expect(called).toBe(false);
  });

  it('proof 済みのエントリと、versionId が本体と合わないエントリは拒否する', async () => {
    const { key, logEntry } = genesis();
    const signed = await signDidWebVhLogEntry({ entry: logEntry, signer: signerOf(key) });
    for (const entry of [signed, { ...logEntry, versionTime: '2000-01-01T00:00:00Z' }]) {
      await expect(signDidWebVhLogEntry({ entry, signer: signerOf(key) })).rejects.toThrow(
        INVALID_DID,
      );
    }
  });

  it('stringifyDidWebVhLog は、空・proof なし・改ざんしたログを出力しない', async () => {
    const { key, logEntry } = genesis();
    const signed = await signDidWebVhLogEntry({ entry: logEntry, signer: signerOf(key) });
    for (const log of [[], [logEntry], [{ ...signed, state: { ...signed.state, extra: 1 } }]]) {
      expect(() => stringifyDidWebVhLog(log)).toThrow(INVALID_DID);
    }
  });
});
