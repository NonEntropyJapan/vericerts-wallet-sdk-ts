/**
 * did:webvh の解決スイート（`decentralized-identity/didwebvh-test-suite` の Python 実装の `resolver-suite.json`）との照合。
 * DID URL の版指定と、後続が不正なログのオプトイン解決。出典と期待値との差分は `didwebvh-test-suite/README.md`。
 */

import { afterEach, describe, expect, it } from 'bun:test';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ErrorCodes, VericertsError } from '../../../../errors.js';
import { parseDidWebVhUrl } from '../../did-url-parse.js';
import { dereferenceDidWebVh } from '../../method-webvh.js';
import { INVALID_DID } from '../v1/log-builders.js';
import { restoreFetch } from '../webvh-fixtures.js';

afterEach(() => {
  restoreFetch();
});

const ROOT = join(import.meta.dir, 'didwebvh-test-suite', 'resolver-suite');

interface SuiteCase {
  readonly log: string;
  readonly did_url: string;
  readonly status: 'ok' | 'error';
  readonly didDocumentMetadata?: Record<string, unknown>;
  readonly didResolutionMetadata?: { readonly error: 'notFound' | 'invalidDid' };
}

/** スイートの `error` に対応する SDK のエラー。 */
const ERRORS = {
  notFound: new VericertsError(ErrorCodes.DID_NOT_FOUND),
  invalidDid: INVALID_DID,
};

const CASES = JSON.parse(readFileSync(join(ROOT, 'resolver-suite.json'), 'utf8')) as SuiteCase[];
/** 後続が不正なログ。 */
const BROKEN_LOGS = ['missing-proof', 'invalid-json', 'missing-witness'];

/** ログ（と witness ファイル）を返す fetch。 */
function hostOf(log: string): typeof fetch {
  return (async (input: string) => {
    const witness = input.endsWith('/did-witness.json');
    const path = join(ROOT, 'logs', log, witness ? 'did-witness.json' : 'did.jsonl');
    return existsSync(path)
      ? new Response(readFileSync(path, 'utf8'), {
          headers: { 'content-type': witness ? 'application/json' : 'text/jsonl' },
        })
      : new Response('', { status: 404 });
  }) as unknown as typeof fetch;
}

async function resolve(c: SuiteCase, allowInvalidLaterEntries: boolean) {
  const result = await dereferenceDidWebVh(c.did_url, {
    fetchFn: hostOf(c.log),
    allowInvalidLaterEntries,
  });
  if (result.kind !== 'document') {
    throw new Error('DID Document を返すはず');
  }
  return result;
}

/** 期待するメタデータ（`versionNumber` は SDK のメタデータに無いので `versionId` から比べる）。 */
function expectMetadata(metadata: object, c: SuiteCase): void {
  const { versionNumber, ...expected } = c.didDocumentMetadata as Record<string, unknown>;
  // 仕様の `updated` は最後の有効な版の時刻。suite は承認の無い 3 版目の時刻を期待している（README の差分）。
  if (c.log === 'missing-witness') {
    expect(expected.updated).toBe('2000-01-01T12:03:00Z');
    expected.updated = '2000-01-01T12:02:00Z';
  }
  expect(metadata).toMatchObject(expected);
  expect((metadata as { versionId: string }).versionId.startsWith(`${versionNumber}-`)).toBe(true);
}

const named = (cases: readonly SuiteCase[]) =>
  cases.map((c) => [`${c.log}: ${c.did_url.replace(/^did:webvh:[^:?]+:/, '')}`, c] as const);

describe('resolver-suite: 版指定の解決（オプトイン指定あり）', () => {
  it.each(named(CASES.filter((c) => c.status === 'ok')))('%s', async (_name, c) => {
    const { document, metadata } = await resolve(c, true);
    expect(document.id).toBe(parseDidWebVhUrl(c.did_url).did);
    expectMetadata(metadata, c);
    const laterInvalid = BROKEN_LOGS.includes(c.log) ? { versionNumber: 3 } : undefined;
    expect(metadata.laterInvalidEntry).toEqual(laterInvalid);
  });

  it.each(named(CASES.filter((c) => c.status === 'error')))('%s は拒否する', async (_name, c) => {
    const error = c.didResolutionMetadata?.error as keyof typeof ERRORS;
    await expect(resolve(c, true)).rejects.toThrow(ERRORS[error]);
  });
});

describe('resolver-suite: 既定は、不正なエントリを含むログ全体を拒否する', () => {
  it.each(named(CASES.filter((c) => BROKEN_LOGS.includes(c.log))))('%s', async (_name, c) => {
    await expect(resolve(c, false)).rejects.toThrow(INVALID_DID);
  });

  it('suite の全ケースを照合している', () => {
    expect(CASES).toHaveLength(22);
    expect(CASES.every((c) => c.status === 'ok' || c.didResolutionMetadata !== undefined)).toBe(
      true,
    );
  });

  it('不正なエントリの無いログは、オプトインしなくても版指定で解決できる', async () => {
    for (const c of CASES.filter((item) => item.log === 'short' && item.status === 'ok')) {
      const { metadata } = await resolve(c, false);
      expectMetadata(metadata, c);
      expect(metadata.laterInvalidEntry).toBeUndefined();
    }
  });
});
