/**
 * resolveDidWebVh / resolveDidWebVhWithMetadata の「指定した版が無い」（`2003` + `resource_not_found`）と、
 * 版指定の不正・取得失敗・検証失敗との区別。
 */

import { describe, expect, it } from 'bun:test';
import { ErrorCodes, type VericertsError } from '../../../../errors.js';
import { resolveDidWebVh, resolveDidWebVhWithMetadata } from '../../method-webvh.js';
import { signedGenesis } from '../v1/log-builders.js';
import { toJsonl } from '../webvh-fixtures.js';

const { did, genesis } = signedGenesis({ versionTime: '2001-01-01T00:00:00Z' });

/** `body` を DID Log として返す fetch。 */
function serve(body: string, status = 200): typeof fetch {
  return (async () =>
    new Response(body, {
      status,
      headers: { 'content-type': 'text/jsonl' },
    })) as unknown as typeof fetch;
}

describe.each([
  ['resolveDidWebVh', resolveDidWebVh],
  ['resolveDidWebVhWithMetadata', resolveDidWebVhWithMetadata],
] as const)('%s: 版指定のエラーコード', (_name, resolve) => {
  /** 解決の結果を `[code, context.reason]` にする。 */
  const run = (selector: object, fetchFn = serve(toJsonl([genesis]))) =>
    resolve(did, { ...selector, fetchFn }).then(
      () => 'resolved',
      (error: VericertsError) => [error.code, error.context?.reason],
    );

  it.each([
    { versionId: `2-Qm${'W'.repeat(44)}` },
    { versionNumber: 2 },
    { versionNumber: 0 },
    { versionTime: '2000-12-31T23:59:59Z' },
  ])('無い版 %j は 2003 の resource_not_found', async (selector) => {
    expect(await run(selector)).toEqual([ErrorCodes.DID_NOT_FOUND, 'resource_not_found']);
  });

  it.each([
    { versionId: '' },
    { versionId: 1 },
    { versionNumber: -1 },
    { versionNumber: 1.5 },
    { versionNumber: Number.NaN },
    { versionNumber: '2' },
    { versionTime: 'yesterday' },
    { versionNumber: 2, versionId: genesis.versionId },
  ])('版指定の不正 %j は 2001 のまま', async (selector) => {
    expect(await run(selector)).toEqual([ErrorCodes.INVALID_DID, undefined]);
  });

  it('DID Log の取得失敗は reason の無い 2003', async () => {
    expect(await run({ versionNumber: 2 }, serve('', 503))).toEqual([
      ErrorCodes.DID_NOT_FOUND,
      undefined,
    ]);
  });

  it('無い版を指定しても、ログの検証失敗は 2001', async () => {
    const tampered = toJsonl([{ ...genesis, proof: [] }]);
    expect(await run({ versionNumber: 2 }, serve(tampered))).toEqual([
      ErrorCodes.INVALID_DID,
      undefined,
    ]);
  });
});
