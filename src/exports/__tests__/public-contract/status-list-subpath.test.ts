/**
 * `@vericerts/vericerts-wallet-sdk/status-list` の公開契約。
 *
 * - 公開面だけで Token Status List の取得 → 署名検証 → 失効確認が通る。
 * - この entry の到達集合に `ethers` / `viem` / `permissionless`・Node の `Buffer`・発行側の内部バレル
 *   `internal/issuer/index.ts` が入らない。ブラウザ / Service Worker の利用者はこの entry から読む。
 * - 公開値と `VericertsError` はメインバレルと同一である。
 */

import { describe, expect, test } from 'bun:test';
import * as main from '../../../index.js';
import { createPrivateKeySigner } from '../../credential.js';
import { getP256PublicKey } from '../../keymanager.js';
import * as statusList from '../../status-list.js';

const {
  assertStatusValid,
  createStatusListCache,
  createStatusListResolver,
  evaluateStatusEntry,
  readStatusBit,
  verifyStatusListToken,
} = statusList;

const LIST_URL = 'https://issuer.example/status/token/1';
const NOW = 1_767_224_700;

const KEY = new Uint8Array(32).fill(9);
const point = getP256PublicKey(KEY, false);
const ISSUER_JWK = {
  kty: 'EC' as const,
  crv: 'P-256',
  x: Buffer.from(point.subarray(1, 33)).toString('base64url'),
  y: Buffer.from(point.subarray(33, 65)).toString('base64url'),
};

async function publish(revoked: number): Promise<string> {
  const manager = new main.StatusListManager({
    uri: LIST_URL,
    issuer: 'did:web:issuer.example',
    size: 8,
    randomBytes: (length) => new Uint8Array(length),
  });
  for (let i = 0; i < 8; i++) manager.allocateEntry();
  manager.revoke(revoked);
  return manager.issueToken(createPrivateKeySigner(KEY, 'ES256'), { iatSeconds: NOW - 10 });
}

describe('./status-list: 公開面の検証・解決', () => {
  test('失効させた idx は revoked、他の idx は valid と解決され、2 回目はキャッシュから読む', async () => {
    const jwt = await publish(3);
    let fetches = 0;
    const resolver = createStatusListResolver({
      fetchToken: async (uri) => {
        expect(uri).toBe(LIST_URL);
        fetches++;
        return jwt;
      },
      purpose: 'revocation',
      issuerPublicKey: ISSUER_JWK,
      statusCache: createStatusListCache(() => NOW),
      nowSeconds: () => NOW,
    });

    const revoked = await resolver.resolve({ status_list: { idx: 3, uri: LIST_URL } });
    const active = await resolver.resolve({ status_list: { idx: 4, uri: LIST_URL } });

    expect(evaluateStatusEntry(revoked)).toBe('revoked');
    expect(evaluateStatusEntry(active)).toBe('valid');
    expect(() => assertStatusValid(revoked)).toThrow(main.VericertsError);
    expect(fetches).toBe(1);
  });

  test('verifyStatusListToken と readStatusBit が使え、別の uri の Token は拒否する', async () => {
    const jwt = await publish(3);

    const verified = verifyStatusListToken(jwt, LIST_URL, ISSUER_JWK);
    expect(await readStatusBit(verified, 3)).toBe(1);

    let thrown: unknown;
    try {
      verifyStatusListToken(jwt, `${LIST_URL}0`, ISSUER_JWK);
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(main.VericertsError);
    expect((thrown as main.VericertsError).code).toBe(main.ErrorCodes.SIG_INVALID);
  });

  test('公開値はすべてメインバレルと同一参照である', () => {
    for (const [name, value] of Object.entries(statusList)) {
      expect<unknown>(value).toBe((main as unknown as Record<string, unknown>)[name]);
    }
  });
});

describe('./status-list: 依存の隔離', () => {
  test('ethers / viem / permissionless・Buffer・internal/issuer/index.ts に到達しない', async () => {
    const result = await Bun.build({
      entrypoints: [new URL('../../status-list.ts', import.meta.url).pathname],
      target: 'browser',
      format: 'esm',
      metafile: true,
    });
    expect(result.success).toBe(true);
    const inputs = Object.keys(result.metafile?.inputs ?? {});
    const packages = new Set(
      inputs.flatMap((input) => /node_modules\/((?:@[^/]+\/)?[^/]+)\//.exec(input)?.[1] ?? []),
    );

    expect([...packages].sort()).toEqual(['@noble/curves', '@noble/hashes', '@scure/base']);
    expect(inputs.filter((input) => input.endsWith('internal/issuer/index.ts'))).toEqual([]);
    const output = await Promise.all(result.outputs.map((file) => file.text()));
    expect(output.join('\n')).not.toMatch(/\bBuffer\b/);
  });
});
