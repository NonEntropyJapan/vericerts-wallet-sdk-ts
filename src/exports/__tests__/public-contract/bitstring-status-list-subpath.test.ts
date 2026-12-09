/**
 * `@vericerts/vericerts-wallet-sdk/bitstring-status-list` の公開契約。
 *
 * - 公開面だけで W3C Bitstring Status List の発行 → 取得 → 検証 → 失効確認が往復する
 *   （内部パス経由では「公開したつもりの面」が通っているかを確かめられない）。
 * - この entry から到達するソースに `ethers` / `viem` / `permissionless` が入らない。
 *   メインバレルはそれらを含む全サーフェスを引くため、検証画面のように Status List の確認だけが要る
 *   利用者はこの entry から読む。到達集合は `Bun.build` の metafile で実際にバンドルして確かめる
 *   （import 文の文字列検査では、推移的な依存の混入を見逃す）。
 */

import { describe, expect, test } from 'bun:test';
import {
  BitstringStatusList,
  checkBitstringStatus,
  createBitstringStatusListEntry,
  resolveBitstringStatus,
  signBitstringStatusListCredential,
  verifyBitstringStatusListCredential,
} from '../../bitstring-status-list.js';
import { ErrorCodes, VericertsError } from '../../common.js';
import { createPrivateKeySigner } from '../../credential.js';
import { getP256PublicKey } from '../../keymanager.js';

const LIST_URL = 'https://issuer.example/status/1';
const ISSUER = 'did:web:issuer.example';
const IAT = 1_767_224_600;
const NOW = IAT + 100;

const KEY = new Uint8Array(32).fill(9);
const SIGNER = createPrivateKeySigner(KEY, 'ES256');
const point = getP256PublicKey(KEY, false);
const ISSUER_JWK = {
  kty: 'EC' as const,
  crv: 'P-256',
  x: Buffer.from(point.subarray(1, 33)).toString('base64url'),
  y: Buffer.from(point.subarray(33, 65)).toString('base64url'),
};
const verify = { key: { publicKeyJwk: ISSUER_JWK }, nowSeconds: NOW };

async function publish(list: BitstringStatusList): Promise<string> {
  return signBitstringStatusListCredential(list, SIGNER, {
    id: LIST_URL,
    issuer: ISSUER,
    issuanceSeconds: IAT,
  });
}

describe('./bitstring-status-list: 公開面だけの往復', () => {
  test('失効させたエントリは invalid、させていないエントリは valid と解決される', async () => {
    const list = BitstringStatusList.create('revocation', 1, 131_072);
    list.set(7, 1);
    const jwt = await publish(list);
    const fetchCredential = async (url: string) => {
      expect(url).toBe(LIST_URL);
      return jwt;
    };

    const revoked = createBitstringStatusListEntry(list, 7, LIST_URL);
    const active = createBitstringStatusListEntry(list, 8, LIST_URL);

    expect(await resolveBitstringStatus(revoked, { fetchCredential, verify })).toMatchObject({
      valid: false,
      purpose: 'revocation',
      value: 1,
    });
    expect(await resolveBitstringStatus(active, { fetchCredential, verify })).toMatchObject({
      valid: true,
      purpose: 'revocation',
      value: 0,
    });
  });

  test('検証済みリストに対する checkBitstringStatus と、リスト VC の署名検証が使える', async () => {
    const list = BitstringStatusList.create('suspension', 1, 131_072);
    list.set(3, 1);
    const decoded = await verifyBitstringStatusListCredential(
      await publish(list),
      LIST_URL,
      verify,
    );

    expect(
      checkBitstringStatus(createBitstringStatusListEntry(decoded, 3, LIST_URL), decoded),
    ).toMatchObject({ valid: false, purpose: 'suspension' });
  });

  test('発行物は VCDM 2.0 の flat 形 vc+jwt で、statusListTtlMs は ttl にだけ載る', async () => {
    const jwt = await signBitstringStatusListCredential(
      BitstringStatusList.create('revocation', 1, 131_072),
      SIGNER,
      {
        id: LIST_URL,
        issuer: ISSUER,
        issuanceSeconds: IAT,
        ttlSeconds: 365 * 86_400,
        statusListTtlMs: 300_000,
      },
    );
    const [header, payload] = jwt
      .split('.')
      .slice(0, 2)
      .map((segment) => JSON.parse(Buffer.from(segment, 'base64url').toString('utf8')));

    expect(header.typ).toBe('vc+jwt');
    expect(Object.hasOwn(payload, 'vc')).toBe(false);
    expect(payload.credentialSubject.ttl).toBe(300_000);
    expect(payload.exp).toBe(IAT + 365 * 86_400);
    expect(await verifyBitstringStatusListCredential(jwt, LIST_URL, verify)).toBeDefined();
  });

  test('別鍵で検証すると署名不正（3010）で拒否する（fail-closed）', async () => {
    const jwt = await publish(BitstringStatusList.create('revocation', 1, 131_072));
    const otherKey = getP256PublicKey(new Uint8Array(32).fill(10), false);
    const wrong = {
      key: {
        publicKeyJwk: {
          ...ISSUER_JWK,
          x: Buffer.from(otherKey.subarray(1, 33)).toString('base64url'),
          y: Buffer.from(otherKey.subarray(33, 65)).toString('base64url'),
        },
      },
      nowSeconds: NOW,
    };
    const entry = createBitstringStatusListEntry(
      BitstringStatusList.create('revocation', 1, 131_072),
      0,
      LIST_URL,
    );

    const error = await resolveBitstringStatus(entry, {
      fetchCredential: async () => jwt,
      verify: wrong,
    }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(VericertsError);
    expect((error as VericertsError).code).toBe(ErrorCodes.SIG_INVALID);
  });
});

describe('./bitstring-status-list: 依存の隔離', () => {
  const entrypoint = (file: string) => new URL(`../../${file}`, import.meta.url).pathname;

  /** `Bun.build` の metafile から、到達した入力ファイルの `node_modules` 直下のパッケージ名を集める。 */
  async function bundledPackages(file: string): Promise<Set<string>> {
    const result = await Bun.build({
      entrypoints: [entrypoint(file)],
      target: 'browser',
      format: 'esm',
      metafile: true,
      // 配布ビルド（package.json の build:js）と同じ optional peer。ethers は external にしない
      // （external にすると、混入していても入力に現れず検出できない）。
      external: ['@opentelemetry/api', '@opentelemetry/api-logs'],
    });
    expect(result.success).toBe(true);
    const packages = new Set<string>();
    for (const input of Object.keys(result.metafile?.inputs ?? {})) {
      const match = /node_modules\/((?:@[^/]+\/)?[^/]+)\//.exec(input);
      if (match?.[1] !== undefined) packages.add(match[1]);
    }
    return packages;
  }

  test('メインバレルは ethers / viem / permissionless を巻き込む（検査が機能していることの対照）', async () => {
    const packages = await bundledPackages('../index.ts');
    for (const name of ['ethers', 'viem', 'permissionless']) {
      expect(packages.has(name)).toBe(true);
    }
  });

  test('./bitstring-status-list は ethers / viem / permissionless を含まない', async () => {
    const packages = await bundledPackages('bitstring-status-list.ts');
    expect([...packages].sort()).toEqual(['@noble/curves', '@noble/hashes', '@scure/base']);
  });
});
