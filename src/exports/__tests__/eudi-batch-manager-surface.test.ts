/**
 * 公開 `./eudi` の `BatchCredentialManager`（`createWallet` なしの Batch Issuance 受領・消費）の回帰テスト（Issue #139）。
 *
 * - 公開 subpath（`../eudi.js`）だけから import し、受領 → 残量判定 → 消費 → パージを通す。
 *   `Wallet` を作らない。依存（プール・短命鍵・受領フローの依存）はすべて呼び出し側が渡す。
 * - 依存の隔離: `./eudi` を単体でバンドルしても `cbor-x` / `ethers` / `viem` / `permissionless` を引かず、
 *   出力に Node の `Buffer` 参照が無い（ブラウザ拡張の background script 向け）。対照としてメインバレルは
 *   `cbor-x` と `Buffer` を引く。
 */

import { describe, expect, test } from 'bun:test';
import { receiveDeps } from '../../internal/auth/eudi/issuance/__tests__/issuance-fixtures.js';
import { ErrorCodes, VericertsError } from '../../internal/errors.js';
import { PID_VCT } from '../../internal/eudi/pid/index.js';
import { KeyManager } from '../../internal/keymanager/keymanager.js';
import { MemoryStorage } from '../../storage/storage.js';
import { createBatchStub } from '../../wallet/__tests__/eudi/batch-fixtures.js';
import { offerURI, TEST_MNEMONIC } from '../../wallet/__tests__/eudi/eudi-fixtures.js';
import { failureOf } from '../../wallet/__tests__/failure.fixtures.js';
import { createDidResolver } from '../../wallet/did/did-resolver.js';
import { KeyManagerBatchKeys } from '../../wallet/eudi/batch-keys.js';
import { StorageBatchPool } from '../../wallet/eudi/batch-pool-storage.js';
import {
  BatchCredentialManager,
  type BatchCredentialManagerOptions,
  type BatchIssuanceResult,
  type BatchPoolStatus,
  buildReceivedIssuerTrust,
  type ConsumedBatchCredential,
  createRecordCatalogueSource,
} from '../eudi.js';

async function setup(stubOptions: Parameters<typeof createBatchStub>[0] = {}) {
  const storage = new MemoryStorage();
  const stub = createBatchStub(stubOptions);
  const keymanager = new KeyManager();
  await keymanager.importMnemonic(TEST_MNEMONIC);
  const pool = new StorageBatchPool(storage);
  const options: BatchCredentialManagerOptions = {
    pool,
    keys: new KeyManagerBatchKeys(keymanager, storage),
    catalogue: createRecordCatalogueSource({}),
    issuerTrust: buildReceivedIssuerTrust({}, createDidResolver(), stub.fetchImpl),
    receiveDeps: () => receiveDeps(stub.fetchImpl),
  };
  return { manager: new BatchCredentialManager(options), options, pool, stub };
}

describe('./eudi BatchCredentialManager（Wallet なしの Batch 受領・消費）', () => {
  test('受領 → 残量判定 → 消費 → パージを、公開 subpath の型・値だけで通せる', async () => {
    const { manager, pool, stub } = await setup();

    const issued: BatchIssuanceResult = await manager.requestBatchIssuance(offerURI(), {
      count: 3,
    });
    expect(issued).toEqual({
      vct: PID_VCT,
      count: 3,
      expiredCount: 0,
      expired: [],
    });
    expect(stub.credentialRequests).toHaveLength(1);
    expect(new Set(stub.proofKids).size).toBe(3);
    expect(await pool.list(PID_VCT)).toHaveLength(3);

    const status: BatchPoolStatus = await manager.getBatchPoolStatus(PID_VCT);
    expect(status.vct).toBe(PID_VCT);
    expect(status.total).toBe(3);

    const consumed: ConsumedBatchCredential = await manager.consumeBatchCredential(PID_VCT, {
      rp: 'https://verifier.example.eu',
    });
    // 消費した VC の cnf 鍵の signer が、proof に使った短命鍵のどれかである。
    expect(stub.proofKids).toContain(consumed.signer.kid ?? '');
    const entries = await pool.list(PID_VCT);
    expect(entries.filter((entry) => entry.used)).toHaveLength(1);
    expect(entries.find((entry) => entry.used)?.consumedRp).toBe('https://verifier.example.eu');

    expect(await manager.purgeExpiredBatchCredentials()).toEqual({
      removed: 0,
    });
  });

  test('1 つの VC は 1 回しか消費できず、枯渇すると 10401', async () => {
    const { manager } = await setup();
    await manager.requestBatchIssuance(offerURI(), { count: 2 });

    const first = await manager.consumeBatchCredential(PID_VCT);
    const second = await manager.consumeBatchCredential(PID_VCT);
    expect(first.signer.kid).not.toBe(second.signer.kid);
    const failure = await failureOf(() => manager.consumeBatchCredential(PID_VCT));
    expect(failure.code).toBe(ErrorCodes.BATCH_POOL_EXHAUSTED);
  });

  test('全か無か: Issuer 署名の合わない VC があればプールへ何も入れない（3010）', async () => {
    const { manager, pool } = await setup({ forgeIndex: 1 });

    expect(await failureOf(() => manager.requestBatchIssuance(offerURI(), { count: 3 }))).toEqual({
      code: '3010',
      reason: 'received_credential_signature_invalid',
    });
    expect(await pool.list()).toEqual([]);
  });

  test('依存が欠けていれば生成時に 8020 で拒否する', async () => {
    const { options } = await setup();
    const { receiveDeps: _omitted, ...withoutReceiveDeps } = options;

    const failure = (() => {
      try {
        new BatchCredentialManager(withoutReceiveDeps as unknown as BatchCredentialManagerOptions);
      } catch (e) {
        return e;
      }
      return undefined;
    })();

    expect(failure).toBeInstanceOf(VericertsError);
    expect((failure as VericertsError).code).toBe('8020');
    expect((failure as VericertsError).context?.reason).toBe('invalid_batch_manager_options');
  });
});

describe('./eudi の依存の隔離（ブラウザ拡張の background script 向け）', () => {
  const entrypoint = (file: string) => new URL(`../${file}`, import.meta.url).pathname;

  /** 配布ビルド（package.json の build:js）と同じ設定で、到達したパッケージ名と出力本文を返す。 */
  async function bundle(file: string): Promise<{ packages: Set<string>; code: string }> {
    const result = await Bun.build({
      entrypoints: [entrypoint(file)],
      target: 'browser',
      format: 'esm',
      metafile: true,
      // ethers は external にしない（external にすると、混入していても入力に現れず検出できない）。
      external: ['@opentelemetry/api', '@opentelemetry/api-logs'],
    });
    expect(result.success).toBe(true);
    const packages = new Set<string>();
    for (const input of Object.keys(result.metafile?.inputs ?? {})) {
      const match = /node_modules\/((?:@[^/]+\/)?[^/]+)\//.exec(input);
      if (match?.[1] !== undefined) packages.add(match[1]);
    }
    const code = (await Promise.all(result.outputs.map((output) => output.text()))).join('\n');
    return { packages, code };
  }

  /** 識別子としての `Buffer`（`ArrayBuffer` / `SharedArrayBuffer` は含めない）。 */
  const NODE_BUFFER = /(?<![\w$.])Buffer(?![\w$])/;

  test('メインバレルは cbor-x と ethers / viem / permissionless と Buffer を引く（検査が機能していることの対照）', async () => {
    const { packages, code } = await bundle('../index.ts');
    for (const name of ['cbor-x', 'ethers', 'viem', 'permissionless']) {
      expect(packages.has(name)).toBe(true);
    }
    expect(NODE_BUFFER.test(code)).toBe(true);
  });

  test('./eudi（BatchCredentialManager を含む）は cbor-x / ethers / viem / permissionless を含まず、Buffer 参照も無い', async () => {
    const { packages, code } = await bundle('eudi.ts');
    expect([...packages].sort()).toEqual(['@noble/curves', '@noble/hashes', '@scure/base']);
    expect(NODE_BUFFER.test(code)).toBe(false);
    expect(code).toContain('BatchCredentialManager');
  });
});
