/**
 * Wallet の Batch Credential Issuance（`requestBatchIssuance` / `consumeBatchCredential` /
 * `getBatchPoolStatus` / `purgeExpiredBatchCredentials`）の統合テスト（Issue #25）。
 *
 * `createWallet` 経由（実 storage / 実鍵 / アクティブペルソナ）で、1 セッション N 枚の発行 → 消費 → 提示 → パージを通す。
 * Issuer は `eudiFetchImpl` のスタブ（`batch-fixtures.ts`）で、各 proof の `kid` から `cnf.jwk` を作って返す。
 *
 * - D1/D2: 注入したプール・鍵供給元が使われ、既定は Storage / HD 導出。
 * - D3: 旧 Draft 形 / 1.0 形の送り分け。非対応・`batch_size` 超過は Token Request の前に拒否（単一へ縮退しない）。
 * - D4: 署名不一致・`cnf` 不一致・件数不一致・`exp` 欠落・PID 不正はプールへ何も入れず、生成した鍵を全て破棄する。
 * - D5: `getBatchPoolStatus` は補充判定を返すだけ。
 * - D6: 消費は VC と signer のセット。枯渇は `10401`。signer だけの提示は `8035`。
 */

import { describe, expect, it } from 'bun:test';
import { base64urlnopad } from '@scure/base';
import { readReceivedBinding } from '../../../internal/auth/eudi/issuance/received-credential.js';
import { ErrorCodes } from '../../../internal/errors.js';
import type {
  AttestationCatalogueSource,
  PIDCredential,
} from '../../../internal/eudi/pid/index.js';
import { createRecordCatalogueSource, PID_VCT } from '../../../internal/eudi/pid/index.js';
import { publicKeyJwkMatches } from '../../../internal/eudi/wua/jwk-match.js';
import { KeyManager } from '../../../internal/keymanager/keymanager.js';
import { MemoryStorage } from '../../../storage/storage.js';
import { KeyManagerBatchKeys } from '../../eudi/batch-keys.js';
import { StorageBatchPool } from '../../eudi/batch-pool-storage.js';
import type {
  BatchKey,
  BatchKeyProvider,
  BatchPoolEntry,
  BatchPoolStore,
} from '../../eudi/batch-ports.js';
import { createWallet } from '../../factory.js';
import type { Wallet } from '../../types.js';
import { failureOf } from '../failure.fixtures.js';
import { type BatchStub, type BatchStubOptions, createBatchStub } from './batch-fixtures.js';
import {
  CATALOGUE_ENTRY,
  CREDENTIAL_URL,
  EAA_CLAIMS,
  EAA_VCT,
  offerURI,
  RESPONSE_URI,
  requestURI,
  submittedVpToken,
  TEST_MNEMONIC,
  TOKEN_URL,
  VALID_PID_CLAIMS,
} from './eudi-fixtures.js';
import { setupWalletWithWua } from './wua-fixtures.js';

/** 鍵供給元・プールを包み、生成・破棄を記録する（既定実装へ委譲）。 */
class SpyKeys implements BatchKeyProvider {
  readonly generated: BatchKey[] = [];
  readonly destroyed: string[] = [];
  /** 破棄に失敗させるハンドル。 */
  failDestroyFor: string | undefined;

  constructor(private readonly inner: BatchKeyProvider) {}

  async generate(): Promise<BatchKey> {
    const key = await this.inner.generate();
    this.generated.push(key);
    return key;
  }

  resolve(handle: string) {
    return this.inner.resolve(handle);
  }

  async destroy(handle: string): Promise<void> {
    if (handle === this.failDestroyFor) {
      throw new Error('destroy failed');
    }
    this.destroyed.push(handle);
    await this.inner.destroy(handle);
  }
}

interface DefaultHarness {
  readonly wallet: Wallet;
  readonly stub: BatchStub;
  /** Wallet の既定プールと同じ `storage` を読む。 */
  readonly pool: StorageBatchPool;
}

interface Harness extends DefaultHarness {
  readonly keys: SpyKeys;
}

/** 注入なし（既定のプールと鍵供給元）の Wallet。 */
async function harness(stubOptions: BatchStubOptions = {}): Promise<DefaultHarness> {
  const storage = new MemoryStorage();
  const stub = createBatchStub(stubOptions);
  // 提示は WUA 必須（#20）。WUA を保持した Wallet にして、既定のプール・鍵供給元で提示まで通す。
  const wallet = await setupWalletWithWua({ storage, eudiFetchImpl: stub.fetchImpl });
  return { wallet, stub, pool: new StorageBatchPool(storage) };
}

/** 注入する鍵供給元・プールを包む差し替え（既定は `SpyKeys` / `StorageBatchPool` そのまま）。 */
interface Overrides {
  readonly catalogue?: AttestationCatalogueSource;
  readonly wrapPool?: (inner: StorageBatchPool) => BatchPoolStore;
  readonly wrapKeys?: (inner: SpyKeys) => BatchKeyProvider;
}

/** 鍵・プールを注入した Wallet。`harness.pool` / `harness.keys` は包む前の実体（記録・直接操作用）。 */
async function injected(
  stubOptions: BatchStubOptions = {},
  overrides: Overrides = {},
): Promise<Harness> {
  const storage = new MemoryStorage();
  const stub = createBatchStub(stubOptions);
  // 鍵供給元は Wallet 内の KeyManager（外から触れない）を使う既定実装と同じ導出にしたいので、同じニーモニックの
  // KeyManager を別に作る（導出パスは同じ。ペルソナ鍵とは第 2 階層で分かれ、衝突しない）。
  const keymanager = new KeyManager();
  await keymanager.importMnemonic(TEST_MNEMONIC);
  const keys = new SpyKeys(new KeyManagerBatchKeys(keymanager, storage));
  const pool = new StorageBatchPool(storage);
  const wallet = await setupWalletWithWua({
    storage,
    eudiFetchImpl: stub.fetchImpl,
    batchPool: overrides.wrapPool === undefined ? pool : overrides.wrapPool(pool),
    batchKeys: overrides.wrapKeys === undefined ? keys : overrides.wrapKeys(keys),
    ...(overrides.catalogue === undefined ? {} : { eudiCatalogue: overrides.catalogue }),
  });
  return { wallet, stub, pool, keys };
}

/** KB-JWT（SD-JWT 提示の末尾要素）のヘッダ。 */
function kbHeader(vpToken: string): Record<string, unknown> {
  const kb = vpToken.split('~').at(-1) ?? '';
  return JSON.parse(
    new TextDecoder().decode(base64urlnopad.decode(kb.split('.')[0] ?? '')),
  ) as Record<string, unknown>;
}

/** 期限切れ・期限内の `exp`（Unix 秒。呼び出し時点から）。 */
const PAST_EXP = (): number => Math.floor(Date.now() / 1000) - 60;
const FUTURE_EXP = (): number => Math.floor(Date.now() / 1000) + 3600;

describe('requestBatchIssuance', () => {
  it('1 セッション・1 回の Credential Request で N 枚を発行し、旧 Draft 形 { vct, proofs.jwt } で送る', async () => {
    const { wallet, stub, pool, keys } = await injected();

    const result = await wallet.requestBatchIssuance(offerURI(), { count: 3 });

    expect(result).toEqual({ vct: PID_VCT, count: 3, expiredCount: 0, expired: [] });
    expect(stub.credentialRequests).toHaveLength(1);
    const request = stub.credentialRequests[0] ?? {};
    expect(Object.keys(request).sort()).toEqual(['proofs', 'vct']);
    expect(request.vct).toBe(PID_VCT);
    // proof は鍵ごとに 1 本。kid（= 短命鍵）は互いに異なる。
    expect(stub.proofKids).toHaveLength(3);
    expect(new Set(stub.proofKids).size).toBe(3);
    // Token Request は 1 回だけ（セッションは 1 つ）。
    expect(stub.calls.filter((call) => call.url === TOKEN_URL)).toHaveLength(1);
    expect(stub.calls.filter((call) => call.url === CREDENTIAL_URL)).toHaveLength(1);
    expect(keys.destroyed).toEqual([]);

    const entries = await pool.list(PID_VCT);
    expect(entries).toHaveLength(3);
    expect(entries.every((entry) => !entry.used && entry.vct === PID_VCT)).toBe(true);
  });

  it('1.0 形 { credential_configuration_id, proofs.jwt } でも送れる（credentialRequestVersion）', async () => {
    const { wallet, stub } = await injected();

    await wallet.requestBatchIssuance(offerURI(), { count: 2, credentialRequestVersion: '1.0' });

    const request = stub.credentialRequests[0] ?? {};
    expect(Object.keys(request).sort()).toEqual(['credential_configuration_id', 'proofs']);
    expect(request.credential_configuration_id).toBe(PID_VCT);
  });

  it('応答の並びに依存せず、cnf.jwk で各 VC を自分の鍵へ対応付ける', async () => {
    const { wallet, pool, keys } = await injected({ shape: (all) => [...all].reverse() });

    await wallet.requestBatchIssuance(offerURI(), { count: 4 });

    const entries = await pool.list(PID_VCT);
    expect(entries).toHaveLength(4);
    for (const entry of entries) {
      const signer = await keys.resolve(entry.keyHandle);
      const { cnfJwk } = readReceivedBinding(entry.vc);
      expect(cnfJwk).toBeDefined();
      // 各エントリの鍵ハンドルが、その VC の cnf 鍵の signer を指している。
      expect(publicKeyJwkMatches(cnfJwk ?? {}, { ...signer.publicKeyJwk })).toBe(true);
    }
    // 鍵ハンドルは全て別。
    expect(new Set(entries.map((entry) => entry.keyHandle)).size).toBe(4);
  });

  it('既定（注入なし）は Storage のプールと HD 導出の短命鍵で動く。ペルソナ鍵とは別の鍵', async () => {
    const { wallet, stub, pool } = await harness();

    await wallet.requestBatchIssuance(offerURI(), { count: 2 });

    const entries = await pool.list(PID_VCT);
    expect(entries).toHaveLength(2);
    expect(entries.every((entry) => /^m\/9256'\/1'\/\d+'\/0'$/.test(entry.keyHandle))).toBe(true);
    const { signer } = await wallet.consumeBatchCredential(PID_VCT);
    expect(stub.proofKids).toContain(signer.kid ?? '');
  });
});

describe('requestBatchIssuance: 全か無か・単一へ縮退しない', () => {
  async function expectRejected(
    stubOptions: BatchStubOptions,
    expected: { code: string; reason: unknown },
    count = 3,
    generatedCount = count,
  ): Promise<Harness> {
    const h = await injected(stubOptions);
    expect(await failureOf(() => h.wallet.requestBatchIssuance(offerURI(), { count }))).toEqual(
      expected,
    );
    // プールには何も入らず、生成した鍵は全て破棄される。
    expect(await h.pool.list()).toEqual([]);
    expect([...h.keys.destroyed].sort()).toEqual(h.keys.generated.map((key) => key.handle).sort());
    expect(h.keys.generated).toHaveLength(generatedCount);
    return h;
  }

  it('Issuer 署名が合わない VC が 1 枚でもあれば 3010、全体を拒否', async () => {
    await expectRejected(
      { forgeIndex: 1 },
      { code: '3010', reason: 'received_credential_signature_invalid' },
    );
  });

  it('cnf.jwk が送った proof の鍵と対応しなければ 8020(batch_cnf_mismatch)', async () => {
    await expectRejected(
      { bindAllToFirstKey: true },
      { code: '8020', reason: 'batch_cnf_mismatch' },
    );
  });

  it('同じ VC を重複して返す応答は 8020(batch_cnf_mismatch)', async () => {
    await expectRejected(
      { shape: (all) => [all[0] as string, all[0] as string, all[2] as string] },
      { code: '8020', reason: 'batch_cnf_mismatch' },
    );
  });

  it('応答の件数が proof の件数と違えば 8020(batch_count_mismatch)', async () => {
    await expectRejected(
      { shape: (all) => all.slice(0, 2) },
      { code: '8020', reason: 'batch_count_mismatch' },
    );
  });

  it('exp を持たない VC は 8020(batch_credential_exp_missing)', async () => {
    await expectRejected({ exp: null }, { code: '8020', reason: 'batch_credential_exp_missing' });
  });

  it('全件が失効済み（exp が過去）なら 8020(batch_credential_expired)。プールは空で鍵は破棄される', async () => {
    await expectRejected(
      { exp: Math.floor(Date.now() / 1000) - 60 },
      { code: '8020', reason: 'batch_credential_expired' },
    );
  });

  it('一部が失効済みでも、別の VC の Issuer 署名が合わなければ 3010 で全体を拒否する（期限切れの特例は検査を通った後だけ）', async () => {
    await expectRejected(
      { forgeIndex: 0, exp: (index) => (index === 1 ? PAST_EXP() : FUTURE_EXP()) },
      { code: '3010', reason: 'received_credential_signature_invalid' },
    );
  });

  it('失効済みの VC の署名が合わない場合も 3010 で全体を拒否する', async () => {
    await expectRejected(
      { forgeIndex: 1, exp: (index) => (index === 1 ? PAST_EXP() : FUTURE_EXP()) },
      { code: '3010', reason: 'received_credential_signature_invalid' },
    );
  });

  it('一部が失効済みでも、cnf.jwk が対応しなければ 8020(batch_cnf_mismatch) で全体を拒否する', async () => {
    await expectRejected(
      { bindAllToFirstKey: true, exp: (index) => (index === 0 ? PAST_EXP() : FUTURE_EXP()) },
      { code: '8020', reason: 'batch_cnf_mismatch' },
    );
  });

  it('一部が失効済みでも、件数が proof の件数と違えば 8020(batch_count_mismatch) で全体を拒否する', async () => {
    await expectRejected(
      {
        shape: (all) => all.slice(0, 2),
        exp: (index) => (index === 0 ? PAST_EXP() : FUTURE_EXP()),
      },
      { code: '8020', reason: 'batch_count_mismatch' },
    );
  });

  it('一部が exp を持たない場合は、他が期限内でも 8020(batch_credential_exp_missing) で全体を拒否する', async () => {
    await expectRejected(
      { exp: (index) => (index === 1 ? null : FUTURE_EXP()) },
      { code: '8020', reason: 'batch_credential_exp_missing' },
    );
  });

  it('PID Rulebook の必須属性が欠けた VC は 10002', async () => {
    const { family_name: _omitted, ...incomplete } = VALID_PID_CLAIMS;
    await expectRejected({ claims: incomplete }, { code: '10002', reason: undefined });
  });

  it('空の credentials は 8020、遅延発行（transaction_id）の応答も 8020 で、鍵は破棄される', async () => {
    const empty = await injected({
      rawResponse: () => new Response(JSON.stringify({ credentials: [] }), { status: 200 }),
    });
    expect(
      (await failureOf(() => empty.wallet.requestBatchIssuance(offerURI(), { count: 2 }))).code,
    ).toBe('8020');
    expect(empty.keys.destroyed).toHaveLength(2);

    const deferred = await injected({
      rawResponse: () => new Response(JSON.stringify({ transaction_id: 'tx-1' }), { status: 200 }),
    });
    expect(
      await failureOf(() => deferred.wallet.requestBatchIssuance(offerURI(), { count: 2 })),
    ).toEqual({ code: '8020', reason: 'batch_response_not_credentials_array' });
    expect(await deferred.pool.list()).toEqual([]);
  });

  it('Issuer が Batch 非対応（batch_size 告知なし）なら Token Request の前に 8020(batch_not_supported)', async () => {
    const h = await injected({ batchSize: null });
    expect(await failureOf(() => h.wallet.requestBatchIssuance(offerURI(), { count: 3 }))).toEqual({
      code: '8020',
      reason: 'batch_not_supported',
    });
    // 1 回限りの pre-authorized_code を使っていない・単一発行へ縮退していない。
    expect(h.stub.calls.some((call) => call.url === TOKEN_URL)).toBe(false);
    expect(h.stub.calls.some((call) => call.url === CREDENTIAL_URL)).toBe(false);
    // 非対応と分かる前に短命鍵を作らない（連番も進めない）。
    expect(h.keys.generated).toHaveLength(0);
  });

  it('count が Issuer の batch_size を超えれば Token Request の前に 8020(batch_size_exceeded)', async () => {
    const h = await injected({ batchSize: 2 });
    expect(await failureOf(() => h.wallet.requestBatchIssuance(offerURI(), { count: 3 }))).toEqual({
      code: '8020',
      reason: 'batch_size_exceeded',
    });
    expect(h.stub.calls.some((call) => call.url === TOKEN_URL)).toBe(false);
    expect(h.keys.generated).toHaveLength(0);
  });

  it('count が 2 未満・非整数なら通信も鍵生成もせず 8020(invalid_batch_size)', async () => {
    const h = await injected();
    for (const count of [1, 0, 2.5, Number.NaN]) {
      expect(await failureOf(() => h.wallet.requestBatchIssuance(offerURI(), { count }))).toEqual({
        code: '8020',
        reason: 'invalid_batch_size',
      });
    }
    expect(h.stub.calls).toHaveLength(0);
    expect(h.keys.generated).toHaveLength(0);
  });
});

describe('requestBatchIssuance: 受領時の期限切れ（D7）', () => {
  /** 応答の位置 `expiredAt` の VC だけを期限切れにする。 */
  const expiredAt =
    (...positions: number[]) =>
    (index: number): number =>
      positions.includes(index) ? PAST_EXP() : FUTURE_EXP();

  it('一部が期限切れなら、その VC だけを外して鍵を破棄し、期限内の VC をプールへ入れる。結果に外した枚数と VC が出る', async () => {
    const h = await injected({ exp: expiredAt(1, 3) });

    const result = await h.wallet.requestBatchIssuance(offerURI(), { count: 4 });

    expect(result.vct).toBe(PID_VCT);
    expect(result.count).toBe(2);
    expect(result.expiredCount).toBe(2);
    expect(result.expired.map((dropped) => dropped.index)).toEqual([1, 3]);
    for (const dropped of result.expired) {
      // 外した VC は、応答のその位置の VC（`exp` は過去）。
      expect(readReceivedBinding(dropped.vc).exp).toBe(dropped.expiresAt / 1000);
      expect(dropped.expiresAt).toBeLessThanOrEqual(Date.now());
    }

    // プールには期限内の 2 枚だけ。外した VC は入っていない。
    const entries = await h.pool.list(PID_VCT);
    expect(entries).toHaveLength(2);
    expect(entries.every((entry) => entry.expiresAt > Date.now() && !entry.used)).toBe(true);
    const pooled = new Set(entries.map((entry) => entry.vc));
    expect(result.expired.some((dropped) => pooled.has(dropped.vc))).toBe(false);

    // 破棄されたのは、外した VC の `cnf` 鍵（proof の位置 1, 3）だけ。期限内の VC の鍵は残り、提示に使える。
    expect([...h.keys.destroyed].sort()).toEqual(
      [1, 3].map((position) => (h.keys.generated[position] as BatchKey).handle).sort(),
    );
    for (const dropped of result.expired) {
      const { cnfJwk } = readReceivedBinding(dropped.vc);
      const owner = h.keys.generated.find((key) =>
        publicKeyJwkMatches(cnfJwk ?? {}, { ...key.signer.publicKeyJwk }),
      );
      expect(h.keys.destroyed).toContain(owner?.handle ?? '');
    }
    const consumed = await h.wallet.consumeBatchCredential(PID_VCT);
    expect(entries.map((entry) => entry.keyHandle)).toContain(
      h.keys.generated.find((key) => key.signer.kid === consumed.signer.kid)?.handle ?? '',
    );
    expect((await h.wallet.getBatchPoolStatus(PID_VCT)).total).toBe(2);
  });

  it('応答の並びが違っても、外す VC は cnf.jwk で決まる（位置は応答の位置）', async () => {
    const h = await injected({ exp: expiredAt(0), shape: (all) => [...all].reverse() });

    const result = await h.wallet.requestBatchIssuance(offerURI(), { count: 3 });

    // 期限切れの VC は応答では最後（位置 2）に来る。その鍵（proof の位置 0）が破棄される。
    expect(result.expired.map((dropped) => dropped.index)).toEqual([2]);
    expect(h.keys.destroyed).toEqual([(h.keys.generated[0] as BatchKey).handle]);
    expect(await h.pool.list(PID_VCT)).toHaveLength(2);
  });

  it('期限切れが無ければ expiredCount は 0、expired は空で、鍵は破棄しない', async () => {
    const h = await injected();

    const result = await h.wallet.requestBatchIssuance(offerURI(), { count: 2 });

    expect(result).toEqual({ vct: PID_VCT, count: 2, expiredCount: 0, expired: [] });
    expect(h.keys.destroyed).toEqual([]);
  });

  it('期限内が 1 枚だけでも成功し、残りは期限切れとして返る', async () => {
    const h = await injected({ exp: expiredAt(0, 1) });

    const result = await h.wallet.requestBatchIssuance(offerURI(), { count: 3 });

    expect(result.count).toBe(1);
    expect(result.expiredCount).toBe(2);
    expect(await h.pool.list(PID_VCT)).toHaveLength(1);
    expect(h.keys.destroyed).toHaveLength(2);
  });

  it('外した VC の鍵を破棄できなければ、プールへ何も入れず失敗にし、鍵を残さない', async () => {
    let failing: SpyKeys | undefined;
    const h = await injected({
      exp: (index) => {
        // Issuer が VC を作る時点では短命鍵は生成済み。proof の位置 1 の鍵の破棄だけ失敗させる。
        if (failing !== undefined && index === 1) {
          failing.failDestroyFor = failing.generated[1]?.handle;
        }
        return index === 1 ? PAST_EXP() : FUTURE_EXP();
      },
    });
    failing = h.keys;

    await expect(h.wallet.requestBatchIssuance(offerURI(), { count: 3 })).rejects.toThrow(
      'destroy failed',
    );
    expect(await h.pool.list()).toEqual([]);
    // 破棄できる鍵（期限内の 2 本）は全て破棄された。
    expect(h.keys.destroyed).toHaveLength(2);
  });
});

describe('consumeBatchCredential / 提示', () => {
  it('VC と signer のセットを返し、presentPID が短命鍵で KB-JWT に署名する。消費は 1 回限り', async () => {
    const { wallet, stub, pool } = await injected();
    await wallet.requestBatchIssuance(offerURI(), { count: 2 });

    const consumed = await wallet.consumeBatchCredential(PID_VCT, {
      rp: 'https://verifier.example.eu',
    });
    expect(consumed.credential.vct).toBe(PID_VCT);
    expect(consumed.signer.kid?.startsWith('did:key:')).toBe(true);
    // 消費済みとして記録される。
    const used = (await pool.list(PID_VCT)).filter((entry) => entry.used);
    expect(used).toHaveLength(1);
    expect(used[0]?.vc).toBe(consumed.credential.raw);
    expect(used[0]?.consumedRp).toBe('https://verifier.example.eu');

    const vp = await wallet.presentPID(requestURI(), ['family_name'], {
      // PID を消費したので `PIDCredential`（`consumeBatchCredential` は PID / (Q)EAA の union を返す）。
      credential: consumed.credential as PIDCredential,
      signer: consumed.signer,
    });
    const kid = String(
      kbHeader(submittedVpToken(stub.calls.find((c) => c.url === RESPONSE_URI))).kid,
    );
    // KB-JWT は VC の cnf 鍵（短命鍵）で署名され、holder もその did:key。ペルソナの DID ではない。
    expect(kid).toBe(consumed.signer.kid ?? '');
    expect(vp.holder).toBe(kid.slice(0, kid.indexOf('#')));
    const persona = await wallet.getActivePersona();
    expect(vp.holder).not.toBe(persona?.did);

    // 2 枚目は別の VC・別の鍵。
    const second = await wallet.consumeBatchCredential(PID_VCT);
    expect(second.credential.raw).not.toBe(consumed.credential.raw);
    expect(second.signer.kid).not.toBe(consumed.signer.kid);
  });

  it('(Q)EAA も Catalogue 検査を経て発行され、presentEAA は credential + signer で短命鍵署名する', async () => {
    const { wallet, stub } = await injected(
      { vct: EAA_VCT, claims: EAA_CLAIMS },
      { catalogue: createRecordCatalogueSource({ [EAA_VCT]: CATALOGUE_ENTRY }) },
    );
    expect(await wallet.requestBatchIssuance(offerURI(EAA_VCT), { count: 2 })).toEqual({
      vct: EAA_VCT,
      count: 2,
      expiredCount: 0,
      expired: [],
    });

    const consumed = await wallet.consumeBatchCredential(EAA_VCT);
    expect(consumed.credential.vct).toBe(EAA_VCT);
    await wallet.presentEAA(requestURI(), EAA_VCT, {
      credential: consumed.credential,
      signer: consumed.signer,
    });
    const kid = String(
      kbHeader(submittedVpToken(stub.calls.find((c) => c.url === RESPONSE_URI))).kid,
    );
    expect(kid).toBe(consumed.signer.kid ?? '');
  });

  it('Catalogue 未登録の (Q)EAA バッチは 10003 で、プールに何も入らず鍵も破棄される', async () => {
    const { wallet, pool, keys } = await injected({ vct: EAA_VCT, claims: EAA_CLAIMS });

    expect(
      (await failureOf(() => wallet.requestBatchIssuance(offerURI(EAA_VCT), { count: 2 }))).code,
    ).toBe('10003');
    expect(await pool.list()).toEqual([]);
    expect(keys.destroyed).toHaveLength(2);
  });

  it('枯渇は 10401。10020 は使わない。補充判定は depleted / shouldRefill', async () => {
    const { wallet } = await injected();
    await wallet.requestBatchIssuance(offerURI(), { count: 2 });
    await wallet.consumeBatchCredential(PID_VCT);
    await wallet.consumeBatchCredential(PID_VCT);

    const failure = await failureOf(() => wallet.consumeBatchCredential(PID_VCT));
    expect(failure.code).toBe('10401');
    expect(failure.code).toBe(ErrorCodes.BATCH_POOL_EXHAUSTED);
    expect(Object.values(ErrorCodes)).not.toContain('10020');

    expect(await wallet.getBatchPoolStatus(PID_VCT)).toEqual({
      vct: PID_VCT,
      total: 2,
      available: 0,
      depleted: true,
      shouldRefill: true,
      requestCount: 10,
      backoffRemainingMs: 0,
    });
  });

  it('プールが空の vct も 10401（他の vct の残量は使わない）', async () => {
    const { wallet } = await injected();
    await wallet.requestBatchIssuance(offerURI(), { count: 2 });

    expect(
      (await failureOf(() => wallet.consumeBatchCredential('urn:eudi:eaa:other:1'))).code,
    ).toBe('10401');
    // 取り違えて消費していない。
    expect((await wallet.getBatchPoolStatus(PID_VCT)).available).toBe(2);
  });

  it('同時に消費しても同じ VC を二度返さない', async () => {
    const { wallet } = await injected();
    await wallet.requestBatchIssuance(offerURI(), { count: 4 });

    const results = await Promise.all(
      Array.from({ length: 4 }, () => wallet.consumeBatchCredential(PID_VCT)),
    );

    expect(new Set(results.map((result) => result.credential.raw)).size).toBe(4);
  });

  it('signer だけを渡す提示は 8035(signer_requires_credential)。通信しない', async () => {
    const { wallet, stub } = await injected();
    await wallet.requestBatchIssuance(offerURI(), { count: 2 });
    const { signer } = await wallet.consumeBatchCredential(PID_VCT);
    const before = stub.calls.length;

    expect(
      await failureOf(() => wallet.presentPID(requestURI(), ['family_name'], { signer })),
    ).toEqual({
      code: '8035',
      reason: 'signer_requires_credential',
    });
    expect(await failureOf(() => wallet.presentEAA(requestURI(), PID_VCT, { signer }))).toEqual({
      code: '8035',
      reason: 'signer_requires_credential',
    });
    expect(stub.calls).toHaveLength(before);
  });
});

describe('getBatchPoolStatus', () => {
  it('残量と補充判定を返す。バックオフの材料は呼び出し側が渡す', async () => {
    const { wallet } = await injected();

    // 空のプール: 枯渇・補充要。
    expect(await wallet.getBatchPoolStatus(PID_VCT)).toMatchObject({
      total: 0,
      available: 0,
      depleted: true,
      shouldRefill: true,
      requestCount: 10,
    });
    // 直近に失敗していればバックオフ中（補充しない）。
    const backoff = await wallet.getBatchPoolStatus(PID_VCT, {
      consecutiveFailures: 1,
      lastAttemptAt: Date.now(),
    });
    expect(backoff.shouldRefill).toBe(false);
    expect(backoff.backoffRemainingMs).toBeGreaterThan(0);

    await wallet.requestBatchIssuance(offerURI(), { count: 5 });
    expect(await wallet.getBatchPoolStatus(PID_VCT)).toMatchObject({
      total: 5,
      available: 5,
      depleted: false,
      shouldRefill: false,
      requestCount: 0,
    });
    // 閾値（既定 3）を下回れば補充要。
    expect(
      (await wallet.getBatchPoolStatus(PID_VCT, { config: { refillThreshold: 6, batchSize: 4 } }))
        .requestCount,
    ).toBe(4);
  });
});

describe('purgeExpiredBatchCredentials', () => {
  /** プールの先頭 n 件を期限切れにする。 */
  async function expire(pool: StorageBatchPool, entries: readonly BatchPoolEntry[]): Promise<void> {
    for (const entry of entries) {
      await pool.update({ ...entry, expiresAt: Date.now() - 1 });
    }
  }

  it('期限切れだけを削除し、その短命鍵を破棄する。残りは使える', async () => {
    const { wallet, pool, keys } = await injected();
    await wallet.requestBatchIssuance(offerURI(), { count: 3 });
    const entries = await pool.list(PID_VCT);
    const expired = entries.slice(0, 2);
    await expire(pool, expired);

    expect(await wallet.purgeExpiredBatchCredentials()).toEqual({ removed: 2 });

    expect(keys.destroyed.sort()).toEqual(expired.map((entry) => entry.keyHandle).sort());
    const rest = await pool.list(PID_VCT);
    expect(rest.map((entry) => entry.id)).toEqual([entries[2]?.id ?? '']);
    expect((await wallet.consumeBatchCredential(PID_VCT)).credential.raw).toBe(entries[2]?.vc);
    // 期限切れ VC は消費の対象にならない（パージ前でも）。
  });

  it('期限切れの VC は消費されない（パージ前でも 10401）', async () => {
    const { wallet, pool } = await injected();
    await wallet.requestBatchIssuance(offerURI(), { count: 2 });
    await expire(pool, await pool.list(PID_VCT));

    expect((await failureOf(() => wallet.consumeBatchCredential(PID_VCT))).code).toBe('10401');
    expect((await wallet.getBatchPoolStatus(PID_VCT)).available).toBe(0);
  });

  it('鍵を破棄できなかった VC はプールに残し（再試行できる）、破棄できた分は削除してから失敗を投げる', async () => {
    const { wallet, pool, keys } = await injected();
    await wallet.requestBatchIssuance(offerURI(), { count: 2 });
    const entries = await pool.list(PID_VCT);
    await expire(pool, entries);
    keys.failDestroyFor = entries[0]?.keyHandle;

    await expect(wallet.purgeExpiredBatchCredentials()).rejects.toThrow('destroy failed');

    expect((await pool.list()).map((entry) => entry.id)).toEqual([entries[0]?.id ?? '']);
    keys.failDestroyFor = undefined;
    expect(await wallet.purgeExpiredBatchCredentials()).toEqual({ removed: 1 });
    expect(await pool.list()).toEqual([]);
  });
});

describe('requestBatchIssuance: 追加の防御', () => {
  it('count を省略すると min(10, Issuer の batch_size) 枚（batch_size が 4 なら 4 枚）', async () => {
    const small = await injected({ batchSize: 4 });
    expect((await small.wallet.requestBatchIssuance(offerURI())).count).toBe(4);
    const large = await injected({ batchSize: 50 });
    expect((await large.wallet.requestBatchIssuance(offerURI())).count).toBe(10);
  });

  it('opts.vct と違う vct の VC が返れば 8020(batch_vct_mismatch)。プールは空で鍵は破棄される', async () => {
    const h = await injected();

    expect(
      await failureOf(() =>
        h.wallet.requestBatchIssuance(offerURI(), { count: 2, vct: 'urn:other:1' }),
      ),
    ).toEqual({ code: '8020', reason: 'batch_vct_mismatch' });
    expect(await h.pool.list()).toEqual([]);
    expect(h.keys.destroyed).toHaveLength(2);
  });

  it('鍵供給元が同じ公開鍵を 2 本返したら Token Request の前に 8020(invalid_batch_key)。作った鍵は破棄する', async () => {
    const h = await injected(
      {},
      {
        wrapKeys: (inner) => {
          let first: BatchKey | undefined;
          return {
            generate: async () => {
              first ??= await inner.generate();
              return first.handle === ''
                ? first
                : { handle: `${first.handle}`, signer: first.signer };
            },
            resolve: (handle) => inner.resolve(handle),
            destroy: (handle) => inner.destroy(handle),
          };
        },
      },
    );

    expect(await failureOf(() => h.wallet.requestBatchIssuance(offerURI(), { count: 2 }))).toEqual({
      code: '8020',
      reason: 'invalid_batch_key',
    });
    expect(h.stub.calls.some((call) => call.url === TOKEN_URL)).toBe(false);
    expect(h.keys.generated).toHaveLength(1);
    expect(h.keys.destroyed).toHaveLength(1);
  });

  it('鍵供給元の戻り値の handle が欠落・非文字列、signer が不正なら 8020(invalid_batch_key)', async () => {
    for (const bad of [
      {},
      { handle: 5 },
      { handle: 'h' },
      {
        handle: 'h',
        signer: {
          alg: 'ES256',
          kid: 'no-fragment',
          publicKeyJwk: {},
          sign: () => new Uint8Array(),
        },
      },
      { handle: 'h', signer: { alg: 'ES256', kid: 'did:key:z#z', publicKeyJwk: {} } },
    ]) {
      const h = await injected(
        {},
        {
          wrapKeys: (inner) => ({
            ...inner,
            generate: async () => bad as unknown as BatchKey,
            resolve: (x) => inner.resolve(x),
            destroy: async () => {},
          }),
        },
      );
      expect(
        await failureOf(() => h.wallet.requestBatchIssuance(offerURI(), { count: 2 })),
      ).toEqual({
        code: '8020',
        reason: 'invalid_batch_key',
      });
      expect(h.stub.calls.some((call) => call.url === TOKEN_URL)).toBe(false);
    }
  });

  it('破棄が同期的に throw する鍵供給元でも、元の失敗を隠さず、残りの鍵も破棄する', async () => {
    const destroyed: string[] = [];
    const h = await injected(
      { forgeIndex: 0 },
      {
        wrapKeys: (inner) => ({
          generate: () => inner.generate(),
          resolve: (handle) => inner.resolve(handle),
          destroy: (handle) => {
            destroyed.push(handle);
            if (destroyed.length === 1) {
              throw new Error('sync throw');
            }
            return inner.destroy(handle);
          },
        }),
      },
    );

    expect(
      (await failureOf(() => h.wallet.requestBatchIssuance(offerURI(), { count: 3 }))).code,
    ).toBe('3010');
    expect(destroyed).toHaveLength(3);
  });
});

describe('consume / status / purge: 注入されたプール・鍵供給元の不備', () => {
  it('rp / vct が文字列でなければプールを壊さず 8020(invalid_batch_argument)', async () => {
    const { wallet, pool } = await injected();
    await wallet.requestBatchIssuance(offerURI(), { count: 2 });

    for (const rp of [5, {}, null, ['x']] as unknown[] as string[]) {
      expect(await failureOf(() => wallet.consumeBatchCredential(PID_VCT, { rp }))).toEqual({
        code: '8020',
        reason: 'invalid_batch_argument',
      });
    }
    for (const vct of [5, '', undefined] as unknown[] as string[]) {
      expect((await failureOf(() => wallet.consumeBatchCredential(vct))).code).toBe('8020');
      expect((await failureOf(() => wallet.getBatchPoolStatus(vct))).code).toBe('8020');
    }
    expect((await pool.list()).every((entry) => !entry.used)).toBe(true);
    expect((await wallet.getBatchPoolStatus(PID_VCT)).available).toBe(2);
  });

  it('引数不正でも consumeBatchCredential は同期に投げず、reject された Promise を返す', async () => {
    const { wallet } = await injected();

    const pending = wallet.consumeBatchCredential(5 as unknown as string);

    expect(pending).toBeInstanceOf(Promise);
    await expect(pending).rejects.toMatchObject({ code: '8020' });
  });

  it('壊れたレコードが混ざっても、他の VC の消費・状態・パージは動く', async () => {
    const storage = new MemoryStorage();
    const stub = createBatchStub();
    const wallet = await createWallet({ storage, eudiFetchImpl: stub.fetchImpl });
    await wallet.importMnemonic(TEST_MNEMONIC);
    await wallet.setActivePersona((await wallet.createPersona()).id);
    await wallet.requestBatchIssuance(offerURI(), { count: 2 });
    await storage.set('eudi/batch/entry/broken', new TextEncoder().encode('{'));

    expect((await wallet.getBatchPoolStatus(PID_VCT)).available).toBe(2);
    expect((await wallet.consumeBatchCredential(PID_VCT)).credential.vct).toBe(PID_VCT);
    expect(await wallet.purgeExpiredBatchCredentials()).toEqual({ removed: 0 });
  });

  it('1 件の signer を解決できなくても、その VC は消費せず次の VC を返す。全て失敗なら最後の失敗', async () => {
    let failFor: ((handle: string) => boolean) | undefined;
    const h = await injected(
      {},
      {
        wrapKeys: (inner) => ({
          generate: () => inner.generate(),
          destroy: (handle) => inner.destroy(handle),
          resolve: (handle) =>
            failFor?.(handle) === true
              ? Promise.reject(new Error('wscd key gone'))
              : inner.resolve(handle),
        }),
      },
    );
    await h.wallet.requestBatchIssuance(offerURI(), { count: 2 });
    const entries = await h.pool.list(PID_VCT);
    // 先に期限が来る方（= 先に選ばれる方）を使えなくする。
    const first = [...entries].sort((a, b) => a.expiresAt - b.expiresAt)[0] as BatchPoolEntry;
    await h.pool.update({ ...first, expiresAt: first.expiresAt - 1_000 });
    failFor = (handle) => handle === first.keyHandle;

    const consumed = await h.wallet.consumeBatchCredential(PID_VCT);

    expect(consumed.credential.raw).not.toBe(first.vc);
    expect((await h.pool.list(PID_VCT)).find((entry) => entry.id === first.id)?.used).toBe(false);

    failFor = () => true;
    await expect(h.wallet.consumeBatchCredential(PID_VCT)).rejects.toThrow('wscd key gone');
    expect((await h.pool.list(PID_VCT)).filter((entry) => entry.used)).toHaveLength(1);
  });

  it('list(vct) が絞り込まないプールでも、他の vct の VC を消費・上書き・集計しない', async () => {
    const h = await injected(
      {},
      {
        wrapPool: (inner) => ({
          list: () => inner.list(),
          add: (entries) => inner.add(entries),
          update: (entry) => inner.update(entry),
          remove: (ids) => inner.remove(ids),
        }),
      },
    );
    await h.wallet.requestBatchIssuance(offerURI(), { count: 2 });

    expect(
      (await failureOf(() => h.wallet.consumeBatchCredential('urn:eudi:eaa:other:1'))).code,
    ).toBe('10401');
    expect(await h.wallet.getBatchPoolStatus('urn:eudi:eaa:other:1')).toMatchObject({
      total: 0,
      available: 0,
    });
    expect(
      (await h.pool.list(PID_VCT)).every((entry) => !entry.used && entry.vct === PID_VCT),
    ).toBe(true);
  });

  it('list が配列でなければ 8020(invalid_batch_pool)', async () => {
    const h = await injected(
      {},
      {
        wrapPool: (inner) => ({
          list: async () => ({}) as never,
          add: (entries) => inner.add(entries),
          update: (entry) => inner.update(entry),
          remove: (ids) => inner.remove(ids),
        }),
      },
    );

    expect((await failureOf(() => h.wallet.getBatchPoolStatus(PID_VCT))).code).toBe('8020');
  });

  it('minValidityMs: 残りの有効期間が足りない VC は選ばない', async () => {
    const { wallet, pool } = await injected();
    await wallet.requestBatchIssuance(offerURI(), { count: 2 });
    for (const entry of await pool.list(PID_VCT)) {
      await pool.update({ ...entry, expiresAt: Date.now() + 5_000 });
    }

    expect(
      (await failureOf(() => wallet.consumeBatchCredential(PID_VCT, { minValidityMs: 60_000 })))
        .code,
    ).toBe('10401');
    expect(
      (await wallet.consumeBatchCredential(PID_VCT, { minValidityMs: 1_000 })).credential.vct,
    ).toBe(PID_VCT);
    expect(
      (await failureOf(() => wallet.consumeBatchCredential(PID_VCT, { minValidityMs: -1 }))).code,
    ).toBe('8020');
  });

  it('パージ: 期限内の VC と鍵ハンドルを共有する期限切れ VC は、鍵を破棄せずに削除する。keyHandle を欠く期限切れも削除する', async () => {
    const removed: string[] = [];
    const noHandle = {
      id: 'no-handle',
      vct: PID_VCT,
      vc: 'vc',
      used: false,
      expiresAt: Date.now() - 1,
    } as unknown as BatchPoolEntry;
    const h = await injected(
      {},
      {
        wrapPool: (inner) => ({
          list: async (vct) => [...(await inner.list(vct)), noHandle],
          add: (entries) => inner.add(entries),
          update: (entry) => inner.update(entry),
          remove: async (ids) => {
            removed.push(...ids);
            await inner.remove(ids);
          },
        }),
      },
    );
    await h.wallet.requestBatchIssuance(offerURI(), { count: 2 });
    const [live, other] = (await h.pool.list(PID_VCT)) as [BatchPoolEntry, BatchPoolEntry];
    // other を期限切れにし、live と同じ鍵ハンドルにする。
    await h.pool.update({ ...other, keyHandle: live.keyHandle, expiresAt: Date.now() - 1 });

    expect(await h.wallet.purgeExpiredBatchCredentials()).toEqual({ removed: 2 });

    expect(h.keys.destroyed).toEqual([]);
    expect(removed.sort()).toEqual([other.id, 'no-handle'].sort());
    expect((await h.pool.list()).map((entry) => entry.id)).toEqual([live.id]);
  });
});

describe('presentPID: 保持した PID が無いとき', () => {
  it('8035(no_stored_credential) は retriable: false。送信しない', async () => {
    const { wallet, stub } = await injected();

    const error = await wallet.presentPID(requestURI(), ['family_name']).then(
      () => undefined,
      (caught: unknown) => caught,
    );

    expect(error).toMatchObject({
      code: '8035',
      context: { reason: 'no_stored_credential' },
      retriable: false,
    });
    expect(stub.calls).toHaveLength(0);
  });
});

describe('presentPID: signer は credential の cnf 鍵でなければならない', () => {
  it('別の VC の signer を渡すと 8035(signer_credential_mismatch)。署名・送信しない', async () => {
    const { wallet, stub } = await injected();
    await wallet.requestBatchIssuance(offerURI(), { count: 2 });
    const a = await wallet.consumeBatchCredential(PID_VCT);
    const b = await wallet.consumeBatchCredential(PID_VCT);
    const before = stub.calls.length;

    expect(
      await failureOf(() =>
        wallet.presentPID(requestURI(), ['family_name'], {
          credential: a.credential as PIDCredential,
          signer: b.signer,
        }),
      ),
    ).toEqual({ code: '8035', reason: 'signer_credential_mismatch' });
    // 渡した入力（signer と credential の組）が原因なので、同じ入力で再試行しても通らない。
    await expect(
      wallet.presentPID(requestURI(), ['family_name'], {
        credential: a.credential as PIDCredential,
        signer: b.signer,
      }),
    ).rejects.toMatchObject({ retriable: false });
    expect(stub.calls).toHaveLength(before);
  });
});
