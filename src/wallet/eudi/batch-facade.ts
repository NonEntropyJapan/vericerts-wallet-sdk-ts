/**
 * Wallet の Batch Credential Issuance API の実装（`requestBatchIssuance` / `consumeBatchCredential` /
 * `getBatchPoolStatus` / `purgeExpiredBatchCredentials`）。`EudiFacade` が素通しで委譲する。
 *
 * 通信と受領後検査の部品は既存のものを使い、ここは配線だけを持つ（ロジックを複製しない）。
 *
 * - 通信: `receiveRawBatchCredentials`（`internal/auth/eudi/issuance/batch.ts`）。
 * - 受領した各 VC の検査: 単一受領と同じ `parseReceivedPID` / `parseReceivedEAA`（Rulebook / Catalogue /
 *   `issuerAllowList`）と `verifyReceivedAttestation`（Issuer 署名の既定検証）。
 * - 消費・残量・パージ・補充判定: `eudi/batch` の `consumeCredential` / `countAvailable`（`evaluateRefill` 経由）/
 *   `purgeExpired` / `evaluateRefill`。
 *
 * ## 決定事項（Issue #25 D1〜D6）
 *
 * - D1 プール: {@link BatchPoolStore} を DI（既定は `Storage`）。D2 短命鍵: {@link BatchKeyProvider} を DI（既定は HD 導出）。
 * - D3 ワイヤ: 単一受領と同じ `credentialRequestVersion` の切替（旧 Draft = `vct` + `proofs.jwt`、1.0 =
 *   `credential_configuration_id` + `proofs.jwt`）。Batch 非対応・`batch_size` 超過・件数不一致は拒否（`8020`）。
 * - D4 全か無か: どれか 1 件でも検査・`cnf.jwk` の対応付けに失敗したら、プールへ何も入れず、生成した鍵を全て破棄する。
 * - D5 補充: `getBatchPoolStatus` は判定を返すだけ。補充の起動（新しい Offer での `requestBatchIssuance`）は呼び出し側。
 * - D6 消費: VC と signer のセットを返す。枯渇は `10401`（`10020` は予約のまま使わない）。
 */

import { receiveRawBatchCredentials } from '../../internal/auth/eudi/issuance/batch.js';
import { decodeReceivedCredential } from '../../internal/auth/eudi/issuance/decode.js';
import {
  parseReceivedEAA,
  parseReceivedPID,
  readReceivedBinding,
  restoreReceivedCredential,
} from '../../internal/auth/eudi/issuance/received-credential.js';
import { ErrorCodes, VericertsError } from '../../internal/errors.js';
import {
  BATCH_DEFAULTS,
  consumeCredential,
  evaluateRefill,
  purgeExpired,
} from '../../internal/eudi/batch/index.js';
import type { AttestationCatalogueSource } from '../../internal/eudi/pid/index.js';
import { PID_VCT } from '../../internal/eudi/pid/index.js';
import { publicKeyJwkMatches } from '../../internal/eudi/wua/jwk-match.js';
import { KeyLock } from '../../internal/primitives/key-lock.js';
import { isNonBlankString } from '../../internal/prototype-safety/non-empty-string.js';
import { ownProperty } from '../../internal/prototype-safety/own-property.js';
import { issuerMetadataFetcherOf, type ReceivedIssuerTrust } from '../issuer-trust/index.js';
import type {
  BatchIssuanceOptions,
  BatchIssuanceResult,
  BatchKey,
  BatchKeyProvider,
  BatchPoolEntry,
  BatchPoolStatus,
  BatchPoolStatusOptions,
  BatchPoolStore,
  BatchPurgeResult,
  ConsumeBatchOptions,
  ConsumedBatchCredential,
} from './batch-ports.js';
import { buildReceiveDeps, type EudiDepsContext } from './deps.js';
import { verifyReceivedAttestation } from './receive-verify.js';

/** プールの消費・パージを直列化するロックのキー（同一 `Wallet` 内）。 */
const POOL_LOCK_KEY = 'batch-pool';

function batchFailure(reason: string): VericertsError {
  return new VericertsError(ErrorCodes.CREDENTIAL_REQUEST_FAILED, { context: { reason } });
}

/** `new Wallet` ごとの Batch API。 */
export class BatchFacade {
  private readonly lock = new KeyLock();

  constructor(
    private readonly depsContext: EudiDepsContext,
    private readonly catalogue: AttestationCatalogueSource,
    private readonly issuerTrust: ReceivedIssuerTrust,
    private readonly pool: BatchPoolStore,
    private readonly keys: BatchKeyProvider,
  ) {}

  /**
   * Offer から短命 VC を 1 セッションで `count` 個発行し、プールへ追加する。全か無か（D4）。
   *
   * @throws アクティブペルソナ未設定（`2005`）、grant 不正（`3003`）、Issuer 通信失敗（`3004`）、Token Request 失敗
   *         （`8010`）、Batch 非対応・`count` 不正・上限超過・件数不一致・`cnf.jwk` 不一致・`exp` 欠落・遅延発行
   *         （`8020`）、Issuer 署名不一致（`3010`）、PID 検査失敗（`10001` / `10002`）、Catalogue 未登録（`10003`）。
   *         失敗時はプールを変えず、生成した短命鍵を破棄する。
   */
  async requestBatchIssuance(
    offerURI: string,
    opts?: BatchIssuanceOptions,
  ): Promise<BatchIssuanceResult> {
    const source = opts ?? {};
    const count = ownProperty<number>(source, 'count') ?? BATCH_DEFAULTS.batchSize;
    if (!Number.isSafeInteger(count) || count < 2) {
      throw batchFailure('invalid_batch_size');
    }
    const vctOverride = ownProperty<string>(source, 'vct');
    const version = ownProperty<BatchIssuanceOptions['credentialRequestVersion']>(
      source,
      'credentialRequestVersion',
    );
    const receiveDeps = await buildReceiveDeps(this.depsContext, null, false, source);
    // 不正な値は `receiveRawBatchCredentials` の `resolveReceiveDeps` が通信の前に `8020` で拒否する。
    const deps =
      version === undefined ? receiveDeps : { ...receiveDeps, credentialRequestVersion: version };
    const generated: BatchKey[] = [];
    try {
      for (let index = 0; index < count; index += 1) {
        generated.push(await this.keys.generate());
      }
      const received = await receiveRawBatchCredentials(
        offerURI,
        deps,
        generated.map((key) => key.signer),
        // `parseCredentialOffer` が `credential_configuration_ids` の非空を保証する。
        (offer) =>
          isNonBlankString(vctOverride)
            ? vctOverride
            : (offer.credential_configuration_ids[0] as string),
        issuerMetadataFetcherOf(this.issuerTrust),
      );
      const { vct, entries } = await this.verifyAndAlign(received.credentials, generated, source);
      await this.pool.add(entries);
      return { vct, count: entries.length };
    } catch (error) {
      // 全か無か。元の失敗を隠さないよう、破棄側の失敗は捨てる（鍵は seed から再導出できるが、連番は戻さないので再利用されない）。
      await Promise.allSettled(generated.map((key) => this.keys.destroy(key.handle)));
      throw error;
    }
  }

  /**
   * `vct` の未使用・未期限切れの VC を 1 枚消費し、VC とその `cnf` 鍵の signer を返す（D6）。
   *
   * 最も早く期限が来る VC から使う（`consumeCredential`）。消費済みの記録は、signer を解決できた後・返す前に書く。
   *
   * @throws 有効な VC が無い（枯渇。`10401`）、signer を解決できない / 保存済み VC を復元できない場合。
   */
  consumeBatchCredential(
    vct: string,
    opts?: ConsumeBatchOptions,
  ): Promise<ConsumedBatchCredential> {
    const rp = ownProperty<string>(opts ?? {}, 'rp') ?? '';
    return this.lock.run(POOL_LOCK_KEY, async () => {
      const entries = await this.pool.list(vct);
      const result = consumeCredential(entries, Date.now(), rp);
      if (!result.consumed || result.item === undefined) {
        throw new VericertsError(ErrorCodes.BATCH_POOL_EXHAUSTED);
      }
      // 注入されたプールが返した値なので own 限定で読む（欠落・型不正は復元・解決の失敗として伝播する）。
      const credential = restoreReceivedCredential(ownProperty<string>(result.item, 'vc') ?? '');
      const signer = await this.keys.resolve(ownProperty<string>(result.item, 'keyHandle') ?? '');
      // `consumeCredential` は `list` の要素を展開した写しを返す（`vct` を含む全フィールド）。
      await this.pool.update({ ...result.item, vct });
      return { credential, signer };
    });
  }

  /**
   * `vct` のプールの残量と補充の要否を返す（D5。補充の起動は呼び出し側）。
   *
   * @throws プールの保管先が読めない場合（破損レコードは `6005`）。
   */
  async getBatchPoolStatus(vct: string, opts?: BatchPoolStatusOptions): Promise<BatchPoolStatus> {
    const source = opts ?? {};
    const entries = await this.pool.list(vct);
    const consecutiveFailures = ownProperty<number>(source, 'consecutiveFailures');
    const lastAttemptAt = ownProperty<number>(source, 'lastAttemptAt');
    const config = ownProperty<BatchPoolStatusOptions['config']>(source, 'config');
    const decision = evaluateRefill({
      pool: entries,
      now: Date.now(),
      ...(consecutiveFailures === undefined ? {} : { consecutiveFailures }),
      ...(lastAttemptAt === undefined ? {} : { lastAttemptAt }),
      ...(config === undefined ? {} : { config }),
    });
    return { vct, total: entries.length, ...decision };
  }

  /**
   * 期限切れの VC を全 VC Type から削除し、その短命鍵を破棄する。
   *
   * 鍵を破棄できなかった分はプールに残す（次回のパージで再試行できる。ハンドルを失って鍵が残留しないため）。
   * 破棄できた分を削除してから、最初の失敗を投げる。
   */
  purgeExpiredBatchCredentials(): Promise<BatchPurgeResult> {
    return this.lock.run(POOL_LOCK_KEY, async () => {
      const entries = await this.pool.list();
      const { removedKeyHandles } = purgeExpired(entries, Date.now());
      const outcomes = await Promise.allSettled(
        removedKeyHandles.map((handle) => this.keys.destroy(handle)),
      );
      const destroyedHandles = new Set(
        removedKeyHandles.filter((_, index) => outcomes[index]?.status === 'fulfilled'),
      );
      // 鍵を破棄できた分だけプールから外す（`keyHandle` は 1 件ごとに別。注入されたプールの値なので own 限定で読む）。
      const destroyedIds = entries
        .filter((entry) => destroyedHandles.has(ownProperty<string>(entry, 'keyHandle') ?? ''))
        .map((entry) => ownProperty<string>(entry, 'id') ?? '');
      await this.pool.remove(destroyedIds);
      const failure = outcomes.find((outcome) => outcome.status === 'rejected');
      if (failure?.status === 'rejected') {
        throw failure.reason;
      }
      return { removed: destroyedIds.length };
    });
  }

  /**
   * 受領した全 VC を検査し、`cnf.jwk` で送った proof の鍵へ 1 対 1 に対応付けて、プールのエントリを組む（D4）。
   * 応答の並びには依存しない。1 件でも失敗すれば投げる。
   */
  private async verifyAndAlign(
    credentials: readonly string[],
    generated: readonly BatchKey[],
    opts: object,
  ): Promise<{ vct: string; entries: BatchPoolEntry[] }> {
    // 件数は proof の数と一致済みで、各 VC は未使用の別の鍵へ対応付ける（重複は `batch_cnf_mismatch`）ので、全スロットが埋まる。
    const aligned: (BatchPoolEntry | undefined)[] = generated.map(() => undefined);
    let batchVct = '';
    for (const raw of credentials) {
      await verifyReceivedAttestation(this.issuerTrust, opts, raw);
      const vct = this.checkContent(raw);
      if (batchVct !== '' && vct !== batchVct) {
        throw batchFailure('batch_vct_mismatch');
      }
      batchVct = vct;
      const { cnfJwk, exp } = readReceivedBinding(raw);
      if (exp === undefined) {
        throw batchFailure('batch_credential_exp_missing');
      }
      const slot = this.slotOfBinding(cnfJwk, generated, aligned);
      aligned[slot] = {
        id: crypto.randomUUID(),
        vct,
        vc: raw,
        keyHandle: (generated[slot] as BatchKey).handle,
        used: false,
        expiresAt: exp * 1000,
      };
    }
    return {
      vct: batchVct,
      entries: aligned.filter((entry): entry is BatchPoolEntry => entry !== undefined),
    };
  }

  /** PID は Rulebook、それ以外は Catalogue を検査し、`vct` を返す。 */
  private checkContent(raw: string): string {
    const credential =
      decodeReceivedCredential(raw).vct === PID_VCT
        ? parseReceivedPID(raw)
        : parseReceivedEAA(raw, this.catalogue);
    return credential.vct;
  }

  /** `cnf.jwk` が一致する、まだ対応付けていない鍵の位置。無ければ `8020`（`batch_cnf_mismatch`）。 */
  private slotOfBinding(
    cnfJwk: Record<string, unknown> | undefined,
    generated: readonly BatchKey[],
    aligned: readonly (BatchPoolEntry | undefined)[],
  ): number {
    if (cnfJwk === undefined) {
      throw batchFailure('batch_cnf_mismatch');
    }
    const slot = generated.findIndex(
      (key, index) =>
        aligned[index] === undefined && publicKeyJwkMatches(cnfJwk, { ...key.signer.publicKeyJwk }),
    );
    if (slot < 0) {
      throw batchFailure('batch_cnf_mismatch');
    }
    return slot;
  }
}
