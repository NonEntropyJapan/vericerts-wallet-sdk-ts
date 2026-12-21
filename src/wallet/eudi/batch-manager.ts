/**
 * Batch Credential Issuance の受領・消費の実装（`requestBatchIssuance` / `consumeBatchCredential` /
 * `getBatchPoolStatus` / `purgeExpiredBatchCredentials`）。
 *
 * **`Wallet`（`createWallet`）に依存しない。** ペルソナ・`KeyManager`・WUA・Dashboard ログ・`Storage` の既定実装は
 * 一切 import せず、プール（{@link BatchPoolStore}）・短命鍵（{@link BatchKeyProvider}）・受領フローの依存
 * （{@link BatchCredentialManagerOptions.receiveDeps}）を呼び出し側から受け取る。Node の `Buffer` や `cbor-x` を
 * 引かない（`wallet-migration` 側にしか無い）ので、ブラウザ拡張の background script からも軽量に使える
 * （公開名は `./eudi` の `BatchCredentialManager`）。`Wallet` の同名メソッドは `EudiFacade` がこのクラスへ委譲する。
 *
 * 通信と受領後検査の部品は既存のものを使い、ここは配線だけを持つ（ロジックを複製しない）。
 *
 * - 通信: `receiveRawBatchCredentials`（`internal/auth/eudi/issuance/batch.ts`）。
 * - 受領した各 VC の検査: 単一受領と同じ `parseReceivedPID` / `parseReceivedEAA`（Rulebook / Catalogue /
 *   `issuerAllowList`）と `verifyReceivedAttestation`（Issuer 署名の既定検証）。
 * - 消費・残量・パージ・補充判定: `eudi/batch` の `consumeCredential` / `purgeExpired` / `evaluateRefill`。
 *
 * ## 決定事項（Issue #25 D1〜D6）
 *
 * - D1 プール: {@link BatchPoolStore} を DI（`Wallet` の既定は `Storage`）。D2 短命鍵: {@link BatchKeyProvider} を DI（`Wallet` の既定は HD 導出）。
 * - D3 ワイヤ: 単一受領と同じ `credentialRequestVersion` の切替（旧 Draft = `vct` + `proofs.jwt`、1.0 =
 *   `credential_configuration_id` + `proofs.jwt`）。Batch 非対応・`batch_size` 超過・件数不一致は拒否（`8020`）。
 * - D4 全か無か: どれか 1 件でも検査・`cnf.jwk` の対応付けに失敗したら、プールへ何も入れず、生成した鍵を全て破棄する。
 * - D5 補充: `getBatchPoolStatus` は判定を返すだけ。補充の起動（新しい Offer での `requestBatchIssuance`）は呼び出し側。
 * - D6 消費: VC と signer のセットを返す。枯渇は `10401`（`10020` は予約のまま使わない）。
 *
 * 注入された {@link BatchPoolStore} / {@link BatchKeyProvider} の戻り値は呼び出し側の実装が返す値なので、型・形・重複を
 * 検査してから使い、プロパティは own 限定で読む（`Object.prototype` 汚染値や不備のある実装を信じない）。
 */

import { receiveRawBatchCredentials } from '../../internal/auth/eudi/issuance/batch.js';
import { decodeReceivedCredential } from '../../internal/auth/eudi/issuance/decode.js';
import {
  parseReceivedEAA,
  parseReceivedPID,
  readReceivedBinding,
  restoreReceivedCredential,
} from '../../internal/auth/eudi/issuance/received-credential.js';
import type { ReceiveDeps } from '../../internal/auth/eudi/issuance/types.js';
import type { CredentialSigner } from '../../internal/credential/vc/signer.js';
import { ErrorCodes, VericertsError } from '../../internal/errors.js';
import {
  consumeCredential,
  evaluateRefill,
  purgeExpired,
} from '../../internal/eudi/batch/index.js';
import type { AttestationCatalogueSource } from '../../internal/eudi/pid/index.js';
import { PID_VCT } from '../../internal/eudi/pid/index.js';
import { publicKeyJwkMatches } from '../../internal/eudi/wua/jwk-match.js';
import { KeyLock } from '../../internal/primitives/key-lock.js';
import { isNonBlankString } from '../../internal/prototype-safety/non-empty-string.js';
import {
  nonObjectPrototypeProperty,
  ownProperty,
} from '../../internal/prototype-safety/own-property.js';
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
  ExpiredBatchCredential,
} from './batch-ports.js';
import { verifyReceivedAttestation } from './receive-verify.js';

/** プールの消費・パージを直列化するロックのキー（同一 {@link BatchCredentialManager} 内）。 */
const POOL_LOCK_KEY = 'batch-pool';

function batchFailure(reason: string): VericertsError {
  return new VericertsError(ErrorCodes.CREDENTIAL_REQUEST_FAILED, { context: { reason } });
}

/** 注入された鍵供給元が返した署名器か（`kid` は `did#fragment`、`sign` は関数、`publicKeyJwk` は object）を確かめる。 */
function readBatchSigner(candidate: unknown): CredentialSigner {
  if (typeof candidate !== 'object' || candidate === null) {
    throw batchFailure('invalid_batch_key');
  }
  const kid = nonObjectPrototypeProperty<unknown>(candidate, 'kid');
  const sign = nonObjectPrototypeProperty<unknown>(candidate, 'sign');
  const jwk = nonObjectPrototypeProperty<unknown>(candidate, 'publicKeyJwk');
  const alg = nonObjectPrototypeProperty<unknown>(candidate, 'alg');
  const hash = typeof kid === 'string' ? kid.indexOf('#') : -1;
  if (
    typeof kid !== 'string' ||
    hash <= 0 ||
    hash === kid.length - 1 ||
    typeof sign !== 'function' ||
    typeof jwk !== 'object' ||
    jwk === null ||
    typeof alg !== 'string'
  ) {
    throw batchFailure('invalid_batch_key');
  }
  // 呼び出しのたびに読み直さず、検査した値で組み直す（検査と使用の値が食い違う余地を残さない）。
  return {
    alg: alg as CredentialSigner['alg'], // 検査は文字列まで。値の妥当性は `generateProofJWT` が署名時に確かめる。
    publicKeyJwk: jwk as CredentialSigner['publicKeyJwk'], // 検査は object まで。同上。
    kid,
    sign: (input) => (sign as (this: object, i: Uint8Array) => Uint8Array).call(candidate, input),
  };
}

/** 公開鍵 JWK の同一性の指紋（同じ鍵を 2 本返す鍵供給元を検出する）。 */
function jwkFingerprint(jwk: object): string {
  return JSON.stringify(
    ['kty', 'crv', 'x', 'y'].map((member) => ownProperty<unknown>(jwk, member) ?? null),
  );
}

/** `rp` / `vct` などの文字列引数。文字列でなければ拒否する（プールのレコードを壊さない）。 */
function requireString(value: unknown, allowEmpty: boolean): string {
  if (typeof value !== 'string' || (!allowEmpty && value.length === 0)) {
    throw batchFailure('invalid_batch_argument');
  }
  return value;
}

/** 期限切れで外す VC（`keyHandle` は破棄する短命鍵。結果には含めない）。 */
type ExpiredEntry = ExpiredBatchCredential & { readonly keyHandle: string };

/** {@link BatchCredentialManager} の依存。 */
export interface BatchCredentialManagerOptions {
  /** Batch プール（D1）。`list` / `add` / `update` / `remove` を実装する保管先。 */
  readonly pool: BatchPoolStore;
  /** 短命鍵の供給元（D2）。 */
  readonly keys: BatchKeyProvider;
  /** PID 以外の受領 VC を検査する Catalogue（`createRecordCatalogueSource` / `resolveAttestationCatalogue`）。 */
  readonly catalogue: AttestationCatalogueSource;
  /** 受領 VC の Issuer 署名を検証する鍵解決の材料（`buildReceivedIssuerTrust`）。 */
  readonly issuerTrust: ReceivedIssuerTrust;
  /**
   * `requestBatchIssuance` ごとに呼ばれ、受領フローの依存（Token Request の認証に使う `signer` / `holderDid` / `keyId`、
   * `fetchImpl`、WUA を添付するなら `buildClientAttestation`、`metrics` など）を返す。
   *
   * 引数は呼び出し側が渡した `BatchIssuanceOptions` そのまま。`createDpopProof` / `profile` /
   * `keyAttestationProvider` をこの関数の戻り値へ載せるかどうかは呼び出し側の実装が決める。
   * `credentialRequestVersion` は `opts` の値が戻り値の値より優先される。
   */
  readonly receiveDeps: (opts: BatchIssuanceOptions) => ReceiveDeps | Promise<ReceiveDeps>;
}

/**
 * Batch Credential Issuance の受領・消費。`Wallet` なしで使える。同じインスタンスの消費・パージは直列化される。
 *
 * 同じプールを複数のインスタンスから同時に書くと直列化されない。1 つのプールには 1 つのインスタンスを使うこと。
 */
export class BatchCredentialManager {
  private readonly lock = new KeyLock();
  private readonly pool: BatchPoolStore;
  private readonly keys: BatchKeyProvider;
  private readonly catalogue: AttestationCatalogueSource;
  private readonly issuerTrust: ReceivedIssuerTrust;
  private readonly receiveDeps: BatchCredentialManagerOptions['receiveDeps'];

  /**
   * @throws `pool` / `keys` / `catalogue` / `issuerTrust` / `receiveDeps` のいずれかが欠けている場合
   *         （code `8020`、`reason: 'invalid_batch_manager_options'`）。
   */
  constructor(options: BatchCredentialManagerOptions) {
    // 生成時に 1 回だけ読み、以後は保持した値を使う。`Object.prototype` 由来の値は採らない（own / class メソッドのみ）。
    const pool = nonObjectPrototypeProperty<BatchPoolStore>(options, 'pool');
    const keys = nonObjectPrototypeProperty<BatchKeyProvider>(options, 'keys');
    const catalogue = nonObjectPrototypeProperty<AttestationCatalogueSource>(options, 'catalogue');
    const issuerTrust = nonObjectPrototypeProperty<ReceivedIssuerTrust>(options, 'issuerTrust');
    const receiveDeps = nonObjectPrototypeProperty<BatchCredentialManagerOptions['receiveDeps']>(
      options,
      'receiveDeps',
    );
    if (
      pool === undefined ||
      keys === undefined ||
      catalogue === undefined ||
      issuerTrust === undefined ||
      typeof receiveDeps !== 'function'
    ) {
      throw batchFailure('invalid_batch_manager_options');
    }
    this.pool = pool;
    this.keys = keys;
    this.catalogue = catalogue;
    this.issuerTrust = issuerTrust;
    this.receiveDeps = receiveDeps.bind(options);
  }

  /**
   * Offer から短命 VC を 1 セッションで複数発行し、プールへ追加する。全か無か（D4）。ただし受領時の期限切れだけは例外（D7）。
   *
   * 短命鍵は、Issuer が Batch を送れると分かった後（Token Request の前）に作る。非対応・上限超過なら 1 本も作らない。
   *
   * **期限切れ（D7）**: 署名・`cnf.jwk`・`vct`・件数などの検査がすべて通ったうえで、受領時点ですでに期限切れの VC があれば、
   * その VC だけをプールへ入れず、対応する短命鍵を破棄する。期限内の VC はプールへ入れる。外した枚数と VC は結果の
   * `expiredCount` / `expired` で返す。全件が期限切れなら `8020`（`batch_credential_expired`）で失敗にする。
   * 外した VC の鍵を破棄できなかった場合は、プールへ何も入れずに失敗にする（鍵を残さない）。
   *
   * @throws アクティブペルソナ未設定（`2005`）、grant 不正（`3003`）、Issuer 通信失敗（`3004`）、Token Request 失敗
   *         （`8010`）、Batch 非対応・`count` 不正・上限超過・件数不一致・`cnf.jwk` 不一致・`exp` 欠落・全件が失効済み
   *         （`batch_credential_expired`）・`vct` 不一致・鍵供給元の不備・遅延発行（`8020`）、Issuer 署名不一致（`3010`）、
   *         PID 検査失敗（`10001` / `10002`）、Catalogue 未登録（`10003`）。失敗時はプールを変えず、生成した短命鍵を破棄する。
   */
  async requestBatchIssuance(
    offerURI: string,
    opts?: BatchIssuanceOptions,
  ): Promise<BatchIssuanceResult> {
    const source = opts ?? {};
    const count = ownProperty<number>(source, 'count');
    const vctOverride = ownProperty<string>(source, 'vct');
    const version = ownProperty<BatchIssuanceOptions['credentialRequestVersion']>(
      source,
      'credentialRequestVersion',
    );
    const receiveDeps = await this.receiveDeps(source);
    // 不正な値は `receiveRawBatchCredentials` の `resolveReceiveDeps` が通信の前に `8020` で拒否する。
    const deps =
      version === undefined ? receiveDeps : { ...receiveDeps, credentialRequestVersion: version };
    const generated: BatchKey[] = [];
    // 破棄に使うハンドル。検査に通らない鍵でも、ハンドルが読めれば破棄する。
    const handles: string[] = [];
    try {
      const received = await receiveRawBatchCredentials(
        offerURI,
        deps,
        count,
        (n) => this.generateKeys(n, generated, handles),
        // `parseCredentialOffer` が `credential_configuration_ids` の非空を保証する。
        (offer) =>
          isNonBlankString(vctOverride)
            ? vctOverride
            : (offer.credential_configuration_ids[0] as string),
        issuerMetadataFetcherOf(this.issuerTrust),
      );
      const expectedVct = received.announcedVct ?? vctOverride;
      const { vct, entries, expired } = await this.verifyAndAlign(
        received.credentials,
        generated,
        expectedVct,
        source,
      );
      // 外した VC の鍵はプールへ入れる前に破棄する。失敗したらバッチ全体を失敗にし（下の catch が残りも破棄する）、鍵を残さない。
      for (const dropped of expired) {
        await this.keys.destroy(dropped.keyHandle);
      }
      await this.pool.add(entries);
      return {
        vct,
        count: entries.length,
        expiredCount: expired.length,
        expired: expired.map(({ index, vc, expiresAt }) => ({ index, vc, expiresAt })),
      };
    } catch (error) {
      // 全か無か。元の失敗を隠さないよう、破棄側の失敗（同期 throw も）は捨てる。鍵は seed から再導出できるが、
      // 連番は戻さないので別の VC に束縛されることはない。
      await Promise.allSettled(
        [...new Set(handles)].map(async (handle) => this.keys.destroy(handle)),
      );
      throw error;
    }
  }

  /**
   * `vct` の未使用・未期限切れの VC を 1 枚消費し、VC とその `cnf` 鍵の signer を返す（D6）。
   *
   * 最も早く期限が来る VC から使う（`consumeCredential`）。消費済みの記録は、signer を解決できた後・返す前に書く。
   * 1 件の復元・signer 解決に失敗しても（その VC は消費せず）次の候補へ進む。候補が尽きたとき、失敗があればその失敗を、
   * 無ければ枯渇（`10401`）を投げる。
   *
   * @throws 有効な VC が無い（枯渇。`10401`）、候補が全て復元・signer 解決に失敗した（最後の失敗）、
   *         `vct` / `rp` が文字列でない（`8020`、`invalid_batch_argument`）場合。
   */
  async consumeBatchCredential(
    vct: string,
    opts?: ConsumeBatchOptions,
  ): Promise<ConsumedBatchCredential> {
    const wanted = requireString(vct, false);
    const rp = ownProperty<unknown>(opts ?? {}, 'rp');
    const consumer = rp === undefined ? '' : requireString(rp, true);
    const margin = ownProperty<number>(opts ?? {}, 'minValidityMs') ?? 0;
    if (!Number.isFinite(margin) || margin < 0) {
      throw batchFailure('invalid_batch_argument');
    }
    return this.lock.run(POOL_LOCK_KEY, async () => {
      const now = Date.now();
      let candidates = await this.listFor(wanted);
      let lastFailure: unknown;
      for (;;) {
        // `consumeCredential` の基準時刻を進めて、残りの有効期間が足りない VC を選ばない（記録の `consumedAt` は実時刻）。
        const result = consumeCredential(candidates, now + margin, consumer);
        const item = result.item;
        if (!result.consumed || item === undefined) {
          if (lastFailure !== undefined) {
            throw lastFailure;
          }
          throw new VericertsError(ErrorCodes.BATCH_POOL_EXHAUSTED);
        }
        try {
          const credential = restoreReceivedCredential(ownProperty<string>(item, 'vc') ?? '');
          const signer = readBatchSigner(
            await this.keys.resolve(ownProperty<string>(item, 'keyHandle') ?? ''),
          );
          await this.pool.update({ ...item, vct: wanted, consumedAt: now });
          return { credential, signer };
        } catch (error) {
          // この 1 件は使えない（消費しない）。他の VC まで止めないよう、次の候補へ進む。
          lastFailure = error;
          candidates = candidates.filter(
            (entry) => ownProperty<string>(entry, 'id') !== ownProperty<string>(item, 'id'),
          );
        }
      }
    });
  }

  /**
   * `vct` のプールの残量と補充の要否を返す（D5。補充の起動は呼び出し側）。
   *
   * @throws プールの保管先が読めない場合、`vct` が文字列でない場合（`8020`、`invalid_batch_argument`）。
   */
  async getBatchPoolStatus(vct: string, opts?: BatchPoolStatusOptions): Promise<BatchPoolStatus> {
    const wanted = requireString(vct, false);
    const source = opts ?? {};
    const entries = await this.listFor(wanted);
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
    return { vct: wanted, total: entries.length, ...decision };
  }

  /**
   * 期限切れの VC を全 VC Type から削除し、その短命鍵を破棄する。
   *
   * 鍵を破棄できなかった VC はプールに残す（次回のパージで再試行できる。ハンドルを失って鍵が残留しないため）。
   * 破棄できた分を削除してから、最初の失敗を投げる。期限内の VC が同じ鍵ハンドルを使っている場合は、その鍵は破棄しない。
   */
  purgeExpiredBatchCredentials(): Promise<BatchPurgeResult> {
    return this.lock.run(POOL_LOCK_KEY, async () => {
      const entries = await this.listFor(undefined);
      const { pool: kept } = purgeExpired(entries, Date.now());
      const keptSet = new Set<unknown>(kept);
      const expired = entries.filter((entry) => !keptSet.has(entry));
      const liveHandles = new Set(kept.map((entry) => ownProperty<string>(entry, 'keyHandle')));
      const removable: BatchPoolEntry[] = [];
      let failure: { reason: unknown } | undefined;
      for (const entry of expired) {
        const handle = ownProperty<string>(entry, 'keyHandle');
        try {
          if (handle !== undefined && !liveHandles.has(handle)) {
            await this.keys.destroy(handle);
          }
          removable.push(entry);
        } catch (error) {
          failure ??= { reason: error };
        }
      }
      await this.pool.remove(removable.map((entry) => ownProperty<string>(entry, 'id') ?? ''));
      if (failure !== undefined) {
        throw failure.reason;
      }
      return { removed: removable.length };
    });
  }

  /**
   * プールの一覧を読み、配列でない戻り・`vct` が違う要素・必須項目を欠く要素を除く（注入されたプールの戻り値を信じない）。
   * `vct` 省略時は全件。
   */
  private async listFor(vct: string | undefined): Promise<BatchPoolEntry[]> {
    const listed: unknown = await this.pool.list(vct);
    if (!Array.isArray(listed)) {
      throw batchFailure('invalid_batch_pool');
    }
    return listed.filter(
      (entry): entry is BatchPoolEntry =>
        typeof entry === 'object' &&
        entry !== null &&
        typeof ownProperty<unknown>(entry, 'id') === 'string' &&
        (vct === undefined || ownProperty<unknown>(entry, 'vct') === vct),
    );
  }

  /**
   * 短命鍵を `n` 本作り、署名器を検査して返す。ハンドル重複・公開鍵重複・不備は `8020`（`invalid_batch_key`）。
   * 作った鍵（ハンドルが読めたもの）は、失敗しても `handles` に残り、呼び出し側が破棄する。
   */
  private async generateKeys(
    n: number,
    generated: BatchKey[],
    handles: string[],
  ): Promise<CredentialSigner[]> {
    const seenHandles = new Set<string>();
    const seenKeys = new Set<string>();
    const signers: CredentialSigner[] = [];
    for (let index = 0; index < n; index += 1) {
      const key: unknown = await this.keys.generate();
      const handle =
        typeof key === 'object' && key !== null ? ownProperty<unknown>(key, 'handle') : undefined;
      if (!isNonBlankString(handle)) {
        throw batchFailure('invalid_batch_key');
      }
      handles.push(handle);
      const signer = readBatchSigner(ownProperty<unknown>(key as object, 'signer'));
      const fingerprint = jwkFingerprint(signer.publicKeyJwk);
      if (seenHandles.has(handle) || seenKeys.has(fingerprint)) {
        throw batchFailure('invalid_batch_key');
      }
      seenHandles.add(handle);
      seenKeys.add(fingerprint);
      generated.push({ handle, signer });
      signers.push(signer);
    }
    return signers;
  }

  /**
   * 受領した全 VC を検査し、`cnf.jwk` で送った proof の鍵へ 1 対 1 に対応付けて、プールのエントリを組む（D4）。
   * 応答の並びには依存しない。1 件でも失敗すれば投げる。`expectedVct` があれば受領した `vct` と一致を要求する。
   *
   * 期限切れ（D7）は、全 VC の検査（署名・内容・`vct`・`cnf.jwk`）を通した後でだけ扱う。期限切れの VC も鍵への対応付けは
   * 必要で、対応しなければ全か無かで失敗にする。期限切れは `expired` へ分け、全件が期限切れなら `8020` で投げる。
   */
  private async verifyAndAlign(
    credentials: readonly string[],
    generated: readonly BatchKey[],
    expectedVct: string | undefined,
    opts: object,
  ): Promise<{ vct: string; entries: BatchPoolEntry[]; expired: ExpiredEntry[] }> {
    const now = Date.now();
    const expired: ExpiredEntry[] = [];
    const expiredSlots = new Set<number>();
    // 件数は proof の数と一致済みで、各 VC は未使用の別の鍵へ対応付ける（重複は `batch_cnf_mismatch`）ので、全スロットが埋まる。
    const aligned: (BatchPoolEntry | undefined)[] = generated.map(() => undefined);
    let batchVct = '';
    for (const [index, raw] of credentials.entries()) {
      await verifyReceivedAttestation(this.issuerTrust, opts, raw);
      const vct = this.checkContent(raw);
      if (
        (batchVct !== '' && vct !== batchVct) ||
        (expectedVct !== undefined && vct !== expectedVct)
      ) {
        throw batchFailure('batch_vct_mismatch');
      }
      batchVct = vct;
      const { cnfJwk, exp } = readReceivedBinding(raw);
      if (exp === undefined) {
        throw batchFailure('batch_credential_exp_missing');
      }
      const slot = this.slotOfBinding(cnfJwk, generated, aligned);
      const keyHandle = (generated[slot] as BatchKey).handle;
      const expiresAt = exp * 1000;
      aligned[slot] = { id: crypto.randomUUID(), vct, vc: raw, keyHandle, used: false, expiresAt };
      // 既に失効した VC は、入れた直後にパージ対象になるのでプールへ入れない（D7）。鍵の対応付けは済ませる。
      if (expiresAt <= now) {
        expiredSlots.add(slot);
        expired.push({ index, vc: raw, expiresAt, keyHandle });
      }
    }
    const entries = aligned.filter(
      (entry, slot): entry is BatchPoolEntry => entry !== undefined && !expiredSlots.has(slot),
    );
    // 期限内の VC が 1 枚も無い発行は成功にしない。
    if (entries.length === 0) {
      throw batchFailure('batch_credential_expired');
    }
    return { vct: batchVct, entries, expired };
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
