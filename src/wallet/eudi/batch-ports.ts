/**
 * Batch Credential Issuance の DI 口と、`Wallet` の Batch API が受け渡す型（Issue #25）。
 *
 * - **D1 プールのアクセス口（{@link BatchPoolStore}）**: Core SDK は chrome API を直接呼ばない。プールの保管先は
 *   呼び出し側が `createWallet({ batchPool })` で渡す（Extension は `BatchEntryStore` を包む）。省略時は
 *   `Storage` ベースの既定実装（`batch-pool-storage.ts`）。
 * - **D2 短命鍵の供給（{@link BatchKeyProvider}）**: 生成・解決・破棄の 3 操作。`createWallet({ batchKeys })` で渡す
 *   （WSCD 等へ差し替え）。省略時は `KeyManager` の HD 導出（`batch-keys.ts`）。
 */

import type { ReceiveCallOptions } from '../../internal/auth/eudi/issuance/index.js';
import type { CredentialSigner } from '../../internal/credential/vc/signer.js';
import type {
  BatchPoolItem,
  RefillConfig,
  RefillDecision,
} from '../../internal/eudi/batch/index.js';
import type {
  EAACredential,
  EAAReceiveOptions,
  PIDCredential,
} from '../../internal/eudi/pid/index.js';

/**
 * プールに保持する 1 件。{@link BatchPoolItem}（VC・鍵ハンドル・消費状態・期限）に、VC Type（`vct`）を足したもの。
 * `consumeBatchCredential(vct)` / `getBatchPoolStatus(vct)` が `vct` で絞り込めるようにするため。
 */
export interface BatchPoolEntry extends BatchPoolItem {
  /** VC Type URI（受領した VC の `vct`）。 */
  readonly vct: string;
}

/**
 * Batch プールのアクセス口（D1）。SDK は `requestBatchIssuance` が受領した VC と鍵ハンドルをここへ書き、
 * `consumeBatchCredential` / `getBatchPoolStatus` / `purgeExpiredBatchCredentials` がここを読む。
 *
 * 実装は単一ライタを仮定してよい（SDK は同一 `Wallet` 内の消費・パージを直列化する）。
 * `list` は読めないレコードで全体を失敗させず、読める分を返すこと（壊れた 1 件が消費・パージを止め続けないように。
 * SDK は戻り値を検証し、`vct` が違う要素は無視する）。
 */
export interface BatchPoolStore {
  /** `vct` を指定すればその VC Type だけ、省略すれば全件（期限切れ・消費済みを含む）を返す。 */
  list(vct?: string): Promise<readonly BatchPoolEntry[]>;
  /**
   * 複数件を追加する。**全件が保存されるか、1 件も保存されないか**のどちらかにすること
   * （一部だけ書いて失敗する実装は、SDK の全か無か（D4）を壊す。失敗時は書いた分を戻してから投げる。
   * 戻せなかった分は孤児の VC として残り得るので、その場合も呼び出し側は例外を投げること）。
   */
  add(entries: readonly BatchPoolEntry[]): Promise<void>;
  /** 既存の 1 件（`id` 一致）を置き換える（消費の記録）。 */
  update(entry: BatchPoolEntry): Promise<void>;
  /** `id` 一致の件を削除する。存在しない `id` は無視する。 */
  remove(ids: readonly string[]): Promise<void>;
}

/** 短命鍵 1 本。`signer` の `kid` は `did:key` の検証メソッド id（提示側が VP の `holder` DID を導くため）。 */
export interface BatchKey {
  /** 鍵の不透明なハンドル（プールの `BatchPoolItem.keyHandle` に保存され、`resolve` / `destroy` に渡る）。 */
  readonly handle: string;
  /** この鍵の署名器。`publicKeyJwk` が VC の `cnf.jwk` になる。 */
  readonly signer: CredentialSigner;
}

/**
 * 短命鍵の供給口（D2）。1 バッチの N 本の鍵は互いに異なり、他のバッチ・ペルソナ鍵とも共有しない。
 */
export interface BatchKeyProvider {
  /** 新しい短命鍵を 1 本作る。 */
  generate(): Promise<BatchKey>;
  /** 保存済みの `handle` から署名器を得る（提示時）。解決できなければ投げる。 */
  resolve(handle: string): Promise<CredentialSigner>;
  /**
   * 鍵を破棄する（パージ・バッチ失敗時）。破棄済みの `handle` は無視してよい（冪等）。
   * 既定実装は**メモリ上の消去だけ**で、seed を持つ者は同じパスから再導出できる（連番は戻さないので別の VC に束縛されない）。
   */
  destroy(handle: string): Promise<void>;
}

/**
 * `requestBatchIssuance` の呼び出しオプション。`verifyReceived`（Issuer 署名の既定検証の置換）と
 * `createDpopProof` / `profile` / `keyAttestationProvider` は `receivePID` / `receiveEAA` と同じ意味。
 */
export interface BatchIssuanceOptions extends EAAReceiveOptions, ReceiveCallOptions {
  /** 1 バッチで発行する VC の個数（2 以上の整数）。省略時は `BATCH_DEFAULTS.batchSize`。Issuer の `batch_size` を超えると拒否する。 */
  readonly count?: number;
  /**
   * Issuer Metadata が `vct` を告知しないときに Credential Request（旧 Draft 形）へ載せる VC Type。
   * 省略時は Offer の `credential_configuration_ids[0]`。1.0 形（`credentialRequestVersion: '1.0'`）では送らない。
   */
  readonly vct?: string;
  /**
   * Credential Request の本文の形（`ReceiveDeps.credentialRequestVersion` と同じ）。省略時は `'draft'`
   * （`{ vct, proofs: { jwt: [...] } }`）、`'1.0'` で OID4VCI 1.0 Final 形
   * （`{ credential_configuration_id, proofs: { jwt: [...] } }`）。SDK は Issuer のバージョンを推測しない。
   */
  readonly credentialRequestVersion?: 'draft' | '1.0';
}

/**
 * `requestBatchIssuance` が受領時にすでに期限切れだったため、プールへ入れずに外した VC（D7）。
 * 対応する短命鍵は破棄済み。
 */
export interface ExpiredBatchCredential {
  /** Issuer の応答の `credentials` 配列での位置（0 始まり）。 */
  readonly index: number;
  /** 外した VC（SD-JWT VC のコンパクト表現）。 */
  readonly vc: string;
  /** VC の `exp`（Unix ミリ秒）。受領時点の時刻以前。 */
  readonly expiresAt: number;
}

/** `requestBatchIssuance` の結果。 */
export interface BatchIssuanceResult {
  /** プールに追加した VC の VC Type（`vct`）。 */
  readonly vct: string;
  /** プールに追加した個数（期限内の VC。1 以上）。 */
  readonly count: number;
  /** 受領時にすでに期限切れだったため外した枚数（`expired.length` と同じ。外していなければ `0`）。 */
  readonly expiredCount: number;
  /**
   * 外した VC（応答の位置・VC・`exp`）。署名・`cnf.jwk`・`vct`・件数の検査には通った VC だけが対象で、
   * プールへは入れず、短命鍵は破棄済み。外していなければ空配列。全件が期限切れなら結果は返らず `8020`
   * （`context.reason: batch_credential_expired`）になる。
   */
  readonly expired: readonly ExpiredBatchCredential[];
}

/** `consumeBatchCredential` の呼び出しオプション。 */
export interface ConsumeBatchOptions {
  /** 消費先 RP の識別子（監査用に `consumedRp` へ記録する文字列）。省略時は空文字。文字列でなければ拒否する。 */
  readonly rp?: string;
  /**
   * 残りの有効期間がこのミリ秒未満の VC は選ばない（既定 0）。提示の途中で `exp` を過ぎる VC を消費して失うのを避ける。
   */
  readonly minValidityMs?: number;
}

/**
 * `consumeBatchCredential` の戻り値（D6）。消費済みの VC 1 枚と、その VC の `cnf` 鍵で KB-JWT を署名する signer のセット。
 *
 * `presentPID(requestURI, claims, { credential, signer })` / `presentEAA(requestURI, vct, { credential, signer })`
 * へそのまま渡す。**消費済みなので、提示に失敗しても同じ VC は二度と返らない**（同一 VC を複数 RP へ見せない。
 * Unlinkability）。
 */
export interface ConsumedBatchCredential {
  /** 消費した VC（PID は `PIDCredential`、それ以外は `EAACredential`）。 */
  readonly credential: PIDCredential | EAACredential;
  /** `credential` の `cnf` 鍵の署名器（`kid` は did:key の検証メソッド id）。 */
  readonly signer: CredentialSigner;
}

/** `getBatchPoolStatus` の補充判定の入力（SDK は状態を持たないので、バックオフの材料は呼び出し側が渡す）。 */
export interface BatchPoolStatusOptions {
  /** これまでの連続補充失敗回数。 */
  readonly consecutiveFailures?: number;
  /** 前回補充を試みた時刻（epoch ミリ秒）。 */
  readonly lastAttemptAt?: number;
  /** 補充設定（`BATCH_DEFAULTS` の部分上書き）。 */
  readonly config?: Partial<RefillConfig>;
}

/**
 * `getBatchPoolStatus` の結果（D5）。補充の判定（`evaluateRefill`）までを返し、補充の起動は呼び出し側
 * （新しい Credential Offer で `requestBatchIssuance`）が行う。
 */
export interface BatchPoolStatus extends RefillDecision {
  /** 対象の VC Type。 */
  readonly vct: string;
  /** プールの件数（消費済み・期限切れを含む）。 */
  readonly total: number;
}

/** `purgeExpiredBatchCredentials` の結果。 */
export interface BatchPurgeResult {
  /** プールから削除し、鍵を破棄した件数。 */
  readonly removed: number;
}
