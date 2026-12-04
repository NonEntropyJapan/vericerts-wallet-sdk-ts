/**
 * Token Status List の運用で使う値・オプション・永続化状態の型定義。
 *
 * IETF draft-ietf-oauth-status-list 準拠。
 *
 * 実装（`StatusListManager`）から型と定数を分離し、Issuer 側（発行・失効）と Verifier 側
 * （評価・キャッシュ）の双方が循環 import なしに参照できるようにする。
 *
 * ## `idx` の割当（予測不能・二重割当なし）
 *
 * `StatusListManager.allocate` は**未割当スロットからの一様乱数**（CSPRNG）でインデックスを払い出す
 * （HAIP 1.0 §6.1 の「固有で予測不能な index」。連番だと発行順・件数が漏れる。仕組みは
 * `allocation/slot-allocator.ts`）。解放（再利用）は一切行わない。再利用は古い VC の失効状態を新しい VC へ
 * 漏らす（あるいは失効を取り消す）ため、安全上も禁止する。**容量が小さいとリスト内の位置を推測しやすい**
 * （容量 1 なら自明）。HAIP の MUST は「予測不能」であり、容量の下限は運用規約（SDK は課さない）。
 * リストが満杯なら以降の `allocate` は `3007`。
 *
 * 割当済みスロットはプロセスメモリ上にしか無いので、再起動すると空に戻り**同じ `idx` を二重に払い出す**。
 * 運用側は次を守る:
 *
 * 1. VC 発行のたびに `snapshot()` を永続化し、起動時に `restore()` で復元する（`nextIndex`=割当済み件数と
 *    `allocated`=割当済みスロットのビット列を含む）。
 * 2. 1 つの `uri` に対する `allocate` は**単一の書き込み主体に直列化**する（複数プロセスなら `uri` 単位の
 *    排他ロックを取り、`allocate` → スナップショット永続化までを 1 トランザクションで行う）。
 * 3. 払い出した `idx` は、VC 発行が失敗しても**欠番のまま捨てる**（巻き戻して再利用しない）。
 *
 * **互換性。** 旧形式（`allocated` なし。`nextIndex` が単調増加カーソルだった）は、`nextIndex` 未満を割当済みとして
 * 復元できる。**新形式を旧版 SDK で `restore` してもエラーにならず**、旧版は `nextIndex` を先頭からの連続した
 * カーソルと読むため、割当済みの index を二重に払い出しうる（#4087 で受け入れ済みの永続データ形式変更。旧版へ戻すなら新形式の
 * snapshot を使わない）。新形式の snapshot は `allocated` と `lst` の整合（未割当スロットに status bit が無いこと）も
 * `restore` が検査し、不整合は `3002`。
 *
 * purpose（revocation / suspension）ごとに別 URI・別インスタンスで運用する。
 */

import type { StatusReference } from '../credential/sdjwt/sdjwt.js';
import type { StatusBits } from './bitstring.js';

/** Status List の用途。 */
export type StatusPurpose = 'revocation' | 'suspension';

/** 有効（未失効・未停止）を表すビット値。 */
export const STATUS_VALUE_VALID = 0;

/** 失効 / 一時停止を表すビット値（bits=1 の場合）。 */
export const STATUS_VALUE_SET = 1;

/** `StatusListManager` 生成オプション。 */
export interface StatusListManagerOptions {
  /** Status List Token の参照先 URI（VC の `status.status_list.uri`）。 */
  readonly uri: string;
  /** Issuer 識別子（Token の `iss`）。 */
  readonly issuer: string;
  /** 収容するエントリ数（容量）。 */
  readonly size: number;
  /** エントリあたりのビット数（既定 1）。 */
  readonly bits?: StatusBits;
  /** このリストの用途（既定 `revocation`）。用途ごとに別リストで運用する。 */
  readonly purpose?: StatusPurpose;
  /** index の乱数源。既定は CSPRNG。テストの決定性のための注入口で、本番で CSPRNG 以外を渡すと index が予測可能になる。 */
  readonly randomBytes?: (length: number) => Uint8Array;
}

/** `allocateEntry` の戻り値（確保したインデックスと VC へ埋め込む `status` 参照）。 */
export interface AllocatedStatusEntry {
  /** 確保したビットインデックス（0 始まり）。 */
  readonly idx: number;
  /** VC の `status` クレームへそのまま埋め込める参照。 */
  readonly status: StatusReference;
}

/**
 * 永続化用の Status List 状態（JSON 直列化可能）。
 *
 * `lst` は Status List Token と同じ `base64url(zlib(bitstring))` 形式なので、DB へそのまま保存でき、
 * 配信中の Token と同じ値を再利用できる。`nextIndex` と `allocated` を必ず一緒に保存することが
 * 二重割当の防止条件（形式の互換性はモジュール JSDoc 参照）。
 */
export interface StatusListSnapshot {
  /** Status List URI。 */
  readonly uri: string;
  /** Issuer 識別子。 */
  readonly issuer: string;
  /** 収容エントリ数（容量）。 */
  readonly size: number;
  /** エントリあたりのビット数。 */
  readonly bits: StatusBits;
  /** リストの用途。 */
  readonly purpose: StatusPurpose;
  /** 割当済みの件数（旧形式では単調増加カーソル。二重割当を避けるため `allocated` と一緒に永続化する）。 */
  readonly nextIndex: number;
  /** 割当済みスロットのビット列（`base64url(zlib(bitstring))`。割当済みの idx が 1）。旧形式には無い。 */
  readonly allocated?: string;
  /** ビット列本体（`base64url(zlib(bitstring))`）。 */
  readonly lst: string;
}
