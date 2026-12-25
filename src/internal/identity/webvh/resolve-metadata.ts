/**
 * did:webvh の解決メタデータ（DID Document Metadata）の型と、解決オプションに該当する版の選択。
 *
 * 例外メッセージ・`context` に DID 文字列・Log 本文を含めない。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import type { DIDDocument } from '../did.js';
import { didUrlResourceNotFound } from './did-url-parse.js';
import { parseVersionTime } from './lifecycle/version-time.js';
import type { ActiveParameters } from './parameters.js';
import type { WebVhResolveOptions } from './resolve.js';
import type { VerifiedLog } from './verify.js';

/** 解決メタデータの `witness`（`threshold` は文字列。DID Resolution が整数を禁じるため。`{}` は witness なし）。 */
export interface WebVhWitnessMetadata {
  readonly threshold?: string;
  readonly witnesses?: readonly { readonly id: string }[];
}

/** did:webvh の解決メタデータ（DID Document Metadata）。 */
export interface WebVhDidMetadata {
  /** 解決した版の `versionId`。 */
  readonly versionId: string;
  /** 解決した版の `versionTime`。 */
  readonly versionTime: string;
  /** 初版の `versionTime`。 */
  readonly created: string;
  /** 最後の有効な版の `versionTime`。 */
  readonly updated: string;
  readonly scid: string;
  readonly portable: boolean;
  /** DID が失効しているか（過去の版を指定して解決したときも DID の最新状態）。 */
  readonly deactivated: boolean;
  /** キャッシュ秒数（文字列）。 */
  readonly ttl: string;
  readonly witness: WebVhWitnessMetadata;
  readonly watchers: readonly string[];
  /**
   * `allowInvalidLaterEntries` を指定した解決で、ログの後続に不正なエントリがあった場合だけ付く。
   * `versionNumber` は最初の不正エントリの位置（1 始まり）。`updated` / `deactivated` / `portable` / `ttl` /
   * `witness` / `watchers` は、その直前（最後の有効な版）の値。
   */
  readonly laterInvalidEntry?: { readonly versionNumber: number };
}

/** {@link resolveDidWebVhWithMetadata} の結果。 */
export interface WebVhResolution {
  readonly document: DIDDocument;
  readonly metadata: WebVhDidMetadata;
}

function invalid(): VericertsError {
  return new VericertsError(ErrorCodes.INVALID_DID);
}

/**
 * 解決オプションに該当する版の添字を選ぶ（オプションは own 限定で読む。汚染で「最新版の解決」が攻撃者指定の版ピンに化けるのを
 * 防ぐ）。版指定の不正（併用・型違い・空の `versionId`・0 以上の整数でない `versionNumber`・解釈できない `versionTime`）は
 * `2001`。指定した版が無いときは、`missingIsNotFound` なら `2003`（`resource_not_found`）。
 */
export function selectIndex(
  log: VerifiedLog,
  options: WebVhResolveOptions | undefined,
  invalidFrom: number | undefined,
  missingIsNotFound: boolean,
): number {
  const { entries } = log;
  const versionId = options ? ownProperty<string>(options, 'versionId') : undefined;
  const versionTime = options ? ownProperty<string>(options, 'versionTime') : undefined;
  const versionNumber = options ? ownProperty<number>(options, 'versionNumber') : undefined;
  const given = [versionId, versionTime, versionNumber].filter((value) => value !== undefined);
  // 後続が不正なログは、版を明示した解決だけを許す（指定なし＝最新版は、不正なエントリ以降にある）。
  if (given.length > 1 || (invalidFrom !== undefined && given.length === 0)) {
    throw invalid();
  }
  // 形式の不正な版指定は「版が無い」に含めない。
  if (
    (versionId !== undefined && (typeof versionId !== 'string' || versionId === '')) ||
    (versionNumber !== undefined && !(Number.isSafeInteger(versionNumber) && versionNumber >= 0))
  ) {
    throw invalid();
  }
  let index = entries.length - 1;
  if (versionId !== undefined) {
    index = entries.findIndex((entry) => entry.versionId === versionId);
  } else if (versionNumber !== undefined) {
    index = versionNumber <= entries.length ? versionNumber - 1 : -1;
  } else if (versionTime !== undefined) {
    const at = parseVersionTime(versionTime);
    index = entries.findLastIndex((entry) => parseVersionTime(entry.versionTime) <= at);
    // 後続が不正なログでは、検証できた次の版がある版だけが「その時刻に有効だった」と言える。最後の有効な版を
    // 選ぶ時刻には、不正なエントリが表す版が有効だった可能性がある。
    if (invalidFrom !== undefined && index === entries.length - 1) {
      index = -1;
    }
  }
  if (index < 0) {
    // 不正エントリで打ち切ったログは、指定の版が「無い」のではなく「有効でない」。
    throw missingIsNotFound && invalidFrom === undefined ? didUrlResourceNotFound() : invalid();
  }
  return index;
}

/** 解決メタデータを組み立てる。`log` は有効な版だけを持つ。 */
export function buildMetadata(
  log: VerifiedLog,
  index: number,
  invalidFrom: number | undefined,
): WebVhDidMetadata {
  const entry = log.entries[index] as VerifiedLog['entries'][number];
  const last = log.parameters[log.parameters.length - 1] as ActiveParameters;
  const { witness } = last;
  return {
    versionId: entry.versionId,
    versionTime: entry.versionTime,
    created: (log.entries[0] as VerifiedLog['entries'][number]).versionTime,
    updated: (log.entries[log.entries.length - 1] as VerifiedLog['entries'][number]).versionTime,
    scid: last.scid,
    portable: last.portable,
    deactivated: last.deactivated,
    ttl: String(last.ttl),
    witness:
      witness === undefined
        ? {}
        : {
            threshold: String(witness.threshold),
            witnesses: witness.witnesses.map((id) => ({ id })),
          },
    watchers: last.watchers,
    ...(invalidFrom === undefined ? {} : { laterInvalidEntry: { versionNumber: invalidFrom + 1 } }),
  };
}
