/**
 * DID Log エントリへの proof 付与と、公開する `did.jsonl` の文字列化。
 *
 * `createDidWebVh` / `updateDidWebVh` は proof なしのエントリを返すので、公開前に本モジュールで署名する。秘密鍵は
 * 扱わない（署名は呼び出し側のコールバック）。どちらも解決側と同じ検証（`parseDidLog` と `verifyChain`）を通し、
 * 解決できないログを出力しない。witness の承認（`did-witness.json`）は対象外（`../witness/sign.ts`）。
 *
 * 例外メッセージ・`context` に DID 文字列・Log 本文・鍵バイトを含めない。
 */

import { ErrorCodes, VericertsError } from '../../../errors.js';
import { MAX_DOCUMENT_BYTES } from '../../../http/body-limit.js';
import { ownProperty } from '../../../prototype-safety/own-property.js';
import { entryWithoutProof, parseDidLog, type WebVhLogEntry } from '../codec.js';
import { MAX_LOG_ENTRIES, rejectDidLogOversized } from '../limits.js';
import {
  createEddsaJcs2022Proof,
  documentHashOf,
  ed25519PublicKeyFromMultikey,
  type WebVhSignFn,
} from '../proof.js';
import { assertWebVhCandidateVerifies } from '../witness/sign.js';

/** ログエントリの署名者。 */
export interface WebVhLogSigner {
  /** 署名鍵の Ed25519 Multikey（`z6Mk...`）。そのエントリで有効な `updateKeys` に含まれること。 */
  readonly publicKeyMultibase: string;
  readonly sign: WebVhSignFn;
}

/** {@link signDidWebVhLogEntry} の入力。 */
export interface WebVhSignLogEntryOptions {
  /** `createDidWebVh` / `updateDidWebVh` が返した、proof の無いエントリ。 */
  readonly entry: WebVhLogEntry;
  /** このエントリより前の、署名済みの Log 全件。初版では空配列（省略可）。 */
  readonly previousLog?: readonly WebVhLogEntry[];
  readonly signer: WebVhLogSigner;
}

function invalid(): VericertsError {
  return new VericertsError(ErrorCodes.INVALID_DID);
}

/** エントリ列を JSON Lines（各行の末尾に `\n`）にする。 */
function toJsonLines(entries: readonly unknown[]): string {
  rejectDidLogOversized(entries.length, MAX_LOG_ENTRIES);
  let text = '';
  for (const entry of entries) {
    let line: string | undefined;
    try {
      line = JSON.stringify(entry);
    } catch {
      throw invalid();
    }
    if (line === undefined) {
      throw invalid();
    }
    text += `${line}\n`;
  }
  return text;
}

/**
 * proof の無いログエントリに `eddsa-jcs-2022` proof を付ける。
 *
 * 入力は 1 度だけ直列化して写しを取り、その写しを署名・検証して返す。署名後、`previousLog` の次のエントリとして
 * 解決側の全手順（版番号・entryHash・SCID・parameters・versionTime・updateKeys の権限・署名）で検証できた
 * エントリだけを返す。
 *
 * @returns proof 付きのエントリ（`previousLog` の末尾に追記する）。
 * @throws エントリが不正・既に proof がある・鍵が Ed25519 Multikey でないか `updateKeys` に無い・署名が 64 バイトで
 *         ないか検証できない場合（VericertsError、code `2001`）。署名コールバックの例外はそのまま伝わる。
 */
export async function signDidWebVhLogEntry(
  options: WebVhSignLogEntryOptions,
): Promise<WebVhLogEntry> {
  const signer = ownProperty<WebVhLogSigner>(options, 'signer');
  const previous = ownProperty<readonly WebVhLogEntry[]>(options, 'previousLog') ?? [];
  if (signer === undefined || !Array.isArray(previous)) {
    throw invalid();
  }
  const multikey = ownProperty<unknown>(signer, 'publicKeyMultibase');
  if (typeof multikey !== 'string') {
    throw invalid();
  }
  ed25519PublicKeyFromMultikey(multikey);
  const snapshot = parseDidLog(toJsonLines([...previous, ownProperty(options, 'entry')]));
  const entry = snapshot.pop() as WebVhLogEntry;
  if (ownProperty<unknown>(entry, 'proof') !== undefined) {
    throw invalid();
  }
  const proof = await createEddsaJcs2022Proof(
    documentHashOf(entryWithoutProof(entry)),
    multikey,
    // `sign` はプロトタイプメソッドでもよい（this を保つ）。
    (hashData) => signer.sign(hashData),
  );
  const signed: WebVhLogEntry = { ...entry, proof: [proof] };
  assertWebVhCandidateVerifies(snapshot, signed);
  return signed;
}

/**
 * 署名済みの DID Log を、公開する `did.jsonl` の内容（1 行 1 エントリ、各行末に `\n`）にする。
 *
 * 出力は解決側と同じ規則（件数・長さの上限、ハッシュチェーン、proof）で検証してから返す。witness の承認は
 * 検証しない（`did-witness.json` を **先に**公開すること）。
 *
 * @param entries 署名済みの Log 全件（初版から順）。
 * @throws 空・エントリが不正・proof が無いか不正・上限超過の場合（VericertsError、code `2001`）。
 */
export function stringifyDidWebVhLog(entries: readonly WebVhLogEntry[]): string {
  if (!Array.isArray(entries)) {
    throw invalid();
  }
  const text = toJsonLines(entries);
  rejectDidLogOversized(new TextEncoder().encode(text).length, MAX_DOCUMENT_BYTES);
  const parsed = parseDidLog(text);
  const last = parsed.pop() as WebVhLogEntry;
  assertWebVhCandidateVerifies(parsed, last);
  return text;
}
