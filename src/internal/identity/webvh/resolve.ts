/**
 * did:webvh の解決。DID Log を取得して検証し、解決オプションに従う版の DID Document と
 * 解決メタデータ（DID Document Metadata）を返す。
 *
 * spec: DIF didwebvh v1.0「Read (Resolve)」。
 * - 解決オプション: `versionId`（完全一致）・`versionTime`（その時刻に有効だった版）・`versionNumber`（版番号）。
 *   該当する版が無ければ拒否する（仕様の `notFound`。SDK は `INVALID_DID`）。複数同時の指定は拒否する。
 * - 解決メタデータ: `versionId` / `versionTime`（解決した版）、`created` / `updated`、`scid`、`portable`、`deactivated`、
 *   `ttl`（文字列）、`witness`（`threshold` は文字列）、`watchers`。`updated` 以降は最後の有効な版（＝最終エントリ）の値。
 * - witness: 承認を要する版があるログは、隣の `did-witness.json` を取得し、閾値以上の witness に承認されていなければ拒否する
 *   （`./witness/verify.ts`）。
 * - 失効（`parameters.deactivated: true`）した版の DID Document は返さない。過去の版を指定して解決した場合は
 *   メタデータの `deactivated` が `true` になる（DID の最新状態）。
 * - 不正なエントリを含むログは全体を拒否する。`allowInvalidLaterEntries` を指定した場合だけ、版を明示した解決で
 *   最初の不正エントリより前の版を返し、メタデータの `laterInvalidEntry` で知らせる（spec: Read (Resolve) 10・11）。
 * - 返す DID Document には、暗黙の `#files` / `#whois` サービスを補う（`./implicit-services.ts`）。更新の `state` を
 *   作るときは、解決結果ではなく最後のログエントリの `state` を起点にする。
 *
 * 例外メッセージ・`context` に DID 文字列・URL・Log 本文・鍵バイトを含めない。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { nonObjectPrototypeProperty, ownProperty } from '../../prototype-safety/own-property.js';
import type { DIDDocument } from '../did.js';
import { assertNetworkDidDocumentShape } from '../did-document-read.js';
import {
  assertResolutionWorkRemaining,
  type ResolutionWorkBudget,
  WORK_UNITS_PER_SIGNATURE,
} from '../resolution-budget.js';
import { type AttemptWork, trackAttempt } from '../resolution-charge.js';
import {
  DID_WITNESS_MEDIA_TYPES,
  fetchDidLog,
  parseDidLog,
  parseWebVh,
  webVhLogUrl,
  webVhWitnessUrl,
} from './codec.js';
import { withImplicitServices } from './implicit-services.js';
import { parseDidLogPrefix } from './log-parse.js';
import type { ActiveParameters } from './parameters.js';
import { buildMetadata, selectIndex, type WebVhResolution } from './resolve-metadata.js';
import { type VerifiedLog, type VerifiedPrefix, verifyChain, verifyChainPrefix } from './verify.js';
import { parseWitnessFile } from './witness/file.js';
import { firstUnapprovedIndex, verifyWitnessApprovals } from './witness/verify.js';

export type {
  WebVhDidMetadata,
  WebVhResolution,
  WebVhWitnessMetadata,
} from './resolve-metadata.js';

/** did:webvh の DID 解決オプション。`versionId` / `versionTime` / `versionNumber` はいずれか 1 つ。未指定で最新版を返す。 */
export interface WebVhResolveOptions {
  /** 版の識別子（`<n>-<entryHash>`）。ログのエントリと完全に一致する版を返す。 */
  readonly versionId?: string;
  /** ISO 8601（UTC）の時刻。その時刻に有効だった版（`versionTime` がその時刻以前の最新の版）を返す。 */
  readonly versionTime?: string;
  /** 版番号（1 始まりの整数）。`versionId` の `-` の前の数と一致する版を返す。 */
  readonly versionNumber?: number;
  /**
   * DID Log 取得に使う `fetch` 実装。未指定ならグローバル `fetch`。
   *
   * ホストアプリが証明書ピン留め済み（あるいはプロキシ済み）の `fetch` を注入するための seam で
   * あり、did:web の `ResolveDidWebDeps.fetchFn` と同形である。ここを配線しないと did:web は
   * ピン留めできるのに did:webvh だけがグローバル `fetch` へ素通りする。
   */
  readonly fetchFn?: typeof fetch;
}

/** メタデータを返す解決のオプション。 */
export interface WebVhResolveWithMetadataOptions extends WebVhResolveOptions {
  /**
   * `true` の場合、後続のエントリが不正（改ざん・署名欠落・JSON 不正・witness の承認不足など）なログでも、
   * `versionId` / `versionNumber` / `versionTime` で指定した、最初の不正エントリより前の版を解決する。
   * 監査や過去時点の検証向け。指定なし（最新版）の解決は拒否する。`versionTime` は、次の版も検証できた版だけを返す。
   * 返した場合はメタデータの `laterInvalidEntry` が付く。既定は `false`（ログ全体を拒否）。
   */
  readonly allowInvalidLaterEntries?: boolean;
}

/** ログと witness の取得元（内部用。watcher からの取得で差し替える）。 */
export interface WebVhLogSource {
  readonly logUrl: string;
  readonly witnessUrl: string;
  /** 取得した witness の本文を `did-witness.json` の形にする。 */
  readonly witnessText: (body: string) => string;
}

/** {@link resolveWithHooks} の動作の切り替え（内部用）。 */
export interface WebVhResolveMode {
  /** 後続の不正エントリを許す。 */
  readonly allowInvalidLaterEntries?: boolean;
  /**
   * 指定した版が無いときを `DID_NOT_FOUND`（仕様の `notFound`）にする（`resolveDidWebVh` /
   * `resolveDidWebVhWithMetadata` / DID URL の解決）。既定は `INVALID_DID`。
   */
  readonly missingVersionIsNotFound?: boolean;
  /** ログと witness の取得元（省略時は DID の示す場所）。 */
  readonly source?: WebVhLogSource;
}

/** 解決の途中で呼ばれる内部フック（公開 API ではない。バレル非公開）。拡張の in-flight 予算が witness 用の取得ぶんを確保するための仕組み。 */
export interface WebVhResolveHooks {
  /**
   * `did-witness.json` を取得する**直前**に呼ぶ（DID Log の検証を終え、承認を要する版があると分かったときだけ。
   * witness を使わない解決では呼ばない）。投げた例外は握りつぶさず、そのまま解決の失敗として伝わり、取得は始まらない。
   * 投げた試行が解決スコープ（`ResolutionWorkBudget`）に消費した量は**差し戻さず**、`ledger` に控えて残す（取り直しの試行は
   * その分を控除枠にして自分の消費を相殺し、1 つの解決の計上は `max(1 回目, 2 回目)`。`trackAttempt`）。
   * 同期で待たずに返すこと（待つと、予約を抱えたまま互いに待つデッドロックの元になる）。
   */
  readonly beforeWitnessFile?: () => void;
  /** 取り直しをまたいで、前の試行の課金を引き継ぐ控え（{@link WebVhAttemptLedger} の不変条件を守って渡す）。 */
  readonly ledger: WebVhAttemptLedger;
}

/**
 * 取り直しをまたいで引き継ぐ、前の試行が解決スコープへ課金した仕事量・本文量（内部用）。
 *
 * **不変条件: 1 つの解決（1 回の `resolve()`。取り直しの 1 回目と 2 回目を含む）につき 1 つ作り、その 2 つの試行だけが
 * 使う。別の解決や別の DID と共有しない**（共有すると、他の解決の控除枠を取り違えて、課金が `max(1 回目, 2 回目)` から
 * ずれる）。この不変条件は呼び出し側が守る。
 */
export type WebVhAttemptLedger = AttemptWork;

/** 空の控え（前の試行なし）。 */
export function createWebVhAttemptLedger(): WebVhAttemptLedger {
  return { units: 0, body: 0 };
}

/**
 * 検証した先頭の版を `length` 件に切り詰める。有効な版が 1 つも残らなければ拒否する。
 */
function truncateLog(log: VerifiedLog, length: number): VerifiedLog {
  if (length === 0) {
    throw new VericertsError(ErrorCodes.INVALID_DID);
  }
  return {
    entries: log.entries.slice(0, length),
    parameters: log.parameters.slice(0, length),
    witnessRequired: log.witnessRequired.slice(0, length),
  };
}

/**
 * did:webvh 文字列を DID Log の検証付きで解決し、DID Document と解決メタデータを返す。
 *
 * 失効（`deactivated`）した版の DID Document は返さない（最新版が失効している DID は拒否される）。失効前の版を
 * `versionId` などで指定した場合は、その版の state を返す（履歴上の特定時点の DID Document を取得する用途）。
 * 解決した DID Document の `id` は、解決対象の DID と一致しなければならない（portable な移動の前後で別の DID の
 * Document を返さない）。
 *
 * エラーコード粒度の方針: DID 文字列形式不正・版指定の不正・チェーン検証失敗・
 * deactivated は `INVALID_DID`（code `2001`）にマップする。取得失敗（network / タイムアウト /
 * 4xx・5xx・非 HTTPS リダイレクト）は `fetchDidLog` 内で `DID_NOT_FOUND`（code `2003`、再試行可）
 * に分離する（「取得＝resolution 失敗」と「検証失敗」を区別）。指定した版が無い場合も `DID_NOT_FOUND`
 * だが、`context.reason: 'resource_not_found'` が付き、取得失敗と区別できる。`allowInvalidLaterEntries` で
 * 不正エントリより前に打ち切ったログでは、指定の版が無くても `2001`。
 *
 * @param did did:webvh 文字列。
 * @param options 解決オプション（versionId / versionTime / versionNumber / fetchFn / allowInvalidLaterEntries）。
 * @param scope 解決スコープ全体の仕事量予算（署名検証・鍵ハッシュを計上する。省略時は計上しない）。
 * @returns 対象版の DID Document と解決メタデータ。
 * @throws 形式不正・版指定の不正・チェーン検証失敗・deactivated の場合（code `2001`）、取得失敗の場合（code `2003`）、
 *         指定した版が無い場合（code `2003`、`context.reason: 'resource_not_found'`）、
 *         state の verificationMethod / relationship / service が配列でない場合（code `2010`）。
 */
export async function resolveDidWebVhWithMetadata(
  did: string,
  options?: WebVhResolveWithMetadataOptions,
  scope?: ResolutionWorkBudget,
): Promise<WebVhResolution> {
  return resolveWithHooks(did, options, scope, undefined, {
    allowInvalidLaterEntries: allowsInvalidLaterEntries(options),
    missingVersionIsNotFound: true,
  });
}

/** `allowInvalidLaterEntries` を own 限定で読む（汚染で既定の fail-closed が緩まないようにする）。 */
export function allowsInvalidLaterEntries(options: object | undefined): boolean {
  return (
    options !== undefined && ownProperty<unknown>(options, 'allowInvalidLaterEntries') === true
  );
}

/**
 * {@link resolveDidWebVhWithMetadata} に内部フックを渡して解決し、DID Document を返す（拡張の in-flight 予算用。バレル非公開）。
 *
 * @param did did:webvh 文字列。
 * @param scope 解決スコープ全体の仕事量予算。
 * @param hooks 内部フック。
 * @returns 最新版の DID Document。
 * @throws {@link resolveDidWebVhWithMetadata} と同じ、およびフックが投げた例外。
 */
export async function resolveDidWebVhHooked(
  did: string,
  scope: ResolutionWorkBudget | undefined,
  hooks: WebVhResolveHooks,
): Promise<DIDDocument> {
  return (await resolveWithHooks(did, undefined, scope, hooks, {})).document;
}

/** 取得・検証・版の選択を行う解決の本体（内部用。公開 API ではない）。 */
export async function resolveWithHooks(
  did: string,
  options: WebVhResolveOptions | undefined,
  callerScope: ResolutionWorkBudget | undefined,
  hooks: WebVhResolveHooks | undefined,
  mode: WebVhResolveMode,
): Promise<WebVhResolution> {
  const parsed = parseWebVh(did);
  // `mode` も own 限定で読む（汚染で fail-closed が緩む・取得先が差し替わるのを防ぐ）。
  const source = ownProperty<WebVhLogSource>(mode, 'source');
  const allowInvalid = ownProperty<unknown>(mode, 'allowInvalidLaterEntries') === true;
  const notFound = ownProperty<unknown>(mode, 'missingVersionIsNotFound') === true;
  // 取り直しでは 1 回目の課金を残し、2 回目はその分を控除枠にして自分の消費を相殺する（`trackAttempt`。計上は max(1 回目, 2 回目)）。
  const ledger = hooks?.ledger;
  const prior = { units: ledger?.units ?? 0, body: ledger?.body ?? 0 };
  if (ledger) {
    ledger.units = 0;
    ledger.body = 0;
  }
  const attempt =
    hooks !== undefined && callerScope !== undefined ? trackAttempt(callerScope, prior) : undefined;
  const scope = attempt?.view ?? callerScope;
  // 予算が尽きたスコープでは、最大 1 MiB の DID Log 取得（外部 I/O）自体を始めない。本文量が尽きた場合も同じ。
  assertResolutionWorkRemaining(scope, WORK_UNITS_PER_SIGNATURE);
  const text = await fetchDidLog(
    source?.logUrl ?? webVhLogUrl(parsed),
    options ? nonObjectPrototypeProperty<typeof fetch>(options, 'fetchFn') : undefined,
    scope,
  );
  let log: VerifiedLog;
  // 最初の不正エントリの添字（`allowInvalidLaterEntries` を指定した解決だけが持つ）。
  let invalidFrom: number | undefined;
  if (allowInvalid) {
    const lines = parseDidLogPrefix(text);
    const prefix: VerifiedPrefix = verifyChainPrefix(lines.entries, did, parsed.scid, scope);
    log = prefix.log;
    if (lines.truncated || prefix.truncated) {
      invalidFrom = log.entries.length;
    }
  } else {
    log = verifyChain(parseDidLog(text), did, parsed.scid, scope);
  }
  // witness は、非 witness の検証（entryHash・署名）を全て終えてから検証する（witness 検証はその代わりにならない）。
  // 承認を要する版が 1 つでもあれば `did-witness.json` を取得する（取得できなければ解決は失敗する）。
  if (log.witnessRequired.some((required) => required !== undefined)) {
    assertResolutionWorkRemaining(scope, WORK_UNITS_PER_SIGNATURE);
    try {
      hooks?.beforeWitnessFile?.();
    } catch (error) {
      if (ledger !== undefined && attempt !== undefined) {
        const used = attempt.consumed();
        ledger.units = Math.max(prior.units, used.units);
        ledger.body = Math.max(prior.body, used.body);
      }
      throw error;
    }
    const witnessBody = await fetchDidLog(
      source?.witnessUrl ?? webVhWitnessUrl(parsed),
      options ? nonObjectPrototypeProperty<typeof fetch>(options, 'fetchFn') : undefined,
      scope,
      DID_WITNESS_MEDIA_TYPES,
    );
    const items = parseWitnessFile(source?.witnessText(witnessBody) ?? witnessBody);
    if (allowInvalid) {
      const unapproved = firstUnapprovedIndex(log, items, scope);
      if (unapproved !== undefined) {
        log = truncateLog(log, unapproved);
        invalidFrom = unapproved;
      }
    } else {
      verifyWitnessApprovals(log, items, scope);
    }
  }
  const index = selectIndex(log, options, invalidFrom, notFound);
  const target = log.entries[index] as VerifiedLog['entries'][number];
  if (
    (log.parameters[index] as ActiveParameters).deactivated ||
    ownProperty<unknown>(target.state, 'id') !== did
  ) {
    throw new VericertsError(ErrorCodes.INVALID_DID);
  }
  // 暗黙サービスを足した後の文書を検査する（足した結果が SDK の件数上限を超える文書を返さない）。
  const document = withImplicitServices(target.state, did);
  assertNetworkDidDocumentShape(document);
  return { document, metadata: buildMetadata(log, index, invalidFrom) };
}

/**
 * did:webvh 文字列を DID Log の検証付きで解決し、DID Document を返す。
 * 解決メタデータが要る場合は {@link resolveDidWebVhWithMetadata} を使う。
 *
 * @param did did:webvh 文字列。
 * @param options 解決オプション（versionId / versionTime / versionNumber / fetchFn）。
 * @param scope 解決スコープ全体の仕事量予算。
 * @returns 対象版の DID Document。
 * @throws {@link resolveDidWebVhWithMetadata} と同じ。
 */
export async function resolveDidWebVh(
  did: string,
  options?: WebVhResolveOptions,
  scope?: ResolutionWorkBudget,
): Promise<DIDDocument> {
  // `allowInvalidLaterEntries` はメタデータを返す解決だけが受け付ける（Document だけでは不正エントリを知らせられない）。
  return (
    await resolveWithHooks(did, options, scope, undefined, { missingVersionIsNotFound: true })
  ).document;
}
