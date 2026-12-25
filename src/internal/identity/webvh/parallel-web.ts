/**
 * did:webvh から並列公開する did:web の DID Document（`did.json`）の生成。公開（配置）は呼び出し側が行う。
 *
 * spec: DIF didwebvh v1.0「Publishing a Parallel `did:web` DID」。
 * 1. 検証した最新版の DID Document を起点にする。
 * 2. 暗黙の `#files` / `#whois` サービスを補う。
 * 3. `did:webvh:<SCID>:` を `did:web:` に文字列置換する。
 * 4. `alsoKnownAs` に did:webvh の DID を加える。
 * 5. `alsoKnownAs` の重複と、did:web 自身を取り除く。
 *
 * 例外メッセージ・`context` に DID 文字列・Log 本文を含めない。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import type { DIDDocument } from '../did.js';
import { assertNetworkDidDocumentShape } from '../did-document-read.js';
import { didWebToUrl } from '../web/method-web.js';
import { parseDidLog, replaceInJson, type WebVhLogEntry } from './codec.js';
import { parseWebVh } from './did-url.js';
import { withImplicitServices } from './implicit-services.js';
import { activeParametersOf } from './parameters.js';
import { verifyChain } from './verify.js';
import type { WebVhWitnessFileItem } from './witness/file.js';
import { verifyWitnessApprovals } from './witness/verify.js';

/** {@link createParallelDidWeb} の入力。 */
export interface WebVhParallelDidWebOptions {
  /** 署名済みの DID Log 全件（初版から順）。最新版から did:web を作る。 */
  readonly log: readonly WebVhLogEntry[];
  /** `did-witness.json` の項目。witness の承認を要する版があるログでは必須。 */
  readonly witnessFile?: readonly WebVhWitnessFileItem[];
}

/** {@link createParallelDidWeb} の結果。 */
export interface WebVhParallelDidWeb {
  /** 並列の did:web。 */
  readonly did: string;
  /** `did.json` を配置する URL。 */
  readonly url: string;
  /** `did.json` の内容。 */
  readonly document: DIDDocument;
}

function invalid(): VericertsError {
  return new VericertsError(ErrorCodes.INVALID_DID);
}

/**
 * did:webvh の DID Log の最新版から、並列公開する did:web の DID Document を作る。
 *
 * did:web の DID は SDK の did:web の構文（`didWebToUrl`）で表せるものに限る。ドメインや path にパーセント
 * エンコード（`%3A<port>` 以外）を含む did:webvh は拒否する（国際化ドメイン名は A-label で DID を作ること）。
 *
 * @throws ログが検証できない・witness の承認が足りない・失効している・did:web で表せない場所の場合
 *         （VericertsError、code `2001`）。
 */
export function createParallelDidWeb(options: WebVhParallelDidWebOptions): WebVhParallelDidWeb {
  const input = ownProperty<readonly WebVhLogEntry[]>(options, 'log');
  if (!Array.isArray(input) || input.length === 0) {
    throw invalid();
  }
  // 解決側と同じパース（上限を含む）を通した写しを検証・変換する。
  const entries = parseDidLog(input.map((entry) => JSON.stringify(entry)).join('\n'));
  const latest = entries[entries.length - 1] as WebVhLogEntry;
  const webVhDid = ownProperty<string>(latest.state, 'id') as string;
  const { scid } = parseWebVh(webVhDid);
  const log = verifyChain(entries, webVhDid, scid);
  if (log.witnessRequired.some((required) => required !== undefined)) {
    const witnessFile = ownProperty<readonly WebVhWitnessFileItem[]>(options, 'witnessFile');
    verifyWitnessApprovals(log, witnessFile ?? []);
  }
  if (activeParametersOf(entries).deactivated) {
    throw invalid();
  }
  const augmented = withImplicitServices(latest.state, webVhDid);
  assertNetworkDidDocumentShape(augmented);
  const prefix = `did:webvh:${scid}:`;
  const did = webVhDid.replace(prefix, 'did:web:');
  const url = didWebToUrl(did);
  const replaced = replaceInJson(augmented, prefix, 'did:web:');
  const aliases = ownProperty<unknown>(replaced, 'alsoKnownAs') ?? [];
  if (!Array.isArray(aliases)) {
    throw invalid();
  }
  const alsoKnownAs = [...new Set([...aliases, webVhDid])].filter((alias) => alias !== did);
  return { did, url, document: { ...replaced, alsoKnownAs } };
}
