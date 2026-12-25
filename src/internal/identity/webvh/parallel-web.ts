/**
 * did:webvh から並列公開する did:web の DID Document（`did.json`）の生成。公開（配置）は呼び出し側が行う。
 *
 * spec: DIF didwebvh v1.0「Publishing a Parallel `did:web` DID」。
 * 1. 検証した最新版の DID Document を起点にする。
 * 2. 暗黙の `#files` / `#whois` サービスを補う。
 * 3. `did:webvh:<SCID>:` を `did:web:` に文字列置換する。自分の場所のドメインがパーセントエンコードされた IDN なら、
 *    A-label（`xn--`）にする（SDK の did:web の構文はパーセントエンコードを `%3A<port>` だけ許す）。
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
import { resolveWebVhHost } from './did-https.js';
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

/** ZWNJ / ZWJ（正当な IDN で使う）以外の、UTS46 が取り除く不可視文字。 */
const IGNORABLE = /(?![\u200c\u200d])\p{Default_Ignorable_Code_Point}/u;

/**
 * エンコードされたラベルが別表記の文字を含まないか。全角英数字などの互換文字と soft hyphen などの不可視文字は、
 * UTS46 で別の文字に写るか消えるので拒否する。1 文字ずつ比べるので、分解形（NFD）は通る。
 */
function isCanonicalLabel(label: string): boolean {
  const decoded = decodeURIComponent(label);
  return !IGNORABLE.test(decoded) && [...decoded].every((c) => c.normalize('NFKC') === c);
}

/**
 * did:webvh の domain を did:web の表記にする。パーセントエンコードされた IDN（非 ASCII のバイトだけをエンコードし、
 * 別表記の文字を含まないもの）は `host` / `host%3Aport` の A-label 表記にする。それ以外は入力のまま返し、
 * パーセントエンコードが残るものは `didWebToUrl` に拒否させる。
 *
 * @param domain `parseWebVh` を通った domain。
 */
function toDidWebDomain(domain: string): string {
  const [name] = domain.split('%3A') as [string];
  // `%0X`〜`%7X` は ASCII のエンコード（同じ場所の別表記）。
  if (!name.includes('%') || /%[0-7]/.test(name)) {
    return domain;
  }
  const { host, port } = resolveWebVhHost(domain);
  const labels = name.split('.');
  // 全角ドットなどは UTS46 で区切りに写り、ラベル数が変わる。
  const isIdn =
    host.split('.').length === labels.length &&
    labels.every((label) => !label.includes('%') || isCanonicalLabel(label));
  if (!isIdn) {
    return domain;
  }
  return port === undefined ? host : `${host}%3A${port}`;
}

/**
 * did:webvh の DID Log の最新版から、並列公開する did:web の DID Document を作る。
 *
 * did:web の DID は SDK の did:web の構文（`didWebToUrl`）で表せるものに限る。パーセントエンコードされた IDN の
 * ドメインは A-label にする。それ以外のドメインのパーセントエンコード（`%3A<port>` を除く）と、path の
 * パーセントエンコードを含む did:webvh は拒否する。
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
  const { scid, domain } = parseWebVh(webVhDid);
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
  const webDomain = toDidWebDomain(domain);
  const did = `did:web:${webDomain}${webVhDid.slice(prefix.length + domain.length)}`;
  const url = didWebToUrl(did);
  // ドメインを変えるときは、自分の場所の参照を先に置換する（後ろに domain の文字が続くものは別の場所）。
  const relocated =
    webDomain === domain
      ? augmented
      : replaceInJson(
          augmented,
          new RegExp(`${prefix}${domain.replaceAll('.', '\\.')}(?![A-Za-z0-9.%-])`),
          `did:web:${webDomain}`,
        );
  const replaced = replaceInJson(relocated, prefix, 'did:web:');
  const aliases = ownProperty<unknown>(replaced, 'alsoKnownAs') ?? [];
  if (!Array.isArray(aliases)) {
    throw invalid();
  }
  const alsoKnownAs = [...new Set([...aliases, webVhDid])].filter((alias) => alias !== did);
  return { did, url, document: { ...replaced, alsoKnownAs } };
}
