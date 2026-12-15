/**
 * DCQL（Digital Credentials Query Language）クエリのパースと評価。
 *
 * OpenID for Verifiable Presentations 1.0（Draft 24+）準拠。
 *
 * 本モジュールは型定義と、保持クレデンシャル集合に対して候補を評価する **純粋関数** を提供する
 * （ネットワーク・署名検証は伴わない）。RP の JSON を構造体にするパースは `dcql-parse.ts`。
 *
 * 評価ロジック:
 * - `format`: クレデンシャルの format（`jwt_vc_json` / `jwt_vc_json-ld` / `dc+sd-jwt` / `vc+sd-jwt`）と
 *   一致すること。SD-JWT VC の format 識別子は JWS ヘッダの `typ` と同一文字列で、既定は `dc+sd-jwt`、
 *   移行期間中は旧 `vc+sd-jwt` も受理する（`sdjwt/typ.ts` が SSOT）。
 * - `meta.vct_values`: SD-JWT VC の `vct` がいずれかに一致すること（指定時）。
 * - `meta.type_values`: W3C VC の `type` が、内側配列のいずれか 1 つを包含すること（指定時）。
 * - `claims[].path`: OID4VP §7 の Claims Path Pointer（文字列 = オブジェクトのキー、非負整数 = 配列の添字、
 *   `null` = 配列の全要素）で辿ったクレームが存在すること。`values` 指定時はその値のいずれかに一致すること。
 * - `claim_sets`: 指定時は**先頭の選択肢から順に**、含まれる全クレームが存在する最初の組を採る（OID4VP §6.4.1）。
 *   どの組も満たせなければ「マッチしない」。無ければ `claims` 全件の AND。
 * - `trusted_authorities`（type `aki`）: 保持 VC の `x5c` 内のいずれかの証明書の Authority Key Identifier が
 *   `values` のいずれかと一致すること（`QueryableCredential.authorityKeyIds`。他の条件と AND）。
 *
 * セキュリティ上の注意:
 * - 例外メッセージ・`context` にクレーム値や VC 本文を含めない。
 */

import { SD_JWT_VC_TYP, SD_JWT_VC_TYP_LEGACY } from '../../credential/sdjwt/typ.js';
import { ErrorCodes, VericertsError } from '../../errors.js';
import type { WorkBudget } from '../../primitives/work-budget.js';
import { toFrozenSetView } from '../../prototype-safety/frozen-set.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import { createDcqlWorkBudget } from './budget.js';
import { MAX_DCQL_CREDENTIALS, rejectCountOver, rejectTooManyDcqlMatches } from './limits.js';
import {
  evaluateCredentialRequirement,
  type MatchedClaims,
  matchedClaimPaths,
} from './requirement.js';

/**
 * DCQL クエリ（JSON object）のパース・構造検証。実体は `dcql-parse.ts` にあり、既存の import パス
 * （`./dcql.js`）を保つためここから再エクスポートする（公開 API `src/exports/auth.ts` 経由）。
 */
export { parseDcqlQuery } from './dcql-parse.js';

/**
 * SDK が対応する DCQL format の権威集合。SD-JWT VC の識別子は `sdjwt/typ.ts` が SSOT。
 *
 * format 照合はこの module-private な集合だけを読む。公開値（`SUPPORTED_DCQL_FORMATS`）を読むと、
 * 外部から追記された未対応 format がそのまま受理されてしまうためである。
 *
 * `jwt_vc_json-ld` は `jwt_vc_json` と同じ JWS Enveloping Proof で保護される。
 * SDK の `VerifiableCredential` 型は `@context` を無条件に必須とするため、両者は**ネゴシエーション
 * 時のラベル**であって別個のワイヤ表現ではない。したがって未実装フォーマット（`ldp_vc` /
 * `vc+cose` / `bbs+`）とは異なり、本集合に含めて受理する。
 */
const SUPPORTED_FORMATS: ReadonlySet<string> = new Set([
  'jwt_vc_json',
  'jwt_vc_json-ld',
  SD_JWT_VC_TYP,
  SD_JWT_VC_TYP_LEGACY,
]);

/**
 * SDK が対応する DCQL クレデンシャル format。SD-JWT VC の識別子は `sdjwt/typ.ts` が SSOT。
 *
 * 公開するのは権威集合ではなく変更不能なビューである（`toFrozenSetView`。変更操作は経路を問わず
 * `TypeError` だが `Object.isFrozen()` は `false`）。読み取り操作は従来どおり動く。
 */
export const SUPPORTED_DCQL_FORMATS: ReadonlySet<string> = toFrozenSetView(SUPPORTED_FORMATS);

/**
 * `format` を SDK が扱えるか。公開ビューではなく権威集合 `SUPPORTED_FORMATS` を読む
 * （`gateRequirements` と同じ判定根拠）。内部用で公開 API ではない。
 */
export function isSupportedDcqlFormat(format: string): boolean {
  return SUPPORTED_FORMATS.has(format);
}

/**
 * DCQL の `trusted_authorities` の 1 要素（OID4VP §6.1.1.1）。
 *
 * SDK が評価できるのは type `aki`（HAIP が要求する唯一の type）だけで、`etsi_tl` /
 * `openid_federation` 等はパースで `8030`（`reason: 'unsupported_dcql_member'`）として拒否する。
 */
export interface DcqlTrustedAuthority {
  /** 条件の種別。 */
  readonly type: 'aki';
  /**
   * 受理する Authority Key Identifier（証明書の `keyIdentifier` を base64url・パディングなしにした値。
   * 大文字小文字を区別して完全一致で比較する）。1 つ以上。
   */
  readonly values: readonly string[];
}

/**
 * Claims Path Pointer の 1 要素（OID4VP §7）。
 *
 * 文字列はオブジェクトのキー、非負整数は配列の添字、`null` は配列の全要素を指す。
 */
export type DcqlClaimPathElement = string | number | null;

/** DCQL の `claim_sets` の 1 つの選択肢（`claims[].id` の配列。含まれる全クレームが同時に満たされる必要がある）。 */
export type DcqlClaimSet = readonly string[];

/** DCQL の単一クレーム条件。 */
export interface DcqlClaim {
  /**
   * このクレーム条件の識別子（非空。`claim_sets` から参照する）。`claim_sets` を使うときは必須で、
   * 使わないときは任意。同じ要件内で一意。
   */
  readonly id?: string;
  /** クレームの Claims Path Pointer（例: `["credentialSubject", "name"]`、`["degrees", null, "type"]`）。 */
  readonly path: readonly DcqlClaimPathElement[];
  /** 受理する値の集合（指定時、辿った値がいずれかに一致する必要がある）。 */
  readonly values?: readonly unknown[];
}

/** DCQL のメタ条件。 */
export interface DcqlMeta {
  /** SD-JWT VC Type（`vct`）の受理値。 */
  readonly vct_values?: readonly string[];
  /**
   * W3C VC の `type` の受理値（OID4VP 1.0 の `jwt_vc_json` / `jwt_vc_json-ld` で必須のメタ）。
   *
   * 文字列配列の配列で、**内側の配列のいずれか 1 つ**について、その全要素が VC の `type` に
   * 含まれればマッチする（OR of AND）。
   */
  readonly type_values?: readonly (readonly string[])[];
}

/**
 * DCQL の `credential_sets` の 1 要素（OID4VP §6.4.2）。
 *
 * `options` は「Credential Query の `id` の配列」の配列で、**満たせる最初の選択肢**を採る（Verifier の優先順）。
 * 選択肢の中の Credential Query はすべて満たされる必要がある（AND）。
 */
export interface DcqlCredentialSet {
  /** 選択肢（優先順）。各選択肢は 1 つ以上の Credential Query の `id`。 */
  readonly options: readonly (readonly string[])[];
  /** この集合を満たすことが必須か（既定 `true`）。`false` は自動では含めず「含められる候補」として扱う。 */
  readonly required?: boolean;
  /** この集合の目的（OID4VP §6.4.2。Wallet は評価に使わず、同意画面の表示用に保持する）。 */
  readonly purpose?: unknown;
}

/** DCQL の単一クレデンシャル要件。 */
export interface DcqlCredential {
  /** クエリ内でのこの要件の識別子。 */
  readonly id: string;
  /**
   * 一致した保持クレデンシャルを複数提示してよいか（既定 `false`）。`true` は一致した全件が候補になり、
   * `vp_token` のこの要件のキーは配列になる。`false` は 1 件だけを提示する。
   */
  readonly multiple?: boolean;
  /** 要求 format（`jwt_vc_json` / `jwt_vc_json-ld` / `dc+sd-jwt` / `vc+sd-jwt`）。 */
  readonly format: string;
  /** メタ条件（`vct_values` 等）。 */
  readonly meta?: DcqlMeta;
  /** 要求クレーム条件。 */
  readonly claims?: readonly DcqlClaim[];
  /**
   * 満たせばよいクレームの組み合わせ（`claims[].id` の配列の配列。優先順）。`claims` が必要。
   *
   * 指定時は、先頭から順に「含まれる全クレームが保持 VC に存在する」最初の組を採り（OID4VP §6.4.1）、
   * 採った組のクレームだけを開示対象にする。選ぶのは SDK で、ユーザーには選ばせない。
   */
  readonly claim_sets?: readonly DcqlClaimSet[];
  /**
   * 信頼する発行 CA の条件（OR）。指定時は、保持 VC の `authorityKeyIds` がいずれかの `aki` 要素の
   * `values` のいずれかと一致することを、format / meta / claims の条件に**加えて**求める（AND）。
   */
  readonly trusted_authorities?: readonly DcqlTrustedAuthority[];
}

/** DCQL クエリ。 */
export interface DcqlQuery {
  /** 要求クレデンシャル要件の配列。 */
  readonly credentials: readonly DcqlCredential[];
  /**
   * 提示する Credential の組み合わせ（OID4VP §6.4.2）。無ければ、すべての Credential Query が必須。
   * あれば `required`（既定 `true`）の各集合について、`options` のうち満たせる最初の選択肢を採る。
   */
  readonly credential_sets?: readonly DcqlCredentialSet[];
}

/**
 * DCQL 評価対象として正規化されたクレデンシャル。
 *
 * JWT-VC / SD-JWT VC のいずれも、format・vct・クレーム object へ正規化してから評価する
 * （正規化は `matcher.ts` が担う）。`claims` は path で辿れる object 表現。
 */
export interface QueryableCredential {
  /** クレデンシャル識別子（マッチ結果で参照する。VC の `id` / `jti` 等）。 */
  readonly id: string;
  /** クレデンシャル format（`jwt_vc_json` / `jwt_vc_json-ld` / `dc+sd-jwt` / `vc+sd-jwt`）。 */
  readonly format: string;
  /** SD-JWT VC Type（`vct`）。JWT-VC では `undefined`。 */
  readonly vct?: string;
  /** path で辿れるクレーム object。 */
  readonly claims: Readonly<Record<string, unknown>>;
  /**
   * 保持 VC の原本（コンパクト JWS / SD-JWT の Issuer-signed JWT）の JOSE ヘッダ `x5c` に含まれる各証明書の
   * Authority Key Identifier（`keyIdentifier`。base64url・パディングなし）。`trusted_authorities`（`aki`）の
   * 照合にだけ使う。
   *
   * 省略または空の VC（`x5c` が無い・証明書が壊れている・AKI 拡張が無い）は、`aki` 条件に一致しない
   * （条件を黙って無視して通さない）。値は保存せず、提示のたびに原本から作る（`matcher.ts`）。
   * 一致判定の絞り込みであり、発行者の信頼判定ではない。
   */
  readonly authorityKeyIds?: readonly string[];
}

/** DCQL クエリ要件 1 件に対する 1 クレデンシャルのマッチ結果。 */
export interface CredentialMatch {
  /** マッチしたクレデンシャルの ID。 */
  readonly credentialId: string;
  /** マッチした DCQL 要件の ID（`DCQLCredential.id`）。 */
  readonly queryId: string;
  /**
   * マッチに寄与した path（`a.b.c` 形式に連結）一覧。`claim_sets` があれば採った組のクレームだけ。
   * 整数の要素は 10 進数、`null`（配列の全要素）は `*` と書く。要素の型を保つ値は `matchedClaimPaths`。
   */
  readonly matchedClaims: readonly string[];
  /**
   * `matchedClaims` と同じ順序の path（整数・`null` の要素を型のまま保つ）。DCQL の評価（`evaluateDcql`）が
   * 付ける。Presentation Exchange の評価結果には無い。
   */
  readonly matchedClaimPaths?: readonly (readonly DcqlClaimPathElement[])[];
  /** 採った `claim_sets` の番号（0 起点）。要件が `claim_sets` を持たなければ無い。 */
  readonly claimSetIndex?: number;
}

/**
 * 要件配列を検査し、要件ごとの `format` を 1 回だけ読んで返す（`planDcqlPresentation`（`plan.ts`）と共有する。クエリ形状不正・配列でない要件配列・要件数上限・
 * オブジェクトでない要素の `8030`、未対応 format の `8050`）。
 *
 * `format` は **1 回だけ** 読み、ゲートと突き合わせの両方でその値を使う
 * （own のアクセサは読むたびに別の値を返せるため。{@link evaluateCredentialRequirement}）。
 */
export function gateRequirements(
  query: DcqlQuery,
): { readonly requirement: DcqlCredential; readonly format: string }[] {
  // 形状不正は偶発的な TypeError や「要件の無いクエリ」の空結果にせず、`parseDcqlQuery` と同じ 8030 で拒否する。
  if (typeof query !== 'object' || query === null) {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
  }
  // 要件配列も own 限定（鎖読みだと汚染値が「要件の無いクエリ」に差し替わって評価される）。
  const requirements = ownProperty<readonly DcqlCredential[]>(query, 'credentials');
  // 配列でない（array-like・関数・文字列など）要件配列は、例外にも空結果にもせず 8030 で拒否する。
  // `Array.isArray` は `length` を読まないので、下の「1 回だけ読む」を壊さない。
  if (!Array.isArray(requirements)) {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
  }
  // `length` は 1 回だけ読み、添字で回す。上限検査とループが同じ件数を見るようにするため
  // （iterator や読むたびに変わる `length` で上限をすり抜けられないように）。
  // 数値以外（`valueOf` を持つオブジェクト等）は比較のたびに別の値へ変換され得るため、整数でなければ 8030。
  const count: unknown = requirements.length;
  // 巨大な `length`（`Infinity` や `2 ** 53` 以上）も上限超過なので、整数検査より先に `dcql_too_large` で拒否する。
  if (typeof count === 'number') {
    rejectCountOver(count, MAX_DCQL_CREDENTIALS);
  }
  if (typeof count !== 'number' || !Number.isSafeInteger(count) || count < 0) {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
  }
  const gated: { readonly requirement: DcqlCredential; readonly format: string }[] = [];
  for (let index = 0; index < count; index += 1) {
    // 要件配列の要素も own 限定で読む。穴あき配列の穴は `Array.prototype[index]` に解決され、汚染された値が
    // 要件として評価されてしまう（`parseDcqlQuery` 経由の JSON では穴は作れず、SDK を直接呼ぶ側だけの経路）。
    if (!Object.hasOwn(requirements, index)) {
      throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
    }
    const requirement: unknown = requirements[index];
    // 要素がオブジェクトでない（`null`・プリミティブ・配列）ときは、偶発的な TypeError や 8050 にせず
    // `parseDcqlQuery` と同じ 8030 で拒否する。
    if (typeof requirement !== 'object' || requirement === null || Array.isArray(requirement)) {
      throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
    }
    const format = ownProperty<string>(requirement, 'format');
    // 公開ビューではなく権威集合を読む（公開値が汚染されても対応 format は広がらない）。
    if (format === undefined || !SUPPORTED_FORMATS.has(format)) {
      // `format` が own に無いときは `context` にキーごと載せない（`format: undefined` は
      // 「8050 が拒否した値」を指さないため）。
      throw new VericertsError(ErrorCodes.FORMAT_NEGOTIATION_FAILED, {
        context: format === undefined ? {} : { format },
      });
    }
    gated.push({ requirement: requirement as DcqlCredential, format });
  }
  return gated;
}

/**
 * DCQL クエリを保持クレデンシャル集合に対して評価し、マッチ候補を返す。
 *
 * 各 DCQL 要件（`DcqlCredential`）について、format / vct / claims をすべて満たすクレデンシャルを
 * 候補として列挙する。1 要件に複数候補がある場合は全件返す（最終選択は UI / 呼び出し側）。
 *
 * 可否は module-private な権威集合 `SUPPORTED_FORMATS`（公開ビュー `SUPPORTED_DCQL_FORMATS` では
 * ない）が決め、非対応なら `FORMAT_NEGOTIATION_FAILED`（8050）を投げる。
 *
 * @param query パース済み DCQL クエリ。
 * @param credentials 正規化済み保持クレデンシャル。
 * @returns マッチ結果の配列（要件 × クレデンシャルの直積のうちマッチしたもの）。
 * @throws query がオブジェクトでない、または `credentials` が own の配列でない場合（VericertsError、code `8030`）。
 * @throws 要求 format が未対応の場合（VericertsError、code `8050`）。
 * @throws 要件数が `MAX_DCQL_CREDENTIALS` を超える場合（VericertsError、code `8030`、`context.reason: 'dcql_too_large'`）。
 * @throws 要件配列が配列でない、その `length` が非負の安全な整数でない、要素が穴（own でない添字）、または要素がオブジェクト（配列を除く）でない場合
 *   （VericertsError、code `8030`）。要素は先頭から順に検査するので、先行する要素の未対応 format（`8050`）が先に出ることがある。
 * @throws 一致件数が `MAX_DCQL_MATCHES` を超える場合（VericertsError、code `8030`、`context.reason: 'too_many_matches'`）。
 * @throws 仕事量予算（要件 × VC の組・`path` のキー・`values` の要素。`MAX_DCQL_WORK_UNITS`）を超える場合
 *   （VericertsError、code `8030`、`context.reason: 'dcql_work_budget_exceeded'`）。
 *
 * `matchedClaims` / `matchedClaimPaths` は要件（と採った `claim_sets` の組）ごとに 1 つの変更不能な配列を共有する。
 *
 * @param budget 仕事量予算。複数回の評価で共有するときだけ渡す（省略時は呼び出しごとに新しい予算）。
 */
export function evaluateDcql(
  query: DcqlQuery,
  credentials: readonly QueryableCredential[],
  budget: WorkBudget = createDcqlWorkBudget(),
): CredentialMatch[] {
  const gated = gateRequirements(query);

  const matches: CredentialMatch[] = [];
  for (const { requirement, format } of gated) {
    // 一致のたびに連結文字列を確保しないよう、採った組（`claim_sets` なしは `undefined`）ごとに共有する。
    const matched = new Map<number | undefined, MatchedClaims>();
    for (const credential of credentials) {
      const hit = evaluateCredentialRequirement(requirement, credential, format, budget);
      if (hit !== undefined) {
        rejectTooManyDcqlMatches(matches.length);
        let claims = matched.get(hit.claimSetIndex);
        if (claims === undefined) {
          claims = matchedClaimPaths(requirement, budget, hit.claimSetIndex);
          matched.set(hit.claimSetIndex, claims);
        }
        matches.push({
          credentialId: hit.credentialId,
          queryId: hit.queryId,
          matchedClaims: claims.joined,
          matchedClaimPaths: claims.paths,
          ...(hit.claimSetIndex !== undefined ? { claimSetIndex: hit.claimSetIndex } : {}),
        });
      }
    }
  }
  return matches;
}

/**
 * DCQL クエリを満たす保持クレデンシャルの index 一覧（昇順）を返す。`CredentialMatch` は確保しない。
 *
 * 呼び出し側が使うのが「どのクレデンシャルがいずれかの要件を満たすか」だけのとき用。
 * `evaluateDcql` は要件 R × 保有 H 件ぶんの一致を確保するが、本関数は 1 クレデンシャルにつき最初に満たす
 * 要件で打ち切り、確保量が保有数 H に依らない。要件数上限・要件配列と要素の形状（`8030`）・format の `8050` は
 * {@link evaluateDcql} と同じ。
 *
 * @throws query がオブジェクトでない、または `credentials` が own の配列でない場合（VericertsError、code `8030`）。
 */
export function findMatchingCredentialIndexes(
  query: DcqlQuery,
  credentials: readonly QueryableCredential[],
  budget: WorkBudget = createDcqlWorkBudget(),
): number[] {
  const gated = gateRequirements(query);
  const indexes: number[] = [];
  credentials.forEach((credential, index) => {
    if (
      gated.some(
        ({ requirement, format }) =>
          evaluateCredentialRequirement(requirement, credential, format, budget) !== undefined,
      )
    ) {
      indexes.push(index);
    }
  });
  return indexes;
}
