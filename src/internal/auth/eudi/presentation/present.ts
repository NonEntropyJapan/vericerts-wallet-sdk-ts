/**
 * EUDI PID / (Q)EAA の提示フロー（OID4VP `direct_post`）。
 *
 * HAIP §5.1 に従い、参照形式の提示要求は `request_uri` から JAR を取得して署名を検証する。
 *
 * **要求の解析には非同期の `parsePresentationRequest` を使う。** 同期の
 * `parseAuthorizationRequest` は HTTP 取得ができないため `request_uri` 参照形式を `8030`
 * （`reason: "request_uri_reference"`）で拒否する。HAIP §5.1 は提示要求について JAR を
 * `request_uri` 経由で使うことを必須とするので、同期 API のままでは **HAIP 準拠の Verifier からの
 * 提示要求を `presentPID` / `presentEAA` で 1 件も処理できない**。単一入口へ切り替えることで、
 * 直接形式は従来どおり同期解析され、参照形式は取得 + JAR の署名検証を経て同じ
 * `PresentationRequest` になる（呼び出し側は形式を知らなくてよい）。
 *
 * 本モジュールは Wallet facade（`presentPID` / `presentEAA`）が組み立てられるだけの内部関数を
 * 提供する。ファサード（`presentPID` / `presentEAA`）への配線は `wallet/eudi/facade.ts` が担う。
 *
 * 提示は次の 1 本道で、PID と (Q)EAA の違いは**どの SD-JWT を、どのクレームまで開示するか**の
 * 選定だけである。したがって「要求解析 → VP Token 構成 → 送信 → 提示記録の生成」を単一の
 * ヘルパーへ括り、分岐は選定部分に閉じ込める。
 *
 * 0. WUA の組み立て関数（`deps.buildWalletAttestation`）があることを、**通信より前に**確かめる。提示は常に WUA 必須で、
 *    無ければ無添付で続けず `10101` で拒否する。
 * 1. Authorization Request をパースする（`parsePresentationRequest`。直接形式と `request_uri`
 *    参照形式（JAR）の両方を 1 本で扱う。参照形式は取得 + JAR の署名検証を経由する）。
 * 2. 要求の `client_id` / `nonce` を `aud` / `nonce` として WUA と WUA-PoP を組み立てる（`cnf.jwk` が `signer` と
 *    不一致なら `10104`。署名・送信の前に止まる）。`buildVPToken` で選択的開示と Key Binding JWT を構成する。`nonce` / `aud` は要求から
 *    バインドされるため、本モジュールがリプレイ防止値を扱うことはない。`dcql_query` を持つ要求は、取り直した
 *    要求に対する提示計画（`planDcqlPresentation`）と呼び出し側の選択（`deps.selection`。無ければ既定）から
 *    提示する保持クレデンシャルを決め、DCQL 形の `vp_token`（Credential Query の `id` をキーとするオブジェクト）
 *    を作る。`presentation_definition` 等はこれまでどおり。
 * 3. 要求が `transaction_data` を持つときは、同意（`deps.consentedTransactionData`）を `deps.recordTransactionDataConsent`
 *    で Dashboard ログへ記録する。**送信の前**に行い、記録先が無い・記録に失敗したら `10403` で拒否して送らない
 *    （fail-closed）。KB-JWT を作れない提示（`cnf` 不一致など）には同意エントリを残さないため、`buildVPToken` の後に置く。
 * 4. `submitPresentation` で Verifier へ送信する（HTTPS 必須・3xx 不追従は送信側の責務）。WUA は
 *    `wallet_attestation` として載せる（`direct_post.jwt` では JWE ペイロード内のみ）。
 * 5. Verifier が応答で返した `redirect_uri`（検証済みの値だけ）があれば、注入された `onVerifierRedirect` へ
 *    渡す（HAIP §5.1 same-device フロー。SDK はナビゲーションを持たない。未注入でも提示は成功する）。
 * 6. 送信した vp_token を `VerifiablePresentation` として返す（提示記録）。
 *
 * **戻り値の `VerifiablePresentation` は「何を提示したか」の記録であって、ワイヤに乗る形式では
 * ない。** ワイヤ上の提示は手順 3 で送信済みの `vp_token` であり、戻り値の
 * `verifiableCredential` にはその vp_token 文字列をそのまま保持する。呼び出し側が提示履歴
 * （Dashboard ログ）へ記録できるようにするためである。
 *
 * セキュリティ上の注意:
 * - `deps` / Credential のフィールドは分割代入せず、関数値は `nonObjectPrototypeProperty`、
 *   純データは `ownProperty` で読む。特に `credential` を鎖で読むと、`Object.prototype.credential`
 *   の汚染下で**攻撃者が用意した SD-JWT が提示される**。
 * - 下流へ渡す送信オプションには `fetchImpl` を**常に own プロパティとして**載せる（値が
 *   `undefined` でも載せる）。載せずに省略すると、`submitPresentation` の DI 解決が
 *   そのリテラルのプロトタイプ鎖を辿って `Object.prototype.fetchImpl` を掴む。
 * - 例外の `context` は固定識別子のみ。開示クレーム値・vp_token・URL・`cause` を載せない。
 */

import type { VerifiablePresentation } from '../../../credential/presentation/vp.js';
import { VC_V2_CONTEXT, VP_TYPE } from '../../../credential/presentation/vp.js';
import type { CredentialSigner } from '../../../credential/vc/signer.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import type { EAACredential, PIDAttributeName, PIDCredential } from '../../../eudi/pid/index.js';
import { extractTransactionData } from '../../../eudi/transaction-data/extract.js';
import { isNonBlankString } from '../../../prototype-safety/non-empty-string.js';
import { nonObjectPrototypeProperty, ownProperty } from '../../../prototype-safety/own-property.js';
import type { DcqlClaim, DcqlQuery } from '../../dcql/dcql.js';
import {
  type DcqlCandidate,
  type DcqlSelection,
  planDcqlPresentation,
  resolveDcqlSelection,
} from '../../dcql/plan.js';
import { parsePresentationRequest } from '../../jar/index.js';
import { FORMAT_SD_JWT_VC_DC, toQueryableFromSdJwt } from '../../matcher.js';
import { buildVPToken, type SdJwtPresentationInput } from '../../oid4vp/oid4vp.js';
import {
  type PresentationErrorCode,
  type PresentationErrorTarget,
  presentationErrorForPresentFailure,
  type RequestRejection,
} from '../../oid4vp/oid4vp-error-mapping.js';
import type { SubmitFetchLike } from '../../oid4vp/oid4vp-post-form.js';
import { submitPresentation } from '../../oid4vp/oid4vp-submit.js';
import { submitPresentationError } from '../../oid4vp/oid4vp-submit-error.js';
import { vpTokenPresentations } from '../../oid4vp/vp-token.js';
import type { PresentationRequest } from '../../request.js';
import { authorizeRequestedClaims } from '../../rp-authorization/authorize-requested-claims.js';
import { assertConsentedTransactionData } from '../../transaction-data-binding/binding.js';
import { presentationRequestOptions } from './request-options.js';
import type { OnVerifierRedirect, PresentDeps } from './types.js';

/**
 * 同意ログの記録失敗（10403）。理由は固定識別子のみ（原因の例外・Transaction Data 本文を載せない）。
 *
 * 記録に失敗した（`consent_log_append_failed`）ときは再試行可（レジストリの既定）。記録先が渡されていない
 * （`consent_log_not_configured`）のは設定の不足で、同じ依存では何度送っても通らないので `retriable: false`。
 */
function consentLogFailure(reason: string): VericertsError {
  return new VericertsError(ErrorCodes.TRANSACTION_DATA_CONSENT_LOG_FAILED, {
    context: { reason },
    ...(reason === 'consent_log_not_configured' ? { retriable: false } : {}),
  });
}

/**
 * 同意済み `transaction_data` の同意を、送信の前に記録する。`transaction_data` を持たない要求は何もしない。
 *
 * 記録する値は `buildVPToken` が KB-JWT に束縛する値と同じ入力（要求の `transaction_data` のデコード結果）。
 * 記録関数は関数値の DI なので `nonObjectPrototypeProperty` で読む。投げた例外は原因を問わず固定の `reason` へ
 * 包み直す（storage エラーや署名失敗の本文を `context` / メッセージへ漏らさない）。
 *
 * @throws 記録先が無い・記録に失敗した場合（VericertsError、code `10403`）。
 */
async function recordConsentBeforeSubmit(
  request: PresentationRequest,
  deps: PresentDeps,
): Promise<void> {
  const raw = ownProperty<readonly string[]>(request, 'transactionData') ?? [];
  if (raw.length === 0) {
    return;
  }
  const record = nonObjectPrototypeProperty<PresentDeps['recordTransactionDataConsent']>(
    deps,
    'recordTransactionDataConsent',
  );
  if (typeof record !== 'function') {
    throw consentLogFailure('consent_log_not_configured');
  }
  const input = {
    clientId: ownProperty<string>(request, 'clientId') as string,
    nonce: ownProperty<string>(request, 'nonce') as string,
    transactionData: extractTransactionData(raw),
  };
  try {
    await record.call(deps, input);
  } catch {
    throw consentLogFailure('consent_log_append_failed');
  }
}

/**
 * 入力・設定・選び方・満たせない要求が原因の提示の失敗（8035、`retriable: false`）。理由は固定識別子のみ。
 * 同じ入力で再試行しても通らない（`plan.ts` の `planFailure` と同じ扱い）。
 */
function presentationFailure(reason: string): VericertsError {
  return new VericertsError(ErrorCodes.PRESENTATION_SUBMIT_FAILED, {
    context: { reason },
    retriable: false,
  });
}

/**
 * Verifier へ OID4VP §8.5 のエラー応答をベストエフォートで送る（1 要求につき 1 回）。
 *
 * 送信失敗（`8035` を含む）は握りつぶす。呼び出し側は元の失敗をそのまま投げるため、エラー応答の送信が
 * 呼び出し側への結果を変えない。
 */
async function sendErrorBestEffort(
  target: PresentationErrorTarget,
  error: PresentationErrorCode,
  fetchImpl: SubmitFetchLike | undefined,
): Promise<void> {
  try {
    await submitPresentationError(target, error, { fetchImpl });
  } catch {
    // 送信できなくても、利用者へ返す失敗は元の失敗のまま。
  }
}

/**
 * 提示へ WUA を添付する関数を取り出す。提示は常に WUA 必須なので、無ければ無添付で続けず拒否する。
 *
 * 関数値の DI なので `nonObjectPrototypeProperty` で読み、呼び出し側が `this` を失わないよう取り出し元へ束縛する。
 *
 * @throws 関数が渡されていない場合（VericertsError、code `10101`、`reason: "wallet_attestation_unavailable"`、
 *         `retriable: false`。依存の設定不足で、同じ依存では通らない）。
 */
function requireWalletAttestationBuilder(deps: PresentDeps): PresentDeps['buildWalletAttestation'] {
  const build = nonObjectPrototypeProperty<PresentDeps['buildWalletAttestation']>(
    deps,
    'buildWalletAttestation',
  );
  if (typeof build !== 'function') {
    throw new VericertsError(ErrorCodes.WUA_FETCH_FAILED, {
      context: { reason: 'wallet_attestation_unavailable' },
      retriable: false,
    });
  }
  return build.bind(deps);
}

/** 1 クレデンシャル分の提示対象（生 SD-JWT と開示するクレーム名）。 */
interface PresentationSource {
  /** 提示する SD-JWT VC のコンパクト表現。 */
  readonly sdJwt: string;
  /** 開示するクレーム名。ここに無いクレームの Disclosure は VP Token から除かれる。 */
  readonly disclosedClaims: readonly string[];
}

/**
 * Credential から提示に使う生 SD-JWT（`raw`）を取り出す。
 *
 * `raw` は **own 限定**で読む。鎖読みだと、`raw` を持たない（＝提示できない）Credential でも
 * `Object.prototype.raw` の汚染値を掴み、**攻撃者が用意した SD-JWT が Verifier へ提示される**。
 *
 * @param credential 提示対象の PID / (Q)EAA Credential。
 * @returns 生 SD-JWT。
 * @throws `raw` が欠落・空白のみの場合（VericertsError、code `8035`）。
 */
function requireRawCredential(credential: object): string {
  const raw = ownProperty<unknown>(credential, 'raw');
  if (!isNonBlankString(raw)) {
    throw presentationFailure('missing_raw_credential');
  }
  return raw;
}

/**
 * signer の `kid`（`did#fragment`）から提示者 DID を導出する。
 *
 * `VerifiablePresentation.holder` は W3C VC Data Model v2.0 で提示者を識別する必須メンバであり、
 * 空文字で埋めると構造として成立しない提示記録になる。そのため `kid` を持たない signer は
 * fail-closed に拒否する（`kid` は KB-JWT のヘッダにも載るため、提示経路では実質必須である）。
 *
 * `kid` は KMS / HSM 鍵ラッパが getter で公開し得るため `nonObjectPrototypeProperty` で読む
 * （own 限定にすると正当なクラスベース signer が「未指定」に化ける）。
 *
 * @param signer Key Binding JWT の署名鍵。
 * @returns `kid` の `#fragment` を除いた DID 部分。
 * @throws `kid` が欠落・空白のみの場合（VericertsError、code `8035`）。
 */
function deriveHolder(signer: CredentialSigner): string {
  const kid = nonObjectPrototypeProperty<unknown>(signer, 'kid');
  if (!isNonBlankString(kid)) {
    throw presentationFailure('missing_holder_key_id');
  }
  const did = kid.split('#')[0];
  return isNonBlankString(did) ? did : kid;
}

/**
 * 提示する入力（SD-JWT・開示クレーム・答える Credential Query）を決める。
 *
 * **`dcql_query` を持つ要求**は、**この時点で取り直した要求**に対して保持クレデンシャルの提示計画
 * （`planDcqlPresentation`）を作り、`deps.selection` を計画に照らして検証する（承認後に要求が差し替わっても、
 * 承認していない選択で署名しない）。選択が無ければ既定（必須集合は先頭の選択肢・各 Query は先頭の候補 1 件・
 * 任意集合なし）を使う。範囲外の選択・満たせない要求は `8035` で、署名も送信もしない。計画が決めた
 * (Credential Query, 保持クレデンシャル) の組ごとに入力を作り、`buildVPToken` が DCQL 形の `vp_token` に束ねる。
 * 開示するクレームは従来どおり呼び出し側の同意範囲（`disclosedClaims`）で、本関数は広げない。
 *
 * `dcql_query` を持たない要求（`presentation_definition` 等）は従来どおり全入力を 1 組ずつ提示する。選択は
 * 指す先が無いので、中身を持つ選択は範囲外として拒否する。
 *
 * @throws 満たせない要求・範囲外の選択（VericertsError、code `8035`）。保持クレデンシャルを DCQL 評価用に
 *         読めない場合は `toQueryableFromSdJwt` 由来のエラー。
 */
function presentationInputs(
  request: PresentationRequest,
  sources: readonly PresentationSource[],
  signer: CredentialSigner,
  deps: PresentDeps,
): SdJwtPresentationInput[] {
  const selection = ownProperty<DcqlSelection>(deps, 'selection');
  const dcqlQuery = ownProperty<DcqlQuery>(request, 'dcqlQuery');
  const toInput = (
    source: PresentationSource,
    credentialQueryId?: string,
  ): SdJwtPresentationInput => ({
    format: FORMAT_SD_JWT_VC_DC,
    sdJwt: source.sdJwt,
    disclosedClaims: source.disclosedClaims,
    signer,
    ...(credentialQueryId !== undefined ? { credentialQueryId } : {}),
  });
  if (dcqlQuery === undefined) {
    if (selection !== undefined && hasSelectionEntries(selection)) {
      throw presentationFailure('selection_out_of_range');
    }
    return sources.map((source) => toInput(source));
  }
  const plan = planDcqlPresentation(
    dcqlQuery,
    sources.map((source) => toQueryableFromSdJwt(source.sdJwt)),
  );
  return resolveDcqlSelection(plan, selection).presentations.flatMap((presentation) => {
    const query = plan.queries.find((entry) => entry.queryId === presentation.queryId);
    return presentation.credentialIndexes.map((index) => {
      const source = sources[index] as PresentationSource;
      const candidate = query?.candidates.find((entry) => entry.credentialIndex === index);
      const omitted = unchosenTopLevelClaims(dcqlQuery, presentation.queryId, candidate);
      return toInput(
        omitted.size === 0
          ? source
          : {
              ...source,
              disclosedClaims: source.disclosedClaims.filter((claim) => !omitted.has(claim)),
            },
        presentation.queryId,
      );
    });
  });
}

/**
 * `claim_sets` で採られなかったクレームの最上位キー（開示から外す対象）。
 *
 * 採った組に含まれないクレーム（OID4VP §6.4.1）は開示しない。要件が `claim_sets` を持つときだけ、要件の全
 * `claims[].path` の先頭キー（文字列）から、採った組の先頭キーを除いたものを返す。採った組と同じ先頭キーを
 * 持つクレームは残る（開示の単位は最上位のクレーム名）。`claim_sets` を持たない要件は何も外さない。
 */
function unchosenTopLevelClaims(
  dcqlQuery: DcqlQuery,
  queryId: string,
  candidate: DcqlCandidate | undefined,
): ReadonlySet<string> {
  const requirement = dcqlQuery.credentials.find(
    (entry) => ownProperty<string>(entry, 'id') === queryId,
  );
  if (
    requirement === undefined ||
    candidate === undefined ||
    ownProperty<unknown>(requirement, 'claim_sets') === undefined
  ) {
    return new Set();
  }
  const topLevel = (path: readonly unknown[]): string | undefined =>
    typeof path[0] === 'string' ? path[0] : undefined;
  const chosen = new Set(candidate.matchedClaimPaths.map(topLevel));
  const omitted = new Set<string>();
  for (const claim of ownProperty<readonly DcqlClaim[]>(requirement, 'claims') ?? []) {
    const key = topLevel(ownProperty<readonly unknown[]>(claim, 'path') ?? []);
    if (key !== undefined && !chosen.has(key)) {
      omitted.add(key);
    }
  }
  return omitted;
}

/** 選択が中身（Credential Set / 保持クレデンシャルの指定）を持つか。 */
function hasSelectionEntries(selection: unknown): boolean {
  if (typeof selection !== 'object' || selection === null) {
    throw presentationFailure('invalid_selection');
  }
  return (['sets', 'credentials'] as const).some((key) => {
    const value = ownProperty<unknown>(selection, key);
    return value !== undefined && !(Array.isArray(value) && value.length === 0);
  });
}

/**
 * 要求解析 → VP Token 構成 → 送信 → 提示記録の生成（手順 1〜4）。
 *
 * @param requestURI OID4VP Authorization Request URI。
 * @param sources 提示する SD-JWT と開示クレームの組（1 件以上）。
 * @param deps 署名鍵と送信シーム。
 * @returns 送信した vp_token を保持する `VerifiablePresentation`。
 * @throws 要求解析失敗（code `8030`。参照形式では JAR 取得失敗・署名検証失敗・`jarTrust` 未指定を
 *         含む）、認可スコープを持つ要求の claim が認可外（`10310` / `10311`。署名・送信の前。Verifier へ
 *         `access_denied` を返してから投げる）、
 *         signer 欠落・送信失敗・`dcql_query` を満たせない / 範囲外の選択（署名・送信の前）・
 *         安全でない `redirect_uri`（`8035`。後者は送信済み）、応答暗号化パラメータ解決失敗（`8036`）/
 *         JWE 構築失敗（`8037`）、同意照合の失敗（`10402`）、同意ログの記録先なし・記録失敗（`10403`。送信前）、
 *         WUA の組み立て関数が無い場合（`10101`。通信前）、WUA の `cnf.jwk` が署名鍵と不一致、または PoP の入力（`cnf.jwk` /
 *         `aud` / `nonce` / WUA の `sub`）を取れない場合（`10104`。署名・送信の前）の場合（VericertsError）。WUA-PoP の署名演算の
 *         失敗は `1020`（同じく署名・送信の前）。
 */
async function presentSources(
  requestURI: string,
  sources: readonly PresentationSource[],
  deps: PresentDeps,
): Promise<VerifiablePresentation> {
  const signer = nonObjectPrototypeProperty<CredentialSigner>(deps, 'signer');
  if (typeof signer !== 'object' || signer === null) {
    throw presentationFailure('missing_signer');
  }
  const buildWalletAttestation = requireWalletAttestationBuilder(deps);
  const holder = deriveHolder(signer);
  const requestOptions = presentationRequestOptions(deps);
  const fetchImpl = ownProperty<SubmitFetchLike>(requestOptions, 'fetchImpl');
  // 直接形式 / `request_uri` 参照形式（JAR）の双方を単一入口で解く。
  // 参照形式では JAR の署名検証を経由する（`jarTrust` 未指定なら 8030 で fail-closed）。
  // 解析に失敗したときは、元の失敗を投げる前に Verifier へ `error` を返す（送れる失敗だけ。
  // 検証済みの要求が無いため送信先は未検証の入力から作られ、常に平文で送られる）。
  const rejected: { rejection?: RequestRejection } = {};
  let request: PresentationRequest;
  try {
    request = await parsePresentationRequest(requestURI, {
      ...requestOptions,
      onRequestRejected: (rejection) => {
        rejected.rejection = rejection;
      },
    });
  } catch (failure) {
    if (rejected.rejection !== undefined) {
      await sendErrorBestEffort(rejected.rejection.target, rejected.rejection.error, fetchImpl);
    }
    throw failure;
  }
  // 認可スコープ（RP Access Certificate）を持つ要求は、要求 claim が認可内であることを署名前に確かめる。
  // スコープを持たない要求（直接形式 / OIDF・ARF 層のみで信頼した JAR）は判定せず従来どおり進める。
  // 認可外（10310 / 10311）は、元の失敗を投げる前に Verifier へ `access_denied` を返す（送れない場合も元の失敗のまま）。
  try {
    authorizeRequestedClaims(request);
  } catch (failure) {
    const error = presentationErrorForPresentFailure(failure);
    if (error !== undefined) {
      await sendErrorBestEffort(request, error, fetchImpl);
    }
    throw failure;
  }
  // 同意済みの `transaction_data` と署名対象の要求が同一であることを、署名前に確かめる。
  //
  // 照合指定が無いまま `transaction_data` を含む要求に署名すると、Verifier は `request_uri` の
  // 2 回目の GET で取引内容を差し替えられる（同意画面に出した取引と、KB-JWT の
  // `transaction_data_hashes` に束縛される取引が別物になる）。指定が無ければ署名前に拒否する
  // （fail-closed）。`transaction_data` を持たない要求は従来どおり照合なしで進める。
  const consented = nonObjectPrototypeProperty<readonly string[]>(deps, 'consentedTransactionData');
  if (consented !== undefined) {
    assertConsentedTransactionData(request, consented);
  } else if ((ownProperty<readonly string[]>(request, 'transactionData') ?? []).length > 0) {
    throw new VericertsError(ErrorCodes.TRANSACTION_DATA_HASH_MISMATCH, {
      context: { reason: 'transaction_data_consent_required' },
    });
  }
  // WUA-PoP は Verifier 向け（`aud` = 要求の `client_id`、`nonce` = 要求の `nonce`）。KB-JWT の署名より前に作り、
  // `cnf.jwk` 不一致などで作れないときは（`10104`）署名も送信もしない。
  const walletAttestation = buildWalletAttestation(
    ownProperty<string>(request, 'clientId') as string,
    ownProperty<string>(request, 'nonce') as string,
  );
  let vpToken: ReturnType<typeof buildVPToken>;
  try {
    vpToken = buildVPToken(request, presentationInputs(request, sources, signer, deps));
  } catch (failure) {
    // 要求は検証済み。フォーマット未対応（8050）・未対応/不正な `transaction_data` は Verifier へ返す。
    const error = presentationErrorForPresentFailure(failure);
    if (error !== undefined) {
      await sendErrorBestEffort(request, error, fetchImpl);
    }
    throw failure;
  }
  // 同意の記録は送信の前（成功するまで送らない）。署名済みで未送信の KB-JWT は `nonce` / `aud` 束縛なので破棄してよい。
  await recordConsentBeforeSubmit(request, deps);
  // `fetchImpl` は値が undefined でも own プロパティとして載せる（下流の DI 解決が
  // このリテラルのプロトタイプ鎖を辿って汚染値を掴まないようにするため）。
  const submitted = await submitPresentation(request, vpToken, { fetchImpl, walletAttestation });
  // `redirect_uri` は own 限定で読む（結果は素のオブジェクトで、継承値を掴むと汚染値へ遷移させられる）。
  // 通知は関数値の DI なので `nonObjectPrototypeProperty` で読み、取り出し元をレシーバとして呼ぶ。
  const redirectUri = ownProperty<string>(submitted, 'redirectUri');
  const onVerifierRedirect = nonObjectPrototypeProperty<OnVerifierRedirect>(
    deps,
    'onVerifierRedirect',
  );
  if (redirectUri !== undefined && typeof onVerifierRedirect === 'function') {
    await onVerifierRedirect.call(deps, redirectUri);
  }
  return {
    '@context': [VC_V2_CONTEXT],
    type: [VP_TYPE],
    holder,
    verifiableCredential: vpTokenPresentations(vpToken),
  };
}

/**
 * PID を選択的開示して提示する。
 *
 * `disclosedClaims` に挙げた属性の Disclosure だけを VP Token に残す（`buildVPToken` が
 * `selectDisclosures` で絞り込み、その結果を KB-JWT の `sd_hash` に焼き付ける）。開示範囲は
 * 呼び出し側の同意取得結果であり、本関数は範囲を広げない。
 * 要求が `transaction_data` を持つ場合は、そのハッシュ（`transaction_data_hashes`）を KB-JWT に束縛する。
 *
 * @param requestURI OID4VP Authorization Request URI（直接形式・`request_uri` 参照形式のどちらでもよい）。
 * @param disclosedClaims 開示する PID 属性名（同意済みの範囲）。
 * @param credential 提示する PID Credential（`raw` に生 SD-JWT を保持していること）。
 * @param deps 署名鍵と送信シーム。
 * @returns 送信した vp_token を保持する `VerifiablePresentation`。
 * @throws 要求解析失敗（code `8030`。`request_uri` 参照形式では取得失敗・署名検証失敗・
 *         `deps.jarTrust` 未指定を含む）、`raw` 欠落・signer 欠落・送信失敗（`8035`）、
 *         `deps.buildWalletAttestation` が無い場合（`10101`。通信前）、WUA の `cnf.jwk` が署名鍵と不一致の場合
 *         （`10104`。署名・送信の前）の場合（VericertsError）。
 *
 * @experimental 挙動・シグネチャが変わり得る（v1.0 で `@stable` 昇格予定）。
 */
export async function presentPIDCredential(
  requestURI: string,
  disclosedClaims: readonly PIDAttributeName[],
  credential: PIDCredential,
  deps: PresentDeps,
): Promise<VerifiablePresentation> {
  const source: PresentationSource = {
    sdJwt: requireRawCredential(credential),
    disclosedClaims: [...disclosedClaims],
  };
  return presentSources(requestURI, [source], deps);
}

/**
 * `vct` が一致する (Q)EAA の top-level クレーム名をすべて取り出す。
 *
 * (Q)EAA は型ごとに属性集合が異なり、SDK 側に「どこまで開示すべきか」の規則が無い。
 * 本スコープでは保持している属性をすべて開示する（絞り込みは Catalogue / Rulebook に基づく
 * 別スコープの責務）。`claims` は **own 限定**で読む。鎖読みだと `claims` を持たない
 * Credential が `Object.prototype.claims` の汚染値を開示対象名の源として使う。
 */
function allClaimNames(credential: EAACredential): readonly string[] {
  const claims = ownProperty<unknown>(credential, 'claims');
  if (typeof claims !== 'object' || claims === null) {
    return [];
  }
  return Object.keys(claims);
}

/**
 * `vct` が一致する (Q)EAA を提示する。
 *
 * `vctFilter` に一致する Credential を保持分から選び、その top-level クレームをすべて開示する。
 * 一致するものが 1 件も無い場合は `PRESENTATION_SUBMIT_FAILED`（8035）で失敗する。
 * `EAA_CATALOGUE_NOT_FOUND`（10003）は使わない。10003 は「その vct が (Q)EAA Catalogue に
 * 登録されていない」ことを表すコードであり（`catalogue.ts`）、**Catalogue に登録済みの型でも
 * 手元に該当 Credential が無い**という本ケースとは原因も対処も異なるため。
 *
 * @param requestURI OID4VP Authorization Request URI（直接形式・`request_uri` 参照形式のどちらでもよい）。
 * @param vctFilter 提示対象の VC Type URI。
 * @param credentials 保持している (Q)EAA Credential 群。
 * @param deps 署名鍵と送信シーム。
 * @returns 送信した vp_token を保持する `VerifiablePresentation`。
 * @throws 要求解析失敗（code `8030`。`request_uri` 参照形式では取得失敗・署名検証失敗・
 *         `deps.jarTrust` 未指定を含む）、該当 Credential なし・`raw` 欠落・signer 欠落・
 *         送信失敗（`8035`）、`deps.buildWalletAttestation` が無い場合（`10101`。通信前）、WUA の `cnf.jwk` が
 *         署名鍵と不一致の場合（`10104`。署名・送信の前）の場合（VericertsError）。
 *
 * @experimental 挙動・シグネチャが変わり得る（v1.0 で `@stable` 昇格予定）。
 */
export async function presentEAACredential(
  requestURI: string,
  vctFilter: string,
  credentials: readonly EAACredential[],
  deps: PresentDeps,
): Promise<VerifiablePresentation> {
  // `vct` も own 限定で読む（汚染された `Object.prototype.vct` で無関係な VC が
  // 「一致した」と判定され、要求されていない属性が提示されるのを防ぐ）。
  const matched = credentials.filter(
    (credential) => ownProperty<unknown>(credential, 'vct') === vctFilter,
  );
  if (matched.length === 0) {
    throw presentationFailure('no_matching_credential');
  }
  const sources = matched.map((credential) => ({
    sdJwt: requireRawCredential(credential),
    disclosedClaims: allClaimNames(credential),
  }));
  return presentSources(requestURI, sources, deps);
}
