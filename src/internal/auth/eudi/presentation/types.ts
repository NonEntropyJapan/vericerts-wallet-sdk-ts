/**
 * EUDI 提示フロー（OID4VP）の依存・オプション型。
 *
 * 提示フロー（`present.ts`）は「Key Binding JWT の署名」と「VP Token の送信」の 2 つだけを
 * 外部から受け取る。生 privateKey は受け取らず、署名は `CredentialSigner`
 * （`credential/vc/signer.ts`）で DI する。`buildVPToken` の `SdJwtPresentationInput.signer` が
 * 要求する型と同一でなければならないため、同じ型をそのまま用いる。
 *
 * 送信シームだけ OID4VCI 側の `FetchLike` ではなく `SubmitFetchLike`（`auth/oid4vp/oid4vp-submit.ts`）
 * なのは、提示時にリダイレクトを拒否するため `redirect` を必ず渡すからで、
 * 型の揺れではない。同じ `fetchImpl` は参照形式（JAR）の `request_uri` GET にも使う
 * ―― 取得は `FetchLike`（`redirect` なし）で足りるので、`present.ts` が読み替えて渡す。
 * 呼び出し側に 2 つの fetch シームを持たせない（同じ HTTP スタックを使うのが自然であり、
 * 片方だけ差し替え忘れるとテストで実ネットワークへ出る）。
 *
 * セキュリティ上の注意:
 * - 本型のフィールドは**分割代入で読まない**。`signer` / `fetchImpl` / `buildWalletAttestation` は class の prototype
 *   メソッド・アクセサとして実装され得るため `nonObjectPrototypeProperty` で読む
 *   （`own-property.ts`「どちらのヘルパーを使うか」）。
 */

import type { CredentialSigner } from '../../../credential/vc/signer.js';
import type { EAACredential, PIDCredential } from '../../../eudi/pid/index.js';
import type { TransactionDataConsentInput } from '../../../eudi/transaction-data/index.js';
import type { ClientAttestation } from '../../../eudi/wua/index.js';
import type { DcqlSelection } from '../../dcql/plan.js';
import type { JarTrustOptions } from '../../jar/index.js';
import type { SubmitFetchLike } from '../../oid4vp/oid4vp-post-form.js';

/**
 * `presentPID` の提示オプション。
 *
 * @experimental 挙動・シグネチャが変わり得る（v1.0 で `@stable` 昇格予定）。
 */
export interface PresentOptions {
  /**
   * 提示する PID Credential。省略時は呼び出し側（facade）が保管済み PID から解決する。
   * 本モジュールの内部関数はいずれも解決済みの Credential を引数で受け取る。
   */
  readonly credential?: PIDCredential;
  /**
   * Key Binding JWT の署名鍵の上書き。`credential` の `cnf` 鍵の signer を渡す
   * （`consumeBatchCredential` が VC とセットで返す短命鍵）。**`credential` と一緒に渡す**:
   * 省略した保持済み PID の `cnf`（アクティブペルソナ鍵）と別の鍵で署名する取り違えを避けるため、
   * `credential` なしの `signer` は `8035`（`reason: "signer_requires_credential"`）で拒否する。
   * 省略時はアクティブペルソナの署名鍵。同意ログ（`transaction_data`）の署名は常にアクティブペルソナ。
   */
  readonly signer?: CredentialSigner;
  /**
   * Verifier が `direct_post` の応答で返した `redirect_uri` への遷移を呼び出し側が行うための通知
   * （{@link PresentDeps.onVerifierRedirect} と同じ。HAIP §5.1 same-device フロー）。
   */
  readonly onVerifierRedirect?: OnVerifierRedirect;
  /**
   * 利用者が同意画面で承認した `transaction_data`（{@link PresentDeps.consentedTransactionData} と同じ。要求上の生 base64url
   * 文字列配列）。**要求が `transaction_data` を持つ場合は必須**で、省略すると署名前に `10402` で拒否する。
   * 同意を取る UI は呼び出し側の責務で、SDK は照合と同意ログの記録だけを行う。指定して提示するときは、同意を
   * Dashboard ログへ署名付きで記録してから送る（記録できなければ `10403` で拒否し、何も送らない）。
   */
  readonly consentedTransactionData?: readonly string[];
  /**
   * `dcql_query` に答えるときの選択（{@link PresentDeps.selection} と同じ）。
   */
  readonly selection?: DcqlSelection;
}

/**
 * `presentEAA` の提示オプション。
 *
 * @experimental 挙動・シグネチャが変わり得る（v1.0 で `@stable` 昇格予定）。
 */
export interface PresentEAAOptions {
  /**
   * 提示する (Q)EAA Credential。指定すると、保持中の (Q)EAA ではなくこの 1 枚だけを候補にする（`vctFilter` に
   * 一致しなければ `8035`）。`consumeBatchCredential` が返す VC を渡す用途で、`signer` と一緒に渡す。
   */
  readonly credential?: EAACredential;
  /**
   * Key Binding JWT の署名鍵の上書き（{@link PresentOptions.signer} と同じ）。**`credential` と一緒に渡す**
   * （なければ `8035`、`reason: "signer_requires_credential"`）。
   */
  readonly signer?: CredentialSigner;
  /**
   * Verifier が `direct_post` の応答で返した `redirect_uri` への遷移を呼び出し側が行うための通知
   * （{@link PresentDeps.onVerifierRedirect} と同じ。HAIP §5.1 same-device フロー）。
   */
  readonly onVerifierRedirect?: OnVerifierRedirect;
  /**
   * 利用者が同意画面で承認した `transaction_data`（{@link PresentDeps.consentedTransactionData} と同じ。要求上の生 base64url
   * 文字列配列）。**要求が `transaction_data` を持つ場合は必須**で、省略すると署名前に `10402` で拒否する。
   * 同意を取る UI は呼び出し側の責務で、SDK は照合と同意ログの記録だけを行う。指定して提示するときは、同意を
   * Dashboard ログへ署名付きで記録してから送る（記録できなければ `10403` で拒否し、何も送らない）。
   */
  readonly consentedTransactionData?: readonly string[];
  /**
   * `dcql_query` に答えるときの選択（{@link PresentDeps.selection} と同じ）。
   */
  readonly selection?: DcqlSelection;
}

/**
 * 呼び出しごとの提示オプション（`PresentOptions` / `PresentEAAOptions` から facade が取り出す）。
 *
 * @experimental 挙動・シグネチャが変わり得る（v1.0 で `@stable` 昇格予定）。
 */
export type PresentCallOptions = Pick<
  PresentDeps,
  'onVerifierRedirect' | 'selection' | 'consentedTransactionData'
> & {
  /** KB-JWT の署名鍵の上書き（{@link PresentOptions.signer}）。`PresentDeps.signer` を置き換える。 */
  readonly signer?: CredentialSigner;
};

/**
 * Verifier が応答で返した `redirect_uri` を受け取る通知。
 *
 * 引数は SDK が検証済み（公開ホストの https で userinfo を持たない絶対 URL）の値だけである。
 */
export type OnVerifierRedirect = (redirectUri: string) => void | Promise<void>;

/**
 * PID / (Q)EAA 提示フローの依存（`presentPIDCredential` / `presentEAACredential`）。
 *
 * @experimental 挙動・シグネチャが変わり得る（v1.0 で `@stable` 昇格予定）。
 */
export interface PresentDeps {
  /**
   * Key Binding JWT の署名鍵。SD-JWT VC の `cnf.jwk` に対応する Holder 鍵で、`kid`
   * （`did#fragment`）から提示者 DID（VP の `holder`）を導出する。
   */
  readonly signer: CredentialSigner;
  /**
   * WUA と WUA-PoP の組み立て関数（`<WUA>~<WUA-PoP>`。`wallet_attestation` として応答へ添付する）。**必須**。
   *
   * 提示は常に WUA 必須（fail-closed）。要求を解析して `aud`（= 要求の `client_id`）と `nonce`（= 要求の `nonce`）が
   * 分かった後・Key Binding JWT の署名の前に、この 2 つを渡して呼ぶ。WUA の署名鍵（`cnf.jwk`）と `signer` が
   * 不一致（または PoP の入力を取れない）なら `10104` で、署名も送信もせずに止まる。
   *
   * 型で必須にするだけでなく、実行時にも欠落（own 読みで検出）を `10101`（`reason: "wallet_attestation_unavailable"`）
   * で拒否する。無添付で提示を続けない。拒否は要求の取得（通信）より前に行う。
   *
   * Wallet 層（`createWallet`）は現行 WUA から組み立てて渡す。WUA 未保持・期限切れはその時点（通信前）で
   * `10101` / `10103` になる。
   */
  readonly buildWalletAttestation: (aud: string, nonce: string) => ClientAttestation;
  /** VP Token 送信の差し替えシーム（テスト注入用）。省略時はグローバル `fetch`。 */
  readonly fetchImpl?: SubmitFetchLike;
  /**
   * `request_uri` 参照形式（JAR）の提示要求で署名者を検証するための Trust Anchor と照合条件。
   *
   * HAIP §5.1 は OID4VP の提示要求について **JAR を `request_uri` 経由で使うことを
   * 必須**とする。したがって提示ファサードは参照形式を解決できなければならず、その解決は
   * JAR の署名検証を必ず経由する。検証の起点（Trust Anchor）は SDK が取得タイミングを
   * 決められないため呼び出し側から受け取る（`createWallet({ rpTrustAnchors })` が伝播する）。
   *
   * 未指定のまま参照形式の提示要求が届いた場合は `8030`
   * （`reason: "jar_trust_anchors_unconfigured"`）で拒否される（fail-closed）。直接形式には
   * 署名対象が無いため本メンバは不要である。
   */
  readonly jarTrust?: JarTrustOptions;
  /**
   * 利用者が同意画面で見て承認した `transaction_data`（要求上の生 base64url 文字列配列。要求に無ければ空配列）。
   * 指定時は、署名対象として取得・解析した要求の `transaction_data` が**完全に同一**でなければ提示を拒否する
   * （`10402`）。承認後に `request_uri` の応答が差し替わっても、承認した取引と別の取引へ署名しないための照合。
   * **要求が `transaction_data` を持つ場合は必須**。省略すると署名前に `10402`
   * （`reason: "transaction_data_consent_required"`）で拒否する（fail-closed）。
   * 照合なしで進めると、Verifier は `request_uri` の 2 回目の GET で取引内容を差し替えられる。
   * `transaction_data` を持たない要求では省略してよい。
   *
   * 照合に通った提示は、`buildVPToken` の後・送信の前に {@link PresentDeps.recordTransactionDataConsent} で同意を記録する。
   */
  readonly consentedTransactionData?: readonly string[];
  /**
   * 同意済み `transaction_data` を持つ提示の同意記録（Dashboard ログへの署名付き追記）。照合（`10402`）と
   * `buildVPToken` が成功した**後**・`vp_token` の送信の**前**に 1 回だけ呼ぶ（引数は `clientId` / `nonce` / 要求の
   * `transaction_data` をデコードした値で、KB-JWT の `transaction_data_hashes` と同じ入力）。
   *
   * **要求が `transaction_data` を持つ場合は必須**。未指定なら `10403`（`reason: "consent_log_not_configured"`）、
   * 投げた（reject した）なら原因を問わず `10403`（`reason: "consent_log_append_failed"`）で拒否し、**送信しない**
   * （fail-closed。記録できない同意を成功と数えない）。原因の例外は包み直し、`context` には載せない。
   * `transaction_data` を持たない要求では呼ばない。
   *
   * Wallet 層（`createWallet`）は `DashboardLog` とアクティブペルソナの署名鍵で組み立てて渡す。
   */
  readonly recordTransactionDataConsent?: (
    input: TransactionDataConsentInput,
  ) => void | Promise<void>;
  /**
   * Verifier が `direct_post` / `direct_post.jwt` の応答に含めた `redirect_uri` を受け取る通知
   * （HAIP §5.1 / OID4VP §8.2 same-device フロー。Wallet は従うことが MUST）。
   *
   * SDK はナビゲーションを持たないため、遷移は注入された本通知を受けるホストが行う（SDK が呼ぶのは検証済みの
   * 値だけで、非公開ホスト・非 https・userinfo つきの値は `8035`（`reason: "redirect_uri_unsafe"`）で
   * 拒否して呼ばない）。**未注入でも提示は成功する**（same-device フローを使うホストだけが注入する）。
   * 通知は送信が成功したあと、`Verifier` が `redirect_uri` を返したときだけ 1 回呼ぶ。通知が投げた例外は
   * そのまま呼び出し側へ伝播する（送信は済んでいる）。
   */
  readonly onVerifierRedirect?: OnVerifierRedirect;
  /**
   * `dcql_query` に答える提示の選択（Credential Set の選択肢・Credential Query ごとの保持クレデンシャル。
   * `planDcqlPresentation` / `resolveDcqlSelection`、`dcql/plan.ts`）。**提示の時点で取り直した要求**に対して
   * 検証し直すので、承認後に要求が差し替わっても、承認していない選択で署名しない。範囲外の選択は署名・送信の
   * 前に `8035`（`reason: "selection_out_of_range"`）で拒否する。
   *
   * 省略時（選ぶ画面の無い呼び出し側・同意画面で未選択のときも同じ）は既定: 必須集合は先頭の満たせる選択肢、
   * 各 Credential Query は先頭の候補 1 件（`multiple: true` でも 1 件）、任意集合は含めない。選択が無いことを
   * 理由に拒否はしない。`dcql_query` を持たない要求では、中身を持つ選択は範囲外として拒否する。
   *
   * `credentialIndexes` が指す添字は、`presentPID` では `[credential]`、`presentEAA` では `vctFilter` に一致する
   * 保持 (Q)EAA（保持順）の配列に対するもの。
   */
  readonly selection?: DcqlSelection;
}
