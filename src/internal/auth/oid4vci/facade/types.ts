/**
 * ファサード `receiveCredential` の入出力型。
 *
 * `ReceivedVerifiableCredential` は SD-JWT VC または JWT-VC の受領結果を表し、
 * `claims` のほかに元の `raw` と `format` を持つ。W3C VC Data Model の JSON-LD 文書は
 * `VerifiableCredential`（`@context` / `credentialSubject` を持つ）で表す。
 */

import type { CredentialSigner } from '../../../credential/vc/signer.js';
import type { FetchLike } from '../../../fetch-di.js';
import type { VCFormat } from '../../../issuer/module/issue-options.js';
import type { CorrelationContext } from '../../../observability/correlation.js';
import type { AuthorizationRedirect } from '../authz-flow/types.js';
import type { ClientAttestationProvider } from '../client-attestation.js';
import type { KeyAttestationProvider } from '../key-attestation.js';
import type { DpopProofFactory } from '../oid4vci-credential-dpop.js';

/**
 * 受領した VC の直列化形式。
 *
 * 発行時の `IssueOptions.format` と受領結果が共有する型。定義は
 * `issuer/module/issue-options.ts` から再エクスポートする。
 *
 * 公開元も 1 つに保つ（メインバレルの `exports/issuer.ts` のみ。`exports/experimental.ts` からは
 * 出さない）。
 */
export type { VCFormat };

/**
 * ファサード `receiveCredential` が返す受領結果。
 *
 * `raw` に受領したバイト列をそのまま保持する。**署名検証は本型を作る段では行わない**
 * （`deps.verifyReceived` を渡した場合のみ実行する。既定は呼び出し側の責務で、
 * `requestCredential` / `receivePIDCredential` と同じ契約）。
 *
 * @experimental 挙動・シグネチャが変わることがある（v1.0 で `@stable` 昇格予定）。
 */
export interface ReceivedVerifiableCredential {
  /**
   * VC の識別子（`jti`、または JWT-VC の `vc.id`）。
   *
   * **告知されないことがある。** SD-JWT VC（HAIP の既定フォーマット）は識別子クレームを必須と
   * せず、W3C VC Data Model v2 も `id` を任意と定める。受領できた VC を識別子が無いだけで
   * 捨てるのは受領の失敗として不適切なので、無い場合は本メンバを省く。
   */
  readonly id?: string;
  /** VC の型列（SD-JWT VC は `[vct]`、JWT-VC は `vc.type`）。 */
  readonly type: readonly string[];
  /** 発行者の識別子（`iss`）。 */
  readonly issuer: string;
  /** 発行日時（`iat` / `nbf` を ISO 8601 へ写したもの）。 */
  readonly issuanceDate: string;
  /** 失効日時（`exp` を ISO 8601 へ写したもの）。告知が無ければ省く。 */
  readonly expirationDate?: string;
  /** 構造クレームを除いた属性集合（`null` プロトタイプ）。 */
  readonly claims: Record<string, unknown>;
  /** 受領した生の VC 文字列（署名検証・永続化に用いる）。 */
  readonly raw: string;
  /** 直列化形式。 */
  readonly format: VCFormat;
}

/**
 * ファサード `receiveCredential` の依存。
 *
 * 文字列や相関 ID などのデータは自身のプロパティから読み取る。関数値は
 * プロトタイプメソッドも採用する（`nonObjectPrototypeProperty`）。`Object.prototype` 由来（汚染）の値は
 * 全 20 キーについて `8010` で拒否する（`rejectPollutedReceiveDeps`）。`facade/deps.ts` に集約する。
 *
 * @experimental 挙動・シグネチャが変わることがある（v1.0 で `@stable` 昇格予定）。
 */
export interface ReceiveCredentialDeps {
  /** JWT Proof の署名鍵（生 privateKey は渡さない）。 */
  readonly signer: CredentialSigner;
  /** Holder DID（JWT Proof の `iss`）。 */
  readonly holderDid: string;
  /** 検証鍵 ID（JWT Proof の `kid`、`did#fragment` 形式）。 */
  readonly keyId: string;
  /**
   * 認可 URL を開いて `code` / `state` / `iss` を受領する関数。`iss`（RFC 9207）は AS Metadata の `issuer` と完全一致が必須で、欠落・不一致は Token Request 前に拒否される。
   *
   * **`authorization_code` grant の Offer では必須。** 未指定は「認可をスキップする」ではなく
   * fail-closed に倒す（`8010`）。`pre-authorized_code` grant のみの Offer では不要。
   */
  readonly authorize?: (authorizationUrl: string) => Promise<AuthorizationRedirect>;
  /** Offer の `tx_code` が要求する PIN。pre-authorized_code 経路でのみ使う。 */
  readonly txCode?: string;
  /**
   * `<WUA>~<WUA-PoP>` 形式の client assertion。PAR / Token の両方へ載る。`getClientAttestation`（Appendix E）とは併用できない。
   */
  readonly clientAssertion?: string;
  /** `clientAssertion` 指定時に必須の `client_assertion_type`（RFC 7521 §4.2）。 */
  readonly clientAssertionType?: string;
  /**
   * `authorization_code` grant の認可要求（PAR）に載せる `scope`（空白を含まない 1 値）。任意。
   *
   * 優先順は `scope`（本値）> Offer の `scope` > Issuer Metadata の
   * `credential_configurations_supported[id].scope`（`credential_configuration_ids` の各 id について決める）。
   * どこからも取れないときは、PAR を送る前に `8010`（`context.reason: "scope_unavailable"`）で拒否する
   * （HAIP 1.0 §4.2 / §4.3。configuration id への黙ったフォールバックはしない）。空白を含む値は使わない。
   */
  readonly scope?: string;
  /** PAR に載せる `client_id`。`authorization_code` grant では必須。 */
  readonly clientId?: string;
  /** 認可のコールバック先。`authorization_code` grant では必須。 */
  readonly redirectUri?: string;
  /** 要求フォーマット。省略時は SD-JWT VC（`dc+sd-jwt`。HAIP の既定）。 */
  readonly format?: string;
  /**
   * Credential Request の本文の形。省略時は `draft`（旧 Draft 形:
   * `format` + `credential_definition` + `proof`）。`1.0` を指定すると OID4VCI 1.0 Final §8.2 の
   * `{ credential_configuration_id, proofs: { jwt: [..] } }` で送る（`credential_configuration_id` は Offer の
   * `credential_configuration_ids[0]`）。**SDK は Issuer のバージョンを推測しない**ので、1.0 Final の
   * Issuer にはここで明示する。`credential_identifiers`（Token Response の `authorization_details`）を
   * 返す AS 向けの `credential_identifier` 形は未対応（Planned）。
   */
  readonly credentialRequestVersion?: 'draft' | '1.0';
  /**
   * `htu` ごとの DPoP proof 生成（RFC 9449 §4.3）。
   *
   * Credential Endpoint 用の呼び出し（`token_type: "DPoP"` のときだけ）には第 2 引数
   * `ctx.accessToken` が渡る。保護リソースへ提示する proof は `ath`（access_token の
   * SHA-256）を含む必要があるため、実装は `createDpopProof({ htm: 'POST', htu, accessToken }, signer)`
   * へ中継すること（RFC 9449 §4.2 / §7.1）。PAR / Token 用は `htu` のみで呼ばれる。
   * 宛先が `use_dpop_nonce`（`DPoP-Nonce`）で拒否したときは、同じ引数に `ctx.nonce` を加えて**1 回だけ**
   * 再度呼ばれる（RFC 9449 §8 / §9。実装は `nonce` を proof へ中継すること）。
   */
  readonly createDpopProof?: DpopProofFactory;
  /**
   * 呼び出し単位のプロファイル指定（HAIP 1.0 §4）。`'haip'` のとき、`createDpopProof` が関数でなければ
   * Offer の取得・Metadata 取得を含む**通信の前**に `8010`（`context.reason: "dpop_proof_required"`）で拒否する。
   * **SDK は DPoP 鍵を持たず、既定の `createDpopProof` を組み立てない**（鍵の生成・保管・寿命は呼び出し側の責務）。
   * `'haip'` 以外の値（`'HAIP'`・`'foo'` を含む）は黙って無視せず `3002`（`context.reason: "unknown_profile"`）で拒否する。
   * 未指定は従来どおり（Bearer、または呼び出し側任意の DPoP）で、挙動は変わらない。own 限定で読む。
   */
  readonly profile?: 'haip';
  /**
   * Key Attestation の供給元（HAIP 1.0 §4.5.1）。コンパクト JWT を返す。**SDK は Key Attestation を生成しない**
   * （鍵保管コンポーネント / Wallet Provider の責務）。`ctx` は `{ audience, nonce, attestedKeys }` のみで、Holder DID・
   * WUA・ペルソナ ID など利用者固有の値は載せない。受領のたびに Issuer 向けに呼び、SDK はキャッシュしない。
   * Issuer Metadata の `proof_types_supported` に従い、`jwt` proof のヘッダ `key_attestation`、または `attestation`
   * proof type（`credentialRequestVersion: '1.0'` のみ。旧 Draft 形は送る前に `8020`）で載せる。送る前に構造を検査し
   * （署名は検証しない）、不合格・供給失敗・`key_attestations_required` なのに未指定は 1 バイトも送らず `8020`
   * （`key_attestation_invalid` / `key_attestation_unavailable` / `key_attestation_required`）で拒否する。
   */
  readonly keyAttestationProvider?: KeyAttestationProvider;
  /**
   * Wallet Attestation（OID4VCI 1.0 Appendix E。HAIP 1.0 §4.4.1）の供給元。`authorization_code` 経路で、PAR と Token Request の
   * 両方に `OAuth-Client-Attestation` / `OAuth-Client-Attestation-PoP` ヘッダで載せる。**SDK は Client Attestation を作らない**
   * （Wallet Provider の責務）。`ctx.audience`（送り先 AS の issuer identifier）を渡して受領のたびに呼び、SDK はキャッシュしない
   * （Issuer ごとに別の Attestation を要求できる = 再利用禁止を呼び出し側が守れる形）。PoP は SDK が
   * {@link ReceiveCredentialDeps.clientAttestationSigner}（Wallet Instance 鍵）で組み立てる。**persona 鍵（`signer`）は PoP に
   * 使わない**（使うと Issuer ごとに別の persona 公開鍵が見え、Issuer 間の突き合わせに使える）。`client_id` は Attestation の
   * `sub` を使い、`clientId` を別の値で渡すと PAR の前に拒否する（省略できる）。
   *
   * - `clientAttestationSigner` が無いとき（指定なしで `getClientAttestation` だけ渡したとき）は、通信前に 8010 `invalid_receive_deps`。
   * - `profile: 'haip'` の `authorization_code` 経路では**必須**（無ければ送信前に 8010 `client_authentication_required`。無認証の
   *   PAR / Token を送らない）。`profile` 未指定は必須にしない（従来どおり）。
   * - `clientAssertion`（ARF の WUA を `client_assertion` で送る入力）とは併用できない（両方渡すと通信前に 8010 `client_assertion_conflict`）。
   * - pre-authorized_code 経路（ARF WUA を含む）の挙動は変わらない。この供給元は使わない。
   * - 失敗は 8010 の `reason`: `client_attestation_unavailable` / `invalid_client_attestation` / `client_attestation_expired` /
   *   `client_attestation_key_mismatch` / `client_id_attestation_sub_mismatch`。期限切れ・鍵不一致に `10103` / `10104` は使わない。
   */
  readonly getClientAttestation?: ClientAttestationProvider;
  /**
   * Wallet Attestation の PoP の署名者（Wallet Instance 鍵。`getClientAttestation` を使うときは**必須**）。`publicKeyJwk` は
   * Attestation の `cnf.jwk` と一致しなければならない。一致しなければ、PAR を含め何も送らず 8010
   * （`client_attestation_key_mismatch`）で拒否する。persona 鍵（`signer`）を渡すと、通常はこの不一致になる。
   * 鍵の生成・保管・寿命は呼び出し側（Wallet Provider / 鍵保管）の責務で、SDK は鍵を持たない。
   * `getClientAttestation` を渡さないときは使わない。
   */
  readonly clientAttestationSigner?: CredentialSigner;
  /**
   * 受領した VC の署名検証フック。
   *
   * 指定した場合、`raw` を渡して呼び出し、署名不一致相当の throw を `3010`（`SIG_INVALID`）へ正規化する
   * （`3010` 以外の `VericertsError` は元のコードのまま。フックは VC 本文・署名を例外に載せないこと）。**未指定なら署名検証を行わない** — Issuer 鍵の解決
   * （DID 解決 / `x5c` / Trust Anchor）は本モジュールが持たない依存であり、既存の受領経路
   * （`requestCredential` / `receivePIDCredential`）も一貫して呼び出し側の責務としている。
   */
  readonly verifyReceived?: (raw: string) => void | Promise<void>;
  /**
   * 1 回のユーザー操作に紐づく相関 ID。
   *
   * 指定すると、この受領で外へ出る PAR / Token / Credential Request のすべてに同じ
   * `traceparent` / `X-Request-Id` が載る（1 回の受領操作 = 1 本のトレース）。上流
   * （Popup / Background SW）が発行済みの ID は `createCorrelationContext` で組み立てて渡す。
   * 未指定なら相関ヘッダを出さない。
   */
  readonly correlationContext?: CorrelationContext;
  /** HTTP 差し替えシーム（テスト注入用）。省略時はグローバル `fetch`。 */
  readonly fetchImpl?: FetchLike;
}
