/**
 * Wallet で PID・(Q)EAA を受領・提示し、Wallet Unit Attestation（WUA）を取得・利用するためのインターフェース。
 *
 * `Wallet` 本体（`types.ts`）が肥大化しないよう、EUDI の受領・提示メソッドを本インターフェースへ
 * 切り出し、`Wallet` が `extends` する（`../gdpr/api.ts` の `GdprApi` と同パターン）。実装は
 * `wallet.ts` の `WalletImpl` が `EudiFacade`（`facade.ts`）へ委譲する。
 *
 * 受領・提示の手続きは内部プリミティブ（`internal/eudi/issuance` /
 * `internal/eudi/presentation`）が担う。本インターフェースはそれらに「アクティブペルソナ由来の
 * 署名鍵」と「セッション内の受領済み Credential」を与える薄い層である。
 */

import type { ReceiveCallOptions } from '../../internal/auth/eudi/issuance/index.js';
import type {
  PresentEAAOptions,
  PresentOptions,
} from '../../internal/auth/eudi/presentation/index.js';
import type { PresentationRequestV2 } from '../../internal/auth/request-v2.js';
import type { VerifiablePresentation } from '../../internal/credential/index.js';
import type {
  EAACredential,
  EAAReceiveOptions,
  PIDAttributeName,
  PIDCredential,
  PIDReceiveOptions,
} from '../../internal/eudi/pid/index.js';
import type { WalletUnitAttestation, WuaPopOptions } from '../../internal/eudi/wua/index.js';
import type {
  BatchIssuanceOptions,
  BatchIssuanceResult,
  BatchPoolStatus,
  BatchPoolStatusOptions,
  BatchPurgeResult,
  ConsumeBatchOptions,
  ConsumedBatchCredential,
} from './batch-ports.js';

/**
 * PID と (Q)EAA の受領・提示、および Wallet Unit Attestation の取得・利用を扱う。
 *
 * 成熟度は各メソッドの JSDoc に記載する。実験的なメソッドも `Wallet` から直接呼び出せる。
 * これらのメソッド自体は、呼び出し時に成熟度を知らせるランタイム警告を出さない。
 */
export interface EudiApi {
  /**
   * OID4VCI Pre-Authorized Code Flow で PID を受領する。
   *
   * 受領した PID はセッション内に保持し、以降の `presentPID` が `opts.credential` 省略時の
   * 提示対象として使う（保持は**メモリのみ**。`EudiFacade` の JSDoc 参照）。
   *
   * **受領した PID の Issuer 署名は既定で検証する**（挙動変更・後方非互換）。
   * `wallet.receiveCredential` と同じ順序で Issuer 鍵の解決経路を選ぶ。
   *
   * 1. Issuer-signed JWT ヘッダの `x5c` → `createWallet({ issuerTrustAnchors })` の ETSI TSL
   *    Trust Anchor まで検証し、`iss` が leaf 証明書の SubjectAltName と一致することも確かめる。
   * 2. `x5c` が無く `createWallet({ jwtVcIssuerMetadataResolution: true })` を指定していて `iss` が
   *    HTTPS URL → JWT VC Issuer Metadata（`/.well-known/jwt-vc-issuer`）。**既定は off** で、
   *    未指定なら取得に行かない。
   * 3. それ以外 → `iss` を `Wallet` が持つ DID Resolver で解決する。
   *
   * どの経路でも鍵を得られなければ `3010`（`reason: 'issuer_key_unresolved'`）、鍵は
   * 得られたが署名が合わなければ `3010`（`reason: 'received_credential_signature_invalid'`）、署名不一致以外
   * の失敗（`3002` / `3024` 等）は元のコードのまま返して fail-closed。
   * `opts.verifyReceived` を渡した場合はそれが既定検証を**置換**する（上記 3 経路
   * では表せない鍵解決を持ち込む運用のための出口。検証を省くなら no-op を渡す）。
   *
   * @param offerURI `openid-credential-offer://` 形式の Credential Offer URI。
   * @param opts `walletAttestation: true` で Token Request に WUA を添付する。
   *        `verifyReceived` で既定の署名検証を置換する。
   * @returns 受領・署名検証・ARF PID Rulebook 検証済みの PID Credential。
   * @throws アクティブペルソナ未設定（VericertsError、code `2005`）、grant 不正（`3003`）、
   *         Issuer Metadata 取得失敗（`3004`）、Issuer 署名不一致（`3010`。期限切れ `3024` 等は元のコード）、
   *         Token Request 失敗（`8010`）、
   *         Credential Request 失敗（`8020`）、必須属性欠落（`10002`）、スキーマ / `vct` 違反
   *         （`10001`）、WUA 未保持のまま `walletAttestation: true`（`10101`）の場合。
   *
   * @experimental v1.0 での安定化を予定している。それまでは挙動やシグネチャが変わることがある。
   */
  receivePID(
    offerURI: string,
    opts?: PIDReceiveOptions & ReceiveCallOptions,
  ): Promise<PIDCredential>;
  /**
   * OID4VP `direct_post` で PID を選択的開示して提示する。
   *
   * 提示対象は `opts.credential`、省略時は直近に `receivePID` で受領した PID。どちらも無い場合は
   * 推測で提示せず fail-closed に落とす。
   *
   * @param requestURI OID4VP Authorization Request URI。
   * @param disclosedClaims 開示する PID 属性名（同意取得済みの範囲）。
   * @param opts 提示する PID Credential を明示する場合に `credential` で指定する（`consumeBatchCredential` が返した VC は、その `signer` を `signer` に一緒に渡す。`signer` だけの指定は `8035`）。要求が `transaction_data` を持つ場合は、
   *        同意画面で承認した値を `consentedTransactionData` に渡す（無ければ `10402`）。渡すと、署名後・送信前に同意を
   *        Dashboard ログへ署名付きで記録し、記録できなければ送らずに `10403`。同意 UI は呼び出し側の責務。same-device フローでは
   *        `onVerifierRedirect` に、Verifier が応答で返した `redirect_uri`（検証済み）への遷移を行う関数を渡す
   *        （SDK はナビゲーションを持たない。未指定でも提示は成功する）。`dcql_query` の要求には `selection`
   *        （`planDcqlPresentation` / `resolveDcqlSelection` の選択）を渡せる。省略時は既定（必須集合は先頭の選択肢・
   *        各 Credential Query は先頭の候補 1 件・任意集合なし）。`vp_token` は DCQL 形になる。
   * @returns 送信した vp_token を保持する `VerifiablePresentation`（提示記録）。
   * @throws アクティブペルソナ未設定（VericertsError、code `2005`）、要求解析失敗（`8030`）、
   *         提示対象 PID 不在・送信失敗・`dcql_query` を満たせない / 範囲外の `selection`（署名・送信の前）・
   *         安全でない `redirect_uri`（`8035`。後者は送信済み）、同意済み `transaction_data` の不一致・未指定（`10402`）、
   *         同意ログの記録失敗（`10403`。何も送信していない）の場合。
   *
   * @experimental v1.0 での安定化を予定している。それまでは挙動やシグネチャが変わることがある。
   */
  presentPID(
    requestURI: string,
    disclosedClaims: PIDAttributeName[],
    opts?: PresentOptions,
  ): Promise<VerifiablePresentation>;
  /**
   * 提示要求 URI を取得・検証し、`PresentationRequestV2`（DIF Presentation Request v2）として返す。
   *
   * 直接形式（`response_type=vp_token&…`）も `request_uri` 参照形式（JAR）も受け付け、どちらも同じ形で返す。
   * 参照形式は `request_uri` から JAR を取得し、`createWallet({ rpTrustAnchors })` の Trust Anchor で
   * 署名と RP 証明書を検証してから解釈する（`presentPID` / `presentEAA` と同じ検証経路。Trust Anchor が無ければ
   * 検証を省略せず `8030` で拒否する）。提示や送信はせず、Holder 鍵・保持 Credential も使わない
   * （アクティブペルソナ未設定でも呼べる）。
   *
   * 戻り値:
   * - `spec_version` は既定値（`PRESENTATION_REQUEST_V2_SPEC_VERSION`）。要求が任意パラメータ `spec_version`
   *   （直接形式のクエリ、または JAR のクレーム）を載せ、値が既定値と異なれば `4007`。
   * - `request_uri` は参照形式のとき受け取った参照 URL、`request` は署名検証を通した JAR 本体（直接形式は両方とも無し）。
   * - `extensions` は SDK が解釈する既知の拡張だけ（現状は `required_loa`）。未知の拡張は無視する。
   * - `presentation_definition` は構造だけを検証する。`dcql_query` は構文を検証する。いずれも保持 VC との照合はしない。
   *   `vp_formats` が SDK の扱える VC フォーマットを 1 つも含まなければ `8050`（空の `vp_formats` は制約なし）。
   *
   * エラーコードの割り当て（元は `parsePresentationRequest` の `8030`）:
   * - JAR の署名・信頼検証の失敗（署名不正・`x5c` 欠落・RP 証明書が Trust Anchor に未到達・`iss` / `client_id` /
   *   `response_uri` の束縛不一致・期限切れ）→ `4006`
   * - 要求の構造不正（必須欠落・型不正・`transaction_data` / `dcql_query` / `presentation_definition` の形状不正）→ `4005`
   * - 取得失敗（非 HTTPS・通信失敗・非 2xx・リダイレクト降格・本文の上限超過）・Trust Anchor 未設定 → `8030`
   *
   * @param requestURI Wallet が受け取った提示要求 URI（`openid4vp://?…`）。
   * @returns 解析・検証済みの `PresentationRequestV2`。
   * @throws 上記のとおり `4005` / `4006` / `4007` / `8030` / `8050`（VericertsError）。
   *
   * @experimental v1.0 での安定化を予定している。それまでは挙動やシグネチャが変わることがある。
   */
  processPresentationRequestV2(requestURI: string): Promise<PresentationRequestV2>;
  /**
   * OID4VCI Pre-Authorized Code Flow で (Q)EAA を受領する。
   *
   * 受領した VC の `vct` を (Q)EAA Catalogue で解決し、未登録なら受け入れない。Catalogue は
   * `createWallet` の `eudiCatalogue` で与える（省略時は空 = すべて未登録扱い）。受領した
   * (Q)EAA はセッション内に追記保持し、`presentEAA` の提示候補になる。
   *
   * `receivePID` と同じく**受領した (Q)EAA の Issuer 署名を既定で検証する**。
   * `opts.verifyReceived` を渡した場合はそれが既定検証を置換する。
   *
   * @param offerURI `openid-credential-offer://` 形式の Credential Offer URI。
   * @param opts `verifyReceived` で既定の署名検証を置換する。
   * @returns 受領・署名検証済みの (Q)EAA Credential。
   * @throws アクティブペルソナ未設定（VericertsError、code `2005`）、grant 不正（`3003`）、
   *         Issuer Metadata 取得失敗（`3004`）、Issuer 署名不一致（`3010`。期限切れ `3024` 等は元のコード）、
   *         Token Request 失敗（`8010`）、
   *         Credential Request 失敗（`8020`）、Catalogue 未登録（`10003`）の場合。
   *
   * @experimental v1.0 での安定化を予定している。それまでは挙動やシグネチャが変わることがある。
   */
  receiveEAA(
    offerURI: string,
    opts?: EAAReceiveOptions & ReceiveCallOptions,
  ): Promise<EAACredential>;
  /**
   * OID4VP `direct_post` で (Q)EAA を提示する。
   *
   * セッション内に保持している (Q)EAA から `vctFilter` に一致するものを選び、その top-level
   * クレームをすべて開示する。一致するものが 1 件も無い場合は `8035`（Catalogue 未登録を表す
   * `10003` ではない。`internal/auth/eudi/presentation/present.ts` の判断）。
   *
   * @param requestURI OID4VP Authorization Request URI。
   * @param vctFilter 提示対象の VC Type URI。
   * @param opts `credential` を渡すと保持中の (Q)EAA ではなくその 1 枚だけを提示候補にする（`consumeBatchCredential` が返した VC は
   *        `signer` と一緒に渡す。`signer` だけの指定は `8035`）。要求が `transaction_data` を持つ場合は、同意画面で承認した値を `consentedTransactionData` に渡す
   *        （`presentPID` と同じ。無ければ `10402`、記録できなければ送らずに `10403`）。
   *        same-device フローでは `onVerifierRedirect` に、Verifier が応答で返した `redirect_uri`（検証済み）
   *        への遷移を行う関数を渡す（SDK はナビゲーションを持たない。未指定でも提示は成功する）。`dcql_query` の
   *        要求には `selection` を渡せる（`credentialIndexes` は `vctFilter` に一致する保持 (Q)EAA の保持順の添字）。
   * @returns 送信した vp_token を保持する `VerifiablePresentation`（提示記録）。
   * @throws アクティブペルソナ未設定（VericertsError、code `2005`）、要求解析失敗（`8030`）、
   *         該当 Credential なし・送信失敗・`dcql_query` を満たせない / 範囲外の `selection`（署名・送信の前）・
   *         安全でない `redirect_uri`（`8035`。後者は送信済み）、同意済み `transaction_data` の不一致・未指定（`10402`）、
   *         同意ログの記録失敗（`10403`。何も送信していない）の場合。
   *
   * @experimental v1.0 での安定化を予定している。それまでは挙動やシグネチャが変わることがある。
   */
  presentEAA(
    requestURI: string,
    vctFilter: string,
    opts?: PresentEAAOptions,
  ): Promise<VerifiablePresentation>;
  /**
   * Wallet Provider Backend から WUA を取得して現行 WUA として保持する。
   *
   * 取得した WUA は Wallet Provider 署名・`vct`・期限を検証したうえで保持する（保持は**メモリ
   * のみ**）。検証鍵は `createWallet({ walletProviderJwk })` で与える**信頼済み**の鍵で、応答が
   * 同梱する鍵は採用しない。鍵を信頼できるかは呼び出し側が判断する。
   * 未設定のまま呼ぶと検証を省略せず `10102` で失敗する（fail-closed）。
   *
   * @param providerEndpoint WUA 発行エンドポイント（HTTPS のみ）。
   * @returns 検証済みの現行 WUA。
   * @throws 非 HTTPS・通信失敗・タイムアウト・非 2xx・平文へのリダイレクト・非 JSON・JWT
   *         フィールド欠落（VericertsError、code `10101`、再試行可）、Wallet Provider 鍵未設定・
   *         署名 / `vct` 不正（`10102`）、取得した WUA が期限切れ（`10103`）の場合。
   *
   * @experimental v1.0 での安定化を予定している。それまでは挙動やシグネチャが変わることがある。
   */
  obtainWalletAttestation(providerEndpoint: string): Promise<WalletUnitAttestation>;
  /**
   * 現行 WUA を返す（同期）。
   *
   * `obtainWalletAttestation` を一度も成功させていない場合と、保持している WUA が**期限切れ**に
   * なった場合は `null`（期限切れを返すと呼び出し側が提示に回せてしまうため）。保持は
   * `Storage` へ書かない**メモリのみ**（セッションスコープ）で、同期のアクセサからは非同期の
   * `Storage` を読めないためこの API は永続化された WUA を返さない。
   *
   * @returns 有効な現行 WUA。未取得・期限切れなら `null`。
   *
   * @experimental v1.0 での安定化を予定している。それまでは挙動やシグネチャが変わることがある。
   */
  getWalletAttestation(): WalletUnitAttestation | null;
  /**
   * 現行 WUA にバインドされた署名鍵で WUA-PoP JWT を生成する。
   *
   * `client_assertion` を手動で組み立てるときに使う。SDK が現行 WUA、署名鍵、現在時刻を解決し、
   * 呼び出し側は `aud` と `nonce` を指定する。`receivePID` では `walletAttestation: true` を指定すると
   * SDK がクライアントアテステーションを生成して添付する。
   *
   * @param opts `aud` / `nonce` と任意の有効期間・`jti`。
   * @returns WUA-PoP JWT（コンパクト JWS）。
   * @throws 現行 WUA 未保持（VericertsError、code `10101`）、保持分が期限切れ（`10103`）、
   *         アクティブペルソナ未設定（`2005`）、signer 鍵が `cnf.jwk` と不一致（`10102`）の場合。
   *
   * @experimental v1.0 での安定化を予定している。それまでは挙動やシグネチャが変わることがある。
   */
  buildWuaProofOfPossession(opts: WuaPopOptions): Promise<string>;
  /**
   * 期限切れ（または期限が近い）現行 WUA を、Wallet Provider が再発行した新 WUA JWT へ
   * 差し替える。
   *
   * 新 WUA JWT の取得（Wallet Provider Backend への再取得リクエスト）は呼び出し側の責務で、
   * 取得済みの JWT を渡すと検証のうえ現行 WUA として差し替える。実体は
   * `internal/eudi/wua/wua.ts` の `refreshWalletAttestation`（旧 WUA・信頼済み Wallet Provider
   * 鍵・現在時刻は SDK 側が解決する）。
   *
   * @param refreshedJwt Wallet Provider が再発行した新 WUA JWT（コンパクト JWS）。
   * @returns 検証済みの新 WUA（以降 `getWalletAttestation()` が返す現行 WUA）。
   * @throws 現行 WUA 未保持（VericertsError、code `10101`）、`walletProviderJwk` 未設定・
   *         新 WUA の署名 / `vct` / WSCD バインド不正の場合（`10102`）、新 WUA が期限切れの場合
   *         （`10103`）。
   *
   * @experimental v1.0 での安定化を予定している。それまでは挙動やシグネチャが変わることがある。
   */
  refreshWalletAttestation(refreshedJwt: string): WalletUnitAttestation;
  /**
   * Credential Offer から短命 VC を **1 つの OID4VCI セッションで複数枚**発行し、Batch プールへ追加する。
   *
   * VC は 1 枚ごとに異なる短命鍵（`cnf.jwk`）にバインドされ、提示のたびに 1 枚だけ消費する（`consumeBatchCredential`。
   * ARF の Unlinkability）。Pre-Authorized Code Flow のみ。送り方は `credentialRequestVersion` の切替と同じ
   * （旧 Draft 形 `vct` + `proofs.jwt` / 1.0 形 `credential_configuration_id` + `proofs.jwt`）。
   *
   * **全か無か**: Issuer が Batch 非対応（`batch_credential_issuance.batch_size` なし）・上限超過・応答の件数不一致・
   * いずれかの VC の Issuer 署名 / PID Rulebook / Catalogue / `cnf.jwk`（送った proof の鍵との対応）の検査失敗なら、
   * プールへ何も入れず、生成した短命鍵を破棄して失敗にする。**単一発行へは縮退しない**。
   * 例外は受領時の**期限切れ**だけ（D7）: 上の検査がすべて通ったうえで、すでに期限切れの VC があれば、その VC だけを
   * プールへ入れず（対応する短命鍵は破棄）、期限内の VC を追加する。外した枚数と VC は結果の `expiredCount` / `expired`
   * で返す。**全件が期限切れなら** `8020`（`context.reason: batch_credential_expired`）で失敗にする。
   * 各 VC は `receivePID` / `receiveEAA` と同じ検査を受ける（受領した VC の `vct` が PID なら PID、それ以外は (Q)EAA として）。
   * 受領した VC は `exp` を持たなければならない（短命 VC。プールの期限管理に使う）。短命鍵は Issuer が Batch を送れると分かってから
   * （Token Request の前に）作るので、非対応・上限超過のときは鍵を作らない。
   *
   * @param offerURI `openid-credential-offer://` 形式の Credential Offer URI。
   * @param opts 発行個数 `count`（2 以上。既定は `min(10, Issuer の batch_size)`）・`credentialRequestVersion`・`verifyReceived` など
   *        （`BatchIssuanceOptions`）。
   * @returns 追加した VC の `vct` と個数（`count`）、期限切れで外した枚数（`expiredCount`）と外した VC（`expired`:
   *          応答の位置 `index`・`vc`・`expiresAt`）。
   * @throws アクティブペルソナ未設定（VericertsError、code `2005`）、grant 不正（`3003`）、Issuer 通信失敗（`3004`）、
   *         Issuer 署名不一致（`3010`）、Token Request 失敗（`8010`）、Batch 非対応・`count` 不正・上限超過・件数不一致・
   *         `cnf.jwk` 不一致・`exp` 欠落・全件が失効済み（`batch_credential_expired`）・`vct` 不一致・鍵供給元の不備・遅延発行（`8020`）、
   *         PID 検査失敗（`10001` / `10002`）、Catalogue 未登録（`10003`）の場合。
   *
   * @experimental v1.0 での安定化を予定している。それまでは挙動やシグネチャが変わることがある。
   */
  requestBatchIssuance(offerURI: string, opts?: BatchIssuanceOptions): Promise<BatchIssuanceResult>;
  /**
   * Batch プールから `vct` の VC を 1 枚消費し、**VC とその `cnf` 鍵の signer をセットで**返す。
   *
   * 最も早く期限が来る未使用の VC を選び、消費済みとして記録する（復元・signer 解決に失敗した VC は消費せず次の候補へ進む）。`presentPID` / `presentEAA` には
   * `{ credential, signer }` をそのまま渡す。**消費済みの VC は提示に失敗しても戻らない**（同一 VC を複数 RP へ見せない）。
   *
   * @param vct 消費する VC Type（PID は `urn:eudi:pid:1`）。
   * @param opts 消費先 RP の識別子 `rp`（監査用。省略可）・`minValidityMs`（残り有効期間がこれ未満の VC を選ばない）。
   * @throws 有効な（未使用かつ未期限切れの）VC が無い場合（VericertsError、code `10401`。補充は新しい Offer で `requestBatchIssuance`。
   *         `10020` は予約のまま使わない）、全候補で短命鍵を解決できない・VC を復元できない場合（最後の失敗）、`vct` / `rp` が
   *         文字列でない場合（`8020`、`invalid_batch_argument`）。
   *
   * @experimental v1.0 での安定化を予定している。それまでは挙動やシグネチャが変わることがある。
   */
  consumeBatchCredential(vct: string, opts?: ConsumeBatchOptions): Promise<ConsumedBatchCredential>;
  /**
   * `vct` のプールの残量（有効な未使用 VC の数）と補充の判定（`shouldRefill` / `requestCount` / `depleted` /
   * バックオフの残り時間）を返す。
   *
   * SDK は判定を返すだけで、補充は起動しない（`refresh_token` 経路が無いので、補充は新しい Credential Offer で
   * `requestBatchIssuance` を呼ぶ。起動は呼び出し側）。バックオフの材料（連続失敗回数・前回試行時刻）は SDK が持たないので
   * `opts` で渡す。
   *
   * @param vct 対象の VC Type。
   * @param opts `consecutiveFailures` / `lastAttemptAt` / `config`。
   * @throws `vct` が文字列でない場合・保管先の `list` が配列を返さない場合（code `8020`、`invalid_batch_argument` /
   *         `invalid_batch_pool`）。破損したレコードは読み飛ばす。
   *
   * @experimental v1.0 での安定化を予定している。それまでは挙動やシグネチャが変わることがある。
   */
  getBatchPoolStatus(vct: string, opts?: BatchPoolStatusOptions): Promise<BatchPoolStatus>;
  /**
   * 期限切れ（`exp` を過ぎた）VC を全 VC Type のプールから削除し、その短命鍵を破棄する。
   *
   * 鍵を破棄できなかった VC はプールに残す（次回のパージで再試行できる）。破棄できた分を削除してから、最初の失敗を投げる。
   *
   * @returns 削除した件数。
   *
   * @experimental v1.0 での安定化を予定している。それまでは挙動やシグネチャが変わることがある。
   */
  purgeExpiredBatchCredentials(): Promise<BatchPurgeResult>;
}
