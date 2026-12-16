/**
 * EUDI の受領 / 提示フローへ渡す依存（DI オブジェクト）の組み立て規則。
 *
 * `EudiFacade` の関心は「WUA の保持」と「PID / (Q)EAA の受領・提示」であり、下流フローへ渡す
 * 依存をどう組むかはそれとは独立した関心事なので本モジュールへ分ける。とくに **`fetchImpl` は
 * 値が `undefined` でも必ず own プロパティとして載せる**という規則（載せずに省略すると下流の DI
 * 解決がリテラルのプロトタイプ鎖を辿って `Object.prototype.fetchImpl` を掴む）は受領・提示の
 * 両経路で共通であり、片方だけに書くと退行が生まれる。
 */

import type { ReceiveDeps } from '../../internal/auth/eudi/issuance/index.js';
import type {
  PresentCallOptions,
  PresentDeps,
} from '../../internal/auth/eudi/presentation/index.js';
import { presentationRequestOptions } from '../../internal/auth/eudi/presentation/request-options.js';
import type { PresentationRequestOptions } from '../../internal/auth/jar/index.js';
import { facadeFailure } from '../../internal/auth/oid4vci/facade/deps.js';
import type { CredentialSigner } from '../../internal/credential/vc/signer.js';
import { recordTransactionDataConsent } from '../../internal/eudi/transaction-data/index.js';
import type { ClientAttestation, WalletUnitAttestation } from '../../internal/eudi/wua/index.js';
import {
  buildClientAttestation,
  buildWuaProofOfPossession,
} from '../../internal/eudi/wua/index.js';
import type { FetchLike } from '../../internal/fetch-di.js';
import type { DashboardLog } from '../../internal/gdpr/index.js';
import type { KeyManager } from '../../internal/keymanager/keymanager.js';
import type { Metrics } from '../../internal/observability/metrics.js';
import type { PersonaManager } from '../../internal/persona/persona.js';
import {
  isObjectPrototypeProperty,
  nonObjectPrototypeProperty,
  ownProperty,
} from '../../internal/prototype-safety/own-property.js';
import type { QtspServiceCertificate } from '../../internal/trust/etsi-tsl/index.js';
import { type ActiveSignerOptions, resolveActiveHolder } from '../setup.js';
import { jarTrustOf } from './rp-trust.js';
import { nowSeconds, requireActiveWua } from './wua-holder.js';

/** 依存の組み立てに必要な、`EudiFacade` が生成時に受け取る不変の材料。 */
export interface EudiDepsContext {
  readonly personas: PersonaManager;
  readonly keymanager: KeyManager;
  readonly metrics: Metrics;
  readonly fetchImpl?: FetchLike;
  readonly rpTrustAnchors?: readonly QtspServiceCertificate[];
  /** 取り込んだ DID のペルソナで署名するための Resolver・外部秘密鍵の提供元。 */
  readonly signing?: ActiveSignerOptions;
  /** Transaction Data の同意を署名付きで追記する Dashboard ログ（提示時の同意記録先。`factory.ts` が結線する）。 */
  readonly dashboardLog?: Pick<DashboardLog, 'append'>;
}

/**
 * 現行 WUA から `client_assertion`（`<WUA>~<WUA-PoP>`）の組み立て関数を作る。受領の Token Request と提示の
 * 応答（`wallet_attestation`）で共有する。
 *
 * WUA 未保持の判定は**ここで即座に**行い、通信を 1 回も起こさずに `10101`（再試行可）へ倒す
 * （期限切れも同様に即座へ倒す。`requireActiveWua` の不変条件）。一方 WUA-PoP の生成は返した
 * 関数の中で遅延させる。`aud` は「実際に Token Request を送る Token Endpoint」でなければならず
 * その値が確定するのは受領フロー内部だからである（`internal/auth/eudi/issuance/types.ts` の
 * `buildClientAttestation`）。提示では、要求を解析して確定する `client_id` / `nonce` が `aud` / `nonce` になる。
 *
 * リプレイを防ぐため、受領フローは AS の Nonce Endpoint から取得した `c_nonce` を
 * 第 2 引数で渡す。Issuer が Nonce Endpoint を告知していなければ、受領フローは `8010` で失敗し、
 * PoP を送信しない。
 *
 * @param signer WUA `cnf.jwk` に対応する署名鍵。
 * @param currentWua `EudiFacade` が保持する現行 WUA（未取得なら `null`）。
 * @returns Token Endpoint と AS 発行 `c_nonce` を受け取り `client_assertion` を返す関数。
 * @throws 現行 WUA を保持していない場合（VericertsError、code `10101`、再試行可）、
 *         保持分が期限切れの場合（code `10103`、再試行可）。
 */
function attestationBuilder(
  signer: CredentialSigner,
  currentWua: WalletUnitAttestation | null,
): (aud: string, nonce: string) => ClientAttestation {
  const wua = requireActiveWua(currentWua, nowSeconds());
  return (aud: string, nonce: string): ClientAttestation =>
    buildClientAttestation(
      wua,
      buildWuaProofOfPossession(wua, { aud, nonce }, signer, nowSeconds()),
    );
}

/** `receivePID` / `receiveEAA` の呼び出しオプションのうち、DPoP・プロファイル・Key Attestation に関わるもの。 */
type CallReceiveOptions = Pick<
  ReceiveDeps,
  'createDpopProof' | 'profile' | 'keyAttestationProvider'
>;

/**
 * 呼び出しオプションから `createDpopProof` / `profile` / `keyAttestationProvider` を読み、受領フローへ渡す形にする。
 *
 * `Wallet.receiveCredential` と同じ規則: いずれかが `Object.prototype` 由来（汚染）なら、通信・署名鍵の解決の前に
 * `8010` / `invalid_receive_deps` で拒否する（`profile` の有無によらない）。`createDpopProof` / `keyAttestationProvider` は
 * 関数値の DI なのでプロトタイプメソッドも採用し、元の `opts` を `this` に束縛する。`profile` は純データなので own 限定で読む。
 * 値の検証（未知の `profile`・`'haip'` での `createDpopProof` 必須）は受領フロー入口（`resolveReceiveDeps`）が行う。
 * 指定の無いキーは生やさない（`undefined` を載せると継承値との区別が消える）。
 */
function readCallReceiveOptions(opts: object | undefined): CallReceiveOptions {
  const source = opts ?? {};
  for (const key of ['createDpopProof', 'profile', 'keyAttestationProvider']) {
    if (isObjectPrototypeProperty(source, key)) {
      throw facadeFailure('invalid_receive_deps');
    }
  }
  const bound = (key: 'createDpopProof' | 'keyAttestationProvider'): unknown => {
    const raw = nonObjectPrototypeProperty<unknown>(source, key);
    return typeof raw === 'function' ? raw.bind(source) : raw;
  };
  const createDpopProof = bound('createDpopProof') as ReceiveDeps['createDpopProof'];
  const keyAttestationProvider = bound(
    'keyAttestationProvider',
  ) as ReceiveDeps['keyAttestationProvider'];
  const profile = ownProperty<ReceiveDeps['profile']>(source, 'profile');
  return {
    ...(createDpopProof === undefined ? {} : { createDpopProof }),
    ...(keyAttestationProvider === undefined ? {} : { keyAttestationProvider }),
    ...(profile === undefined ? {} : { profile }),
  };
}

/**
 * 受領フローの依存を組み立てる。
 *
 * @param ctx 生成時に確定している依存材料。
 * @param currentWua 現行 WUA（`withAttestation` が `true` のときだけ参照する）。
 * @param withAttestation Token Request に WUA を添付するか。
 * @param opts 呼び出しオプション（`createDpopProof` / `profile` / `keyAttestationProvider` を読む）。
 * @throws アクティブペルソナ未設定（code `2005`）、WUA 未保持での添付要求（`10101`）、
 *         `createDpopProof` / `profile` / `keyAttestationProvider` が `Object.prototype` 由来（`8010`）の場合。
 */
export async function buildReceiveDeps(
  ctx: EudiDepsContext,
  currentWua: WalletUnitAttestation | null,
  withAttestation: boolean,
  opts?: object,
): Promise<ReceiveDeps> {
  const callOptions = readCallReceiveOptions(opts);
  const { signer, did, keyId } = await resolveActiveHolder(
    ctx.personas,
    ctx.keymanager,
    ownProperty<ActiveSignerOptions>(ctx, 'signing'),
  );
  return {
    signer,
    holderDid: did,
    keyId,
    fetchImpl: nonObjectPrototypeProperty<EudiDepsContext['fetchImpl']>(ctx, 'fetchImpl'),
    metrics: ctx.metrics,
    // 添付しない場合はキー自体を生やさない（`undefined` を載せると継承値との区別が消える）。
    ...(withAttestation ? { buildClientAttestation: attestationBuilder(signer, currentWua) } : {}),
    ...callOptions,
  };
}

/**
 * 提示要求の取得・JAR 検証（`processPresentationRequestV2`）に渡すオプションを組み立てる。
 *
 * 提示フローと同じ材料（`fetchImpl` と `rpTrustAnchors` 由来の `jarTrust`）を、署名鍵（アクティブペルソナ）を
 * 解決せずに使う。要求の取得・検証には Holder 鍵が要らないため、ペルソナ未設定でも呼べる。
 * 規律は `buildPresentDeps` と同じで、メンバは値が `undefined` でも own プロパティとして載せる。
 */
export function buildPresentationRequestOptions(ctx: EudiDepsContext): PresentationRequestOptions {
  return presentationRequestOptions({
    fetchImpl: nonObjectPrototypeProperty<EudiDepsContext['fetchImpl']>(ctx, 'fetchImpl'),
    jarTrust: jarTrustOf(ownProperty<EudiDepsContext['rpTrustAnchors']>(ctx, 'rpTrustAnchors')),
  });
}

/**
 * 提示フローの依存を組み立てる。`SubmitFetchLike` は `FetchLike` より init が 1 フィールド
 * 広いだけなので後者をそのまま渡せる（`jarTrust` の根拠は `rp-trust.ts`）。
 *
 * 同意済み `transaction_data`（`call.consentedTransactionData`）を渡した場合は、Dashboard ログとアクティブペルソナの
 * 署名鍵で同意を記録する関数（`recordTransactionDataConsent`）も載せる。記録先が無ければ載せず、提示フローが
 * `transaction_data` を持つ要求を `10403`（`consent_log_not_configured`）で拒否する。
 *
 * 提示は常に WUA 必須（fail-closed）。WUA 未保持・期限切れの判定は**ここで即座に**行い、通信を 1 回も
 * 起こさずに拒否する（`attestationBuilder` と同じ）。
 *
 * @param currentWua 現行 WUA（未取得なら `null`）。
 * @param call 呼び出しごとの提示オプション（`redirect_uri` の通知・`dcql_query` への選択・同意済み
 *        `transaction_data`）。指定しなかったメンバはキー自体を生やさない。
 * @throws アクティブペルソナ未設定の場合（VericertsError、code `2005`）、WUA 未保持（`10101`）・
 *         期限切れ（`10103`）の場合。
 */
export async function buildPresentDeps(
  ctx: EudiDepsContext,
  currentWua: WalletUnitAttestation | null,
  call: PresentCallOptions = {},
): Promise<PresentDeps> {
  // 同意ログと WUA-PoP の署名は常にアクティブペルソナ（Dashboard ログの検証鍵は 1 つ。WUA の `cnf.jwk` もペルソナの
  // 署名鍵にバインドされる）。KB-JWT の署名鍵だけを上書きできる（Batch の短命鍵。`call.signer` は VC とセットで
  // `consumeBatchCredential` が返したもの）。短命鍵で WUA-PoP を作ると `cnf.jwk` 不一致（`10104`）で必ず拒否される。
  const { signer: personaSigner } = await resolveActiveHolder(
    ctx.personas,
    ctx.keymanager,
    ownProperty<ActiveSignerOptions>(ctx, 'signing'),
  );
  const signer = nonObjectPrototypeProperty<CredentialSigner>(call, 'signer') ?? personaSigner;
  const onVerifierRedirect = ownProperty<PresentCallOptions['onVerifierRedirect']>(
    call,
    'onVerifierRedirect',
  );
  const selection = ownProperty<PresentCallOptions['selection']>(call, 'selection');
  const consentedTransactionData = ownProperty<PresentCallOptions['consentedTransactionData']>(
    call,
    'consentedTransactionData',
  );
  const dashboardLog = nonObjectPrototypeProperty<EudiDepsContext['dashboardLog']>(
    ctx,
    'dashboardLog',
  );
  return {
    signer,
    buildWalletAttestation: attestationBuilder(personaSigner, currentWua),
    fetchImpl: nonObjectPrototypeProperty<EudiDepsContext['fetchImpl']>(ctx, 'fetchImpl'),
    jarTrust: jarTrustOf(ownProperty<EudiDepsContext['rpTrustAnchors']>(ctx, 'rpTrustAnchors')),
    // 未指定ならキー自体を生やさない（`undefined` を載せると継承値との区別が消える）。`call` は
    // 素のオブジェクトなので、メンバは own 限定で読む（鎖読みだと汚染された継承値を拾う）。
    ...(onVerifierRedirect !== undefined ? { onVerifierRedirect } : {}),
    ...(selection !== undefined ? { selection } : {}),
    ...(consentedTransactionData !== undefined ? { consentedTransactionData } : {}),
    ...(dashboardLog !== undefined
      ? {
          recordTransactionDataConsent: async (input) => {
            await recordTransactionDataConsent(dashboardLog, input, personaSigner);
          },
        }
      : {}),
  };
}
