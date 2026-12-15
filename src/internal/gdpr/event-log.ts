/**
 * VC の受領・Pseudonym の導出・同意の付与の Dashboard ログ記録。
 *
 * Dashboard ログの永続化・署名・Merkle chain は `DashboardLog` が担う。本モジュールは
 * `credentialReceived` / `pseudonymDerived` / `consentGranted` エントリ用の payload を組み立て、
 * `DashboardLog.append` へ委譲する薄いアダプタに徹する（`presentation-log.ts` / `consent-log.ts` と同じ構成。
 * 署名鍵は `AnyCredentialSigner` で DI し、生 privateKey を露出しない）。
 *
 * 記録の失敗は呼び出し側へ reject で返す。受領・認証・提示そのものを失敗させるかどうかは呼び出し側が決める
 * （SDK Wallet は best-effort で握りつぶし、ロガーへ出す）。
 *
 * セキュリティ / プライバシー上の注意:
 * - VC 本体・クレームの**値**・Transaction Data 本文を payload に含めない（識別子・種別・属性**名**のみ）。
 * - 任意メンバは own 限定で読む。署名対象の正準 payload へ `Object.prototype` の汚染値が混入しないようにする。
 */

import type { AnyCredentialSigner } from '../credential/vc/signer.js';
import { ownProperty } from '../prototype-safety/own-property.js';
import type { DashboardLog } from './dashboard-log/dashboard-log.js';
import type {
  ConsentGrantedPayload,
  CredentialReceivedPayload,
  DashboardLogEntry,
  PseudonymDerivedPayload,
} from './types.js';

/** 記録先。`append` だけを使う（`DashboardLog` 全体は要らない）。 */
type AppendOnlyLog = Pick<DashboardLog, 'append'>;

/** Dashboard ログの `credentialReceived` エントリ種別。 */
const CREDENTIAL_RECEIVED_LOG_TYPE = 'credentialReceived' as const;
/** Dashboard ログの `pseudonymDerived` エントリ種別。 */
const PSEUDONYM_DERIVED_LOG_TYPE = 'pseudonymDerived' as const;
/** Dashboard ログの `consentGranted` エントリ種別。 */
const CONSENT_GRANTED_LOG_TYPE = 'consentGranted' as const;

/** `recordCredentialReceived` の入力（{@link CredentialReceivedPayload} と同じ）。 */
export type CredentialReceivedInput = CredentialReceivedPayload;
/** `recordPseudonymDerived` の入力（{@link PseudonymDerivedPayload} と同じ）。 */
export type PseudonymDerivedInput = PseudonymDerivedPayload;
/** `recordConsentGranted` の入力（{@link ConsentGrantedPayload} と同じ）。 */
export type ConsentGrantedInput = ConsentGrantedPayload;

/**
 * 任意メンバを own 限定で読み、指定されたものだけを持つオブジェクトにする。
 * 未指定は `undefined` を値として持たせず、プロパティ自体を生やさない（「未指定」と「`undefined` を明示」で
 * 署名対象の正準 payload が変わらないようにする）。配列は複製する。
 */
function optionalMembers(
  input: object,
  strings: readonly string[],
  lists: readonly string[],
): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const key of strings) {
    const value = ownProperty<string>(input, key);
    if (value !== undefined) {
      out[key] = value;
    }
  }
  for (const key of lists) {
    const value = ownProperty<readonly string[]>(input, key);
    if (value !== undefined) {
      out[key] = [...value];
    }
  }
  return out;
}

/**
 * VC の受領を Dashboard ログに署名済みレコードとして記録する。
 *
 * 受領した VC の本体・クレーム値は含めない。Issuer 識別子は `issuer` に入れる（RP 用の `clientId` /
 * `rpIdentifier` には入れない）。
 *
 * @param log 記録先の `DashboardLog`。
 * @param input Issuer・VC の識別子・`vct`。
 * @param signer Dashboard ログエントリの JWS 署名鍵。
 * @returns 追記された署名済みエントリ。
 * @throws 署名演算が失敗した場合（VericertsError、code `1020`）。
 */
export async function recordCredentialReceived(
  log: AppendOnlyLog,
  input: CredentialReceivedInput,
  signer: AnyCredentialSigner,
): Promise<DashboardLogEntry> {
  const payload = {
    issuer: input.issuer,
    ...optionalMembers(input, ['vct'], ['credentialIds']),
  };
  return log.append(CREDENTIAL_RECEIVED_LOG_TYPE, payload, signer);
}

/**
 * RP 別 Pseudonym の導出・提示を Dashboard ログに署名済みレコードとして記録する。
 *
 * @param log 記録先の `DashboardLog`。
 * @param input RP 識別子（`client_id`）と Pseudonym 識別子（ID Token の `sub`）。
 * @param signer Dashboard ログエントリの JWS 署名鍵。
 * @returns 追記された署名済みエントリ。
 * @throws 署名演算が失敗した場合（VericertsError、code `1020`）。
 */
export async function recordPseudonymDerived(
  log: AppendOnlyLog,
  input: PseudonymDerivedInput,
  signer: AnyCredentialSigner,
): Promise<DashboardLogEntry> {
  return log.append(
    PSEUDONYM_DERIVED_LOG_TYPE,
    { clientId: input.clientId, pseudonymRef: input.pseudonymRef },
    signer,
  );
}

/**
 * 利用者が提示の同意画面で承認した時点を Dashboard ログに署名済みレコードとして記録する。
 *
 * 開示を承認した属性は**名前のみ**を記録し、値は含めない。同じ承認から `presentation`（提示の事実）も
 * 別エントリとして記録される（本エントリは「同意した」、`presentation` は「送った」）。
 *
 * @param log 記録先の `DashboardLog`。
 * @param input RP 識別子・目的・VC の識別子・開示属性名・Wallet バージョン。
 * @param signer Dashboard ログエントリの JWS 署名鍵。
 * @returns 追記された署名済みエントリ。
 * @throws 署名演算が失敗した場合（VericertsError、code `1020`）。
 */
export async function recordConsentGranted(
  log: AppendOnlyLog,
  input: ConsentGrantedInput,
  signer: AnyCredentialSigner,
): Promise<DashboardLogEntry> {
  const payload = {
    rpIdentifier: input.rpIdentifier,
    ...optionalMembers(input, ['purpose'], ['credentialIds', 'disclosedClaims']),
    walletVersion: input.walletVersion,
  };
  return log.append(CONSENT_GRANTED_LOG_TYPE, payload, signer);
}
