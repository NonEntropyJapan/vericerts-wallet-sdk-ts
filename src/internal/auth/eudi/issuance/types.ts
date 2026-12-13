/**
 * EUDI 受領フロー（OID4VCI Pre-Authorized Code Flow）の依存・オプション型。
 *
 * 受領フロー（`receive.ts`）は「署名」「Holder 識別子」「HTTP」「Wallet Attestation」の 4 つを
 * 外部から受け取る。生 privateKey は一切受け取らず、署名は `CredentialSigner`
 * （`credential/vc/signer.ts`）で DI する（keymanager / KMS が鍵を露出せず署名できる seam。
 * `generateProofJWT` が要求する型と同一である必要があるため、同じ型をそのまま用いる）。
 *
 * セキュリティ上の注意:
 * - 本型のフィールドは**分割代入で読まない**。`signer` / `fetchImpl` / `buildClientAttestation` は
 *   class の prototype メソッド・アクセサとして実装され得るため `nonObjectPrototypeProperty`、
 *   純データの `holderDid` / `keyId` は `ownProperty` で読む（`own-property.ts`）。
 */

import type { CredentialSigner } from '../../../credential/vc/signer.js';
import type { ClientAttestation } from '../../../eudi/wua/types.js';
import type { FetchLike } from '../../../fetch-di.js';
import type { Metrics } from '../../../observability/metrics.js';
import type { KeyAttestationProvider } from '../../oid4vci/key-attestation.js';
import type { DpopProofFactory } from '../../oid4vci/oid4vci-credential-dpop.js';

/**
 * PID / (Q)EAA 受領フローの依存（`receivePIDCredential` / `receiveEAACredential`）。
 *
 * @experimental 挙動・シグネチャが変わり得る（v1.0 で `@stable` 昇格予定）。
 */
export interface ReceiveDeps {
  /**
   * JWT Proof（`openid4vci-proof+jwt`）の署名鍵。`generateProofJWT` が要求する
   * `CredentialSigner` と同一型で、生 privateKey は渡さない。
   */
  readonly signer: CredentialSigner;
  /** Holder DID。JWT Proof payload の `iss` になる。 */
  readonly holderDid: string;
  /** 検証鍵 ID（`did#fragment` 形式）。JWT Proof の JWS ヘッダ `kid` になる。 */
  readonly keyId: string;
  /**
   * HTTP 呼び出しの差し替えシーム（Metadata 取得 / Token Request / Credential Request の
   * 3 経路すべてに伝播する）。省略時はグローバル `fetch`。
   */
  readonly fetchImpl?: FetchLike;
  /**
   * Token Request へ添付する `client_assertion` を組み立てる関数。指定した場合にのみ
   * `client_assertion` / `client_assertion_type` を送る。
   *
   * **組み立て済みの `ClientAttestation` ではなく関数を受け取る。** WUA-PoP の `aud` は
   * 「実際に Token Request を送る Token Endpoint」でなければならず、
   * その値が確定するのは Issuer Metadata を解決した**受領フローの内部**だけである。呼び出し側が
   * 事前に組み立てると `aud` は推測値になり、別 AS 向けに署名した PoP をそのまま送れてしまう
   * （`aud` に束縛されない PoP はリプレイ可能）。したがって `aud` の決定権をフロー側に残す。
   *
   * 引数は解決済みの Token Endpoint（= WUA-PoP の `aud`）1 つ。`nonce` は渡さない。
   * pre-authorized_code フローでは AS の `c_nonce` が **Token Response** で初めて得られるため、
   * その Token Request 自身を認証する PoP に載せられる `c_nonce` は存在しないからである
   * （nonce の供給は呼び出し側の責務）。
   */
  readonly buildClientAttestation?: (aud: string, nonce: string) => ClientAttestation;
  /**
   * `vericerts_oid4vci_token_duration_seconds{flow=pre-auth}` の記録先。
   * 未指定なら記録しない。
   */
  readonly metrics?: Metrics;
  /**
   * Credential Request の本文の形。省略時は `draft`（旧 Draft 形）。`1.0` で
   * OID4VCI 1.0 Final §8.2 の `{ credential_configuration_id, proofs: { jwt: [..] } }` で送る
   * （`credential_configuration_id` は Offer の `credential_configuration_ids[0]`）。SDK は Issuer の
   * バージョンを推測しないため明示する。
   */
  readonly credentialRequestVersion?: 'draft' | '1.0';
  /**
   * `htu` ごとの DPoP proof 生成（RFC 9449 §4.3）。Token Endpoint と Credential Endpoint に proof を付ける
   * （`createDpopProof(htu, ctx?)`。Credential Endpoint 用は `token_type: "DPoP"` のときだけで `ctx.accessToken`（`ath` 用）が渡り、
   * `use_dpop_nonce` や Nonce Endpoint の `DPoP-Nonce` があれば `ctx.nonce` が渡る）。
   * **SDK は DPoP 鍵を持たず、既定の `createDpopProof` を組み立てない**。鍵の生成・保管・寿命は呼び出し側の責務。
   * 未指定なら DPoP を使わず、従来どおり Bearer で受領する。
   */
  readonly createDpopProof?: DpopProofFactory;
  /**
   * 呼び出し単位のプロファイル指定（HAIP 1.0 §4）。`'haip'` のとき `createDpopProof` が関数でなければ、
   * Offer の取得より前に `8010`（`context.reason: "dpop_proof_required"`）で拒否する。`'haip'` 以外の値は `3002`
   * （`context.reason: "unknown_profile"`）で拒否する。未指定は従来どおり。own 限定で読む。
   */
  readonly profile?: 'haip';
  /**
   * Key Attestation の供給元（HAIP 1.0 §4.5.1。`ReceiveCredentialDeps.keyAttestationProvider` と同じ。SDK は生成しない・
   * キャッシュしない・`ctx` に利用者固有の値を載せない）。Issuer Metadata の `proof_types_supported` に従い `jwt` proof の
   * `key_attestation` ヘッダまたは `attestation` proof type（`credentialRequestVersion: '1.0'` のみ）で載せる。
   */
  readonly keyAttestationProvider?: KeyAttestationProvider;
}

/**
 * `Wallet.receivePID` / `receiveEAA` の呼び出しオプションのうち、DPoP・プロファイル・Key Attestation に関わるもの
 * （`ReceiveDeps` と同じ意味。`PIDReceiveOptions` / `EAAReceiveOptions` と交差させて使う）。
 *
 * `eudi/pid`（Domain）は `auth`（Protocol）へ依存できないため、これらは受領フロー側（本ファイル）に置く。
 */
export type ReceiveCallOptions = Pick<
  ReceiveDeps,
  'createDpopProof' | 'profile' | 'keyAttestationProvider'
>;
