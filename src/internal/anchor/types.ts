/**
 * vericerts-anchor へ接続するヘルパーの型。
 *
 * `AnchorWallet` は `Wallet`（公開 API 層。internal から参照しない）のうち接続ヘルパーが使うメンバだけを構造で
 * 写した型で、`createWallet` が返す `Wallet` をそのまま渡せる。
 */

import type {
  ReceiveCredentialDeps,
  ReceivedVerifiableCredential,
} from '../auth/oid4vci/facade/types.js';

/** 運営 VC の型名（アンカーが発行する、運営者であることを示す VC の `type`）。 */
export const OPERATOR_CREDENTIAL_TYPE = 'VeriCertsOperatorCredential';

/**
 * `receiveOperatorCredential` に渡せる受領オプション。`Wallet.receiveCredential` のオプションから、
 * 受領した VC の既定検証（署名・envelope・失効）を置換する `verifyReceived` を除いたもの。
 * 置換すると発行者・宛先の確認が未検証の VC に対する判定になるため、受け付けない。
 */
export type AnchorReceiveOptions = Omit<
  ReceiveCredentialDeps,
  'signer' | 'holderDid' | 'keyId' | 'verifyReceived'
>;

/** 接続ヘルパーが使う `Wallet` のメンバ。 */
export interface AnchorWallet {
  /** アクティブペルソナ（無ければ `null`）。受領する運営 VC の宛先（holder DID）の確認に使う。 */
  getActivePersona(): Promise<{ readonly did: string } | null>;
  /** OID4VCI の受領（既定で署名・envelope を検証する）。 */
  receiveCredential(
    offerURI: string,
    opts?: AnchorReceiveOptions,
  ): Promise<ReceivedVerifiableCredential>;
}

/** `createAnchorConnection` の入力。 */
export interface AnchorConnectionOptions {
  /** アンカーの発行者 DID（運営 VC の `issuer`）。 */
  readonly anchorDid: string;
  /** アンカーの https origin（ログイン要求の応答先。パス・userinfo なし。例 `https://anchor.example.com`）。 */
  readonly anchorOrigin: string;
}

/** アンカーとの接続（受領とログイン要求の確認）。 */
export interface AnchorConnection {
  /**
   * アンカーの Credential Offer を受領し、アンカー発行の運営 VC であることを確かめる。
   *
   * @throws 受領の失敗は `wallet.receiveCredential` のエラーのまま。受領できた VC が、運営 VC でない・発行者が `anchorDid`
   *   でない（`3080`）、`credentialSubject.id` がアクティブな holder DID でない（`3012`。`credentialSubject` が配列の
   *   VC も含む）場合。アクティブペルソナが無い場合（`2005`）。受領中にアクティブペルソナを切り替えないこと
   *   （切り替わると `3012` になる）。
   */
  receiveOperatorCredential(
    wallet: AnchorWallet,
    offerUri: string,
    opts?: AnchorReceiveOptions,
  ): Promise<ReceivedVerifiableCredential>;
  /**
   * ログイン要求がこのアンカー宛てか（応答先と `client_id` の origin が `anchorOrigin` と一致するか）を確かめる。
   * `processSIOPv2Request` を呼ぶ前に使う。
   *
   * @throws 要求の解析失敗（`4001`。`vp_token` を要求する要求の `dcql_query` が DCQL として不正なら `8030`）、
   *   応答先または `client_id` の origin がアンカーと異なる場合（`4001`）。検査と `processSIOPv2Request` は要求を別々に
   *   読むので、読むたびに値が変わらない同じ要求を両方へ渡すこと。
   */
  assertAnchorLoginRequest(request: string | Readonly<Record<string, unknown>>): void;
}
