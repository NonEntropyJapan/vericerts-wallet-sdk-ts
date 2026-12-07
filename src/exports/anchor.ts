/**
 * 用途別 entry `@vericerts/vericerts-wallet-sdk/anchor`（@experimental）。
 *
 * サブパス専用バレル。vericerts-anchor へ接続するヘルパー（`createAnchorConnection`）だけを公開する。`index.ts` には
 * 本バレルを載せない。OID4VCI の受領（`Wallet.receiveCredential`）と Anchor ログイン（`processSIOPv2Request`）の
 * 組み合わせに必要な、アンカー固有の確認（発行者・宛先・ログイン要求の応答先）を担う。
 *
 * @experimental マイナーバージョンで挙動・シグネチャが変わり得る。
 */

export {
  type AnchorConnection,
  type AnchorConnectionOptions,
  type AnchorReceiveOptions,
  type AnchorWallet,
  createAnchorConnection,
} from '../internal/anchor/index.js';
