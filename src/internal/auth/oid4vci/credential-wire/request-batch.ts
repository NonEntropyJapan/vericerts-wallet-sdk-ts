/**
 * Batch Credential Request（1 回の Credential Request に複数の proof を載せ、複数の VC を受け取る）の送信。
 *
 * OID4VCI 1.0 Final にはバッチ専用エンドポイントが無く、Credential Endpoint に `proofs.jwt` を複数載せて送る
 * （Issuer Metadata の `batch_credential_issuance.batch_size` が上限）。送信規則（HTTPS・DPoP・タイムアウト・
 * リダイレクト拒否）は単一受領と共有し（`send.ts`）、本モジュールは応答の扱いだけを持つ。
 *
 * - 遅延発行（`transaction_id`）の応答は Batch では未対応として `8020` で拒否する。
 * - 戻り値の VC の並びは応答のまま。proof との対応は呼び出し側が `cnf.jwk` で検証する。
 */

import {
  type BatchCredentialResponse,
  readBatchCredentialResponse,
} from '../oid4vci-credential-response.js';
import { type CredentialTransportOptions, sendCredentialRequest } from './send.js';

/**
 * 組み立て済みの本文を Credential Endpoint へ送り、複数の VC を受け取る。
 *
 * @param options エンドポイント・access_token・DPoP・相関 ID・`fetch` 差し替え。
 * @param body JSON 本文（呼び出し側が形を決める。旧 Draft 形 / 1.0 形）。
 * @returns 発行された VC 群（応答の並び）と更新された c_nonce。
 * @throws 通信失敗（code `3004`）、非 HTTPS・HTTP エラー・応答不正・遅延発行（code `8020`）の場合。
 */
export function requestBatchCredentials(
  options: CredentialTransportOptions,
  body: string,
): Promise<BatchCredentialResponse> {
  return sendCredentialRequest(options, () => body, readBatchCredentialResponse);
}
