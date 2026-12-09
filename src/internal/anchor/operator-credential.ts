/**
 * アンカーから受領した VC が、アンカー発行の運営 VC であることの確認。
 *
 * 署名・envelope（`iss` / `sub` / `nbf` / `exp`）・失効の検査は `Wallet.receiveCredential` の既定検証が済ませている
 * （ここでは緩めも置き換えもしない）。ここではアンカー固有の 4 点だけを確かめる。
 *
 * セキュリティ上の注意: 例外メッセージ・`context` に VC 本文・クレーム値を含めない。
 */

import type { ReceivedVerifiableCredential } from '../auth/oid4vci/facade/types.js';
import { decodeCompactJws } from '../credential/vc/jws.js';
import { jwtVcBodyOf } from '../credential/vc/jwt-vc-body.js';
import { ErrorCodes, VericertsError } from '../errors.js';
import { ownProperty } from '../prototype-safety/own-property.js';
import { OPERATOR_CREDENTIAL_TYPE } from './types.js';

function notOperatorCredential(reason: string): VericertsError {
  return new VericertsError(ErrorCodes.VC_REQUIREMENT_MISMATCH, { context: { reason } });
}

/**
 * 受領済み JWT-VC の `credentialSubject.id`。単一の subject オブジェクトに文字列の `id` が無ければ `undefined`。
 * 受領経路が署名を検証済みの VC を読むので、ここでは復号して取り出すだけ。
 */
function credentialSubjectId(raw: string): string | undefined {
  let body: unknown;
  try {
    body = jwtVcBodyOf(decodeCompactJws(raw).payload).body;
  } catch {
    return undefined;
  }
  if (typeof body !== 'object' || body === null) return undefined;
  const subject = ownProperty<unknown>(body, 'credentialSubject');
  if (typeof subject !== 'object' || subject === null || Array.isArray(subject)) return undefined;
  const id = ownProperty<unknown>(subject, 'id');
  return typeof id === 'string' ? id : undefined;
}

/**
 * 受領結果がアンカー発行の運営 VC であることを確かめる。
 *
 * @param received `wallet.receiveCredential` の結果（既定検証済み）。
 * @param anchorDid 運営 VC の `issuer` に期待するアンカーの DID。
 * @param holderDid 受領時のアクティブな holder DID（`credentialSubject.id` に期待する値）。
 * @throws `jwt_vc_json`（JWT-VC）でない・`type` に `VeriCertsOperatorCredential` が無い・`issuer` が `anchorDid` でない
 *   場合（VericertsError、code `3080`）。`credentialSubject.id` が `holderDid` でない場合（code `3012`）。
 */
export function assertOperatorCredential(
  received: ReceivedVerifiableCredential,
  anchorDid: string,
  holderDid: string,
): void {
  if (received.format !== 'jwt') throw notOperatorCredential('format_not_jwt_vc_json');
  if (!received.type.includes(OPERATOR_CREDENTIAL_TYPE)) {
    throw notOperatorCredential('type_not_operator_credential');
  }
  if (received.issuer !== anchorDid) throw notOperatorCredential('issuer_not_anchor');
  if (credentialSubjectId(received.raw) !== holderDid) {
    throw new VericertsError(ErrorCodes.HOLDER_BIND_MISMATCH, {
      context: { reason: 'subject_not_holder' },
    });
  }
}
