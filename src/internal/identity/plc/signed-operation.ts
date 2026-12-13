/**
 * 外部（PDS の `signPlcOperation` など）が署名した操作の受け入れ。
 *
 * 呼び出し側の `PlcSigner` は「署名対象のバイト列 → 署名」だが、PDS は署名済みの操作全体を返す（`prev` も PDS が付ける）。
 * PDS が勝手に鍵を足す・消すのを防ぐため、受け取った操作を wallet が組み立てた期待値と**全項目**照合し、署名を
 * 認可した `rotationKeys` のいずれかで検証できたものだけを通す。どれかが違えば何も送らない。
 *
 * セキュリティ上の注意: 例外メッセージや `context` に操作の内容・DID・鍵を含めない。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { parseJsonWithoutPrototype } from '../../prototype-safety/parse-json.js';
import { encodeDagCbor } from './dag-cbor.js';
import { parseRotationKey, verifySignature } from './keys.js';
import { operationBody } from './lifecycle.js';
import {
  MAX_OPERATION_BYTES,
  type PlcOperationData,
  type PlcSignedOperation,
  parseOperation,
} from './operation.js';

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, index) => byte === b[index]);
}

/** `rotationKeys` のうち署名を検証できる鍵があるか（検証できない鍵種・不正な鍵は一致しない鍵として扱う）。 */
function signedByAny(rotationKeys: readonly string[], unsigned: Uint8Array, sig: string): boolean {
  return rotationKeys.some((didKey) => {
    try {
      return verifySignature(parseRotationKey(didKey), unsigned, sig);
    } catch {
      return false;
    }
  });
}

/**
 * 署名済みの操作が期待値と一致し、署名が認可鍵で検証できることを確かめて、検査した内容の写し（JSON に畳んだもの）を返す。
 * toJSON / getter を含む入力でも、検査した値と送信する値が食い違わない。
 *
 * 期待値は `type` = `plc_operation`、`prev`、`rotationKeys` / `verificationMethods` / `alsoKnownAs` / `services` の全項目で、
 * 署名の対象（`sig` を除く DAG-CBOR）のバイト列が一致することで確かめる（未知のキーも拒否される）。
 *
 * @param operation 受け取った署名済み操作。
 * @param expected 期待する `prev`（監査ログ検証済みの tip の CID）と状態データ。
 * @param authorizedKeys 署名を認可できる鍵（tip の `rotationKeys`）。
 * @throws 構造不正・期待値と不一致・サイズ超過（VericertsError、code `2001`、`context.reason: 'plc_operation_invalid'`）、
 *         署名がどの認可鍵でも検証できない（code `2010`、`context.reason: 'plc_signature_invalid'`）。
 */
export function acceptSignedOperation(
  operation: unknown,
  expected: { readonly prev: string; readonly data: PlcOperationData },
  authorizedKeys: readonly string[],
): PlcSignedOperation {
  let snapshot: unknown;
  try {
    snapshot = parseJsonWithoutPrototype(JSON.stringify(operation));
  } catch {
    throw new VericertsError(ErrorCodes.INVALID_DID, {
      context: { reason: 'plc_operation_invalid' },
    });
  }
  const parsed = parseOperation(snapshot);
  if (
    parsed.kind !== 'operation' ||
    parsed.signed.length > MAX_OPERATION_BYTES ||
    !sameBytes(parsed.unsigned, encodeDagCbor(operationBody(expected.data, expected.prev)))
  ) {
    throw new VericertsError(ErrorCodes.INVALID_DID, {
      context: { reason: 'plc_operation_invalid' },
    });
  }
  if (!signedByAny(authorizedKeys, parsed.unsigned, parsed.sig)) {
    throw new VericertsError(ErrorCodes.DID_DOC_INVALID, {
      context: { reason: 'plc_signature_invalid' },
    });
  }
  return snapshot as PlcSignedOperation;
}
