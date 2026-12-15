/**
 * 受領した SD-JWT VC（生文字列）を PID / (Q)EAA として検査する。
 *
 * 単一受領（`receivePIDCredential` / `receiveEAACredential`）と Batch 受領（`requestBatchIssuance`）が
 * 同じ検査を使う（経路ごとに書き写すと、片方だけ Rulebook / Catalogue / `issuerAllowList` の検査が抜ける）。
 * **Issuer 署名の検証は含まない**（呼び出し側の `verifyReceivedAttestation`。`decode.ts` の注記と同じ）。
 *
 * セキュリティ上の注意:
 * - 例外の `context` は固定識別子のみ（属性値・属性パス・JWT を載せない）。
 */

import { recoverClaims } from '../../../credential/sdjwt/claims.js';
import { parseSdJwt } from '../../../credential/sdjwt/sdjwt.js';
import { decodeCompactJwsOrThrow } from '../../../credential/vc/jws.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import type {
  AttestationCatalogueSource,
  EAACredential,
  PIDClaims,
  PIDCredential,
} from '../../../eudi/pid/index.js';
import { PID_VCT, resolveAttestationCatalogue } from '../../../eudi/pid/index.js';
import { isNonBlankString } from '../../../prototype-safety/non-empty-string.js';
import { ownProperty } from '../../../prototype-safety/own-property.js';
import { assertPIDSchemaValid, decodeReceivedCredential } from './decode.js';
import { assertIssuerAllowed } from './issuer-allow-list.js';

/**
 * 受領した SD-JWT VC を PID として検査する。
 *
 * 受領した VC の `vct` が `urn:eudi:pid:1` と一致することを確認してから ARF PID Rulebook 検証
 * （`validatePIDSchema`）へ進む。vct が異なる VC を PID として受け入れると、Rulebook 検証を通した
 * 「PID ではないもの」が `PIDCredential` として下流（保管・提示）へ流れるため fail-closed に落とす。
 *
 * @param raw 受領した SD-JWT VC のコンパクト表現。
 * @throws 復号失敗（code `8020`）、必須属性欠落（`10002`）、スキーマ / vct 違反（`10001`）の場合。
 */
export function parseReceivedPID(raw: string): PIDCredential {
  const decoded = decodeReceivedCredential(raw);
  const vct = decoded.vct;
  if (vct !== PID_VCT) {
    // vct 不一致は「必須属性の欠落」ではなくスキーマ違反（10001）。`decode.ts` の写像と同じ根拠。
    throw new VericertsError(ErrorCodes.PID_SCHEMA_INVALID, {
      context: { reason: 'vct_mismatch' },
    });
  }
  // `vct` は上の比較で `typeof PID_VCT` に絞り込まれている（`PIDCredential.vct` はリテラル型）。
  const pid: PIDCredential = { vct, claims: decoded.claims as PIDClaims, raw };
  assertPIDSchemaValid(pid);
  return pid;
}

/**
 * 受領した SD-JWT VC を (Q)EAA として検査する。
 *
 * Catalogue 解決は VC を解釈して `vct` が確定してから行う（要求時の configuration id と発行された VC の
 * `vct` は必ずしも一致せず、未登録の型を掴まされていないかは受領後の値で判定しなければ意味がない）。
 *
 * @param raw 受領した SD-JWT VC のコンパクト表現。
 * @param source 取得済み (Q)EAA Catalogue の参照源。
 * @throws 復号失敗・`vct` 欠落（code `8020`）、Catalogue 未登録（`10003`）、Catalogue の `issuerAllowList` 外の
 *         Issuer（`8020`、`reason: 'issuer_not_allowed'`）の場合。
 */
export function parseReceivedEAA(raw: string, source: AttestationCatalogueSource): EAACredential {
  const decoded = decodeReceivedCredential(raw);
  const vct = decoded.vct;
  if (!isNonBlankString(vct)) {
    throw new VericertsError(ErrorCodes.CREDENTIAL_REQUEST_FAILED, {
      context: { reason: 'missing_vct' },
    });
  }
  // Catalogue 未登録は 10003（`resolveAttestationCatalogue` が投げる）。`schemaUrl` による
  // JSON Schema 検証は別スコープ。
  const entry = resolveAttestationCatalogue(source, vct);
  assertIssuerAllowed(entry, decoded.iss);
  return { vct, claims: decoded.claims, raw };
}

/** 受領した SD-JWT VC の Holder バインド（`cnf.jwk`）と有効期限（`exp`、epoch 秒）。 */
export interface ReceivedBinding {
  /** `cnf.jwk`。無い / オブジェクトでなければ `undefined`。 */
  readonly cnfJwk: Record<string, unknown> | undefined;
  /** `exp`（epoch 秒）。無い / 有限数でなければ `undefined`。 */
  readonly exp: number | undefined;
}

/**
 * 受領した SD-JWT VC から `cnf.jwk` と `exp` を読む（Batch 受領が、送った proof の鍵との対応と
 * プールの有効期限に使う）。
 *
 * `decodeReceivedCredential` は構造クレームを属性集合から除くため、ここで復元済みクレームから別に読む。
 * 値は own 限定で読む（`cnf` が `{}` のとき `Object.prototype.jwk` の汚染値を拾わない）。
 *
 * @throws 分解・復元に失敗した場合（VericertsError、code `8020`。`decodeReceivedCredential` と同じ写像）。
 */
export function readReceivedBinding(raw: string): ReceivedBinding {
  let recovered: Record<string, unknown>;
  try {
    const parts = parseSdJwt(raw);
    const decoded = decodeCompactJwsOrThrow(parts.issuerJwt, ErrorCodes.CREDENTIAL_REQUEST_FAILED);
    recovered = recoverClaims(decoded.payload, parts);
  } catch {
    throw new VericertsError(ErrorCodes.CREDENTIAL_REQUEST_FAILED, {
      context: { reason: 'credential_decode_failed' },
    });
  }
  const cnf = ownProperty<unknown>(recovered, 'cnf');
  const jwk =
    typeof cnf === 'object' && cnf !== null ? ownProperty<unknown>(cnf, 'jwk') : undefined;
  const exp = ownProperty<unknown>(recovered, 'exp');
  return {
    cnfJwk:
      typeof jwk === 'object' && jwk !== null && !Array.isArray(jwk)
        ? (jwk as Record<string, unknown>)
        : undefined,
    exp: typeof exp === 'number' && Number.isFinite(exp) ? exp : undefined,
  };
}

/**
 * 受領・保持済みの SD-JWT VC を、提示に渡せる `PIDCredential` / `EAACredential` へ復元する。
 *
 * 受領時に検証済みの `raw` を読み直すだけで、Catalogue・Issuer 署名は再検査しない（PID は Rulebook を再検査する。
 * 安価で、`PIDCredential` の型を満たすため）。
 *
 * @throws 復号失敗（code `8020`）、PID の必須属性欠落・スキーマ違反（`10002` / `10001`）の場合。
 */
export function restoreReceivedCredential(raw: string): PIDCredential | EAACredential {
  const decoded = decodeReceivedCredential(raw);
  if (decoded.vct === PID_VCT) {
    return parseReceivedPID(raw);
  }
  if (!isNonBlankString(decoded.vct)) {
    throw new VericertsError(ErrorCodes.CREDENTIAL_REQUEST_FAILED, {
      context: { reason: 'missing_vct' },
    });
  }
  return { vct: decoded.vct, claims: decoded.claims, raw };
}
