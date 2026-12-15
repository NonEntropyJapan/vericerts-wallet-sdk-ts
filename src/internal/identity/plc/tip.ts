/**
 * 監査ログを検証して得た、有効な操作列の先端（tip）の取得。
 *
 * 更新の `prev` と現在の状態データは、検証済みの監査ログの tip から取る（未検証の `GET /<did>/data` は使わない）。
 *
 * セキュリティ上の注意: 例外メッセージや `context` に DID・URL・応答本文を含めない。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { nonObjectPrototypeProperty, ownProperty } from '../../prototype-safety/own-property.js';
import { verifyAuditLog } from './audit-log.js';
import { assertPlcDid } from './did.js';
import { DEFAULT_PLC_DIRECTORY_URL, directoryBase, getDirectoryJson } from './directory.js';
import type { PlcOperationData } from './operation.js';

/** 検証済みの tip。 */
export interface PlcTip {
  /** tip の操作の CID（次の操作の `prev`）。 */
  readonly cid: string;
  /** tip が表す状態データ。 */
  readonly data: PlcOperationData;
}

/**
 * `GET <directoryUrl>/<did>/log/audit` を取得・検証し、tip を返す。
 *
 * @param options.directoryUrl ディレクトリ（既定 `https://plc.directory`。`https:` のみ）。
 * @param options.fetchFn fetch 実装（既定はグローバル `fetch`）。
 * @throws DID 形式不正・失効（code `2001`）、取得失敗・宛先不正（code `2003`）、監査ログの検証失敗（code `2010`）。
 */
export async function fetchVerifiedTip(
  did: string,
  options: { directoryUrl?: string; fetchFn?: typeof fetch } = {},
): Promise<PlcTip> {
  assertPlcDid(did);
  const base = directoryBase(
    ownProperty<string>(options, 'directoryUrl') ?? DEFAULT_PLC_DIRECTORY_URL,
  );
  const tip = verifyAuditLog(
    did,
    await getDirectoryJson(
      `${base}/${did}/log/audit`,
      nonObjectPrototypeProperty<typeof fetch>(options, 'fetchFn'),
    ),
  );
  if (tip.data === undefined) {
    throw new VericertsError(ErrorCodes.INVALID_DID, { context: { reason: 'plc_deactivated' } });
  }
  return { cid: tip.cid, data: tip.data };
}
