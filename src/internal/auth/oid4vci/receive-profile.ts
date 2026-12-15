/**
 * 受領フローの呼び出し単位のプロファイル指定（`profile: 'haip'`）の読み取りと検査。
 *
 * `receiveCredential` / `Wallet.receiveCredential` と EUDI の `receivePID` / `receiveEAA` が同じ規則を使う
 * （経路ごとに書き写すと、片方だけ `profile` を無視して Bearer へ倒れる）。
 *
 * - `profile` は**呼び出し単位**のオプションで、own 限定で読む（鎖読みだと指定していない正当な呼び出しが
 *   `Object.prototype.profile` の汚染値で HAIP 扱いになる / 拒否される）。未指定は従来どおり（挙動を変えない）。
 * - 値が `'haip'` 以外（`'HAIP'`・`'foo'`・非文字列を含む）は黙って無視せず `3002`（`reason: "unknown_profile"`）で拒否する。
 * - `'haip'` のときは、`createDpopProof` が**関数でなければ** `8010`（`reason: "dpop_proof_required"`）で拒否する
 *   （HAIP 1.0 §4 は Wallet に DPoP のサポートを MUST とする）。**SDK は DPoP 鍵を持たず、既定の
 *   `createDpopProof` を組み立てない**ので、鍵の生成・保管・寿命は呼び出し側の責務である。
 * - どちらの拒否も、Offer の取得・Metadata 取得・PAR / Token / Nonce Endpoint を含む通信の**前**に行う
 *   （呼び出し側は受領フローの入口の依存解決で本関数を呼ぶこと）。
 *
 * 例外の `context` は固定識別子のみ（鍵・URL は載せない）。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { ownProperty } from '../../prototype-safety/own-property.js';

/** 呼び出し単位で指定できるプロファイル。 */
export type ReceiveProfile = 'haip';

/**
 * `profile` を own 限定で読み、`createDpopProof` の必須性を検査する。
 *
 * @param deps 呼び出し側の依存 / オプション（`profile` を own 限定で読む）。
 * @param createDpopProof `deps` から読み出した `createDpopProof` の生の値（関数かどうかだけを見る）。
 * @returns 指定されたプロファイル。未指定なら `undefined`。
 * @throws 未知の `profile`（VericertsError、code `3002`、`context.reason: "unknown_profile"`）、
 *         `'haip'` で `createDpopProof` が関数でない場合（code `8010`、`context.reason: "dpop_proof_required"`）。
 */
export function resolveReceiveProfile(
  deps: object,
  createDpopProof: unknown,
): ReceiveProfile | undefined {
  const profile = ownProperty<unknown>(deps, 'profile');
  if (profile === undefined) {
    return undefined;
  }
  if (profile !== 'haip') {
    throw new VericertsError(ErrorCodes.VC_SCHEMA_INVALID, {
      context: { reason: 'unknown_profile' },
    });
  }
  if (typeof createDpopProof !== 'function') {
    throw new VericertsError(ErrorCodes.TOKEN_REQUEST_FAILED, {
      context: { reason: 'dpop_proof_required' },
    });
  }
  return profile;
}
