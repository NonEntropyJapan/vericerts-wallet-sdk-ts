/**
 * 発行時の `x5c`（SD-JWT VC・Status List Token の JOSE ヘッダ）の入力検査（HAIP 1.0 §6.1 / §6.1.1）。
 *
 * HAIP は、署名者の証明書チェーンを `x5c` に含めること、Trust Anchor の証明書を含めないこと、署名する
 * 証明書が自己署名でないことを課す。発行側は Trust Anchor 一覧を持たないので、Trust Anchor 相当は
 * 「自己署名の証明書」で判定し（`self-signed-sync.ts`。受領側の `classifyTrustAnchorHygiene` と同じ基準）、
 * 一覧との一致は見ない。不合格は**署名の前**に `3002`（`VC_SCHEMA_INVALID`）で拒否する。
 *
 * 検査項目と `context.reason`（reason は固定値。入力値・証明書本文・DN を含めない）:
 * - `invalid_x5c`: 配列でない / 空配列 / 枚数が `MAX_INTERMEDIATES + 1` 超 / 要素が非文字列・空白のみ・
 *   標準 base64（RFC 7515 §4.1.6。base64url ではない）でない / DER の証明書として読めない。
 *   抽出は受領側と同じ `extractX5cChain`（部分採用しない）。
 * - `x5c_self_signed`: leaf、またはチェーンのいずれかの証明書が自己署名。
 * - `x5c_key_mismatch`: leaf の公開鍵が署名鍵（`CredentialSigner.publicKeyJwk`）と一致しない
 *   （他者の鍵の証明書を載せた JWS は、検証側が leaf の鍵で署名検証に失敗する。署名前に気付かせる）。
 *   leaf が EC P-256 でない場合も、署名鍵と一致し得ないのでここに含める。
 */

import { base64 } from '@scure/base';
import { ErrorCodes, VericertsError } from '../../errors.js';
import type { PublicKeyJwk } from '../../identity/did.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import { parseCertificate } from '../etsi-tsl/x509.js';
import { isSelfSignedCertificateSync } from './self-signed-sync.js';
import { spkiToPublicKeyJwk } from './spki-jwk.js';
import { extractX5cChain } from './x5c-chain.js';

/** `x5c` の不合格理由（`context.reason`）。 */
type IssuanceX5cReason = 'invalid_x5c' | 'x5c_self_signed' | 'x5c_key_mismatch';

function reject(reason: IssuanceX5cReason): VericertsError {
  return new VericertsError(ErrorCodes.VC_SCHEMA_INVALID, { context: { reason } });
}

/** 2 つの EC 公開鍵 JWK が同じ鍵か（own のメンバだけを見る）。 */
export function sameEcKey(a: PublicKeyJwk, b: PublicKeyJwk): boolean {
  return (['kty', 'crv', 'x', 'y'] as const).every(
    (member) => ownProperty<unknown>(a, member) === ownProperty<unknown>(b, member),
  );
}

/**
 * 発行オプションの `x5c` を検査し、ヘッダへ載せる値（標準 base64 の DER。leaf → 中間の順）を返す。
 *
 * @param x5c 発行オプションの `x5c`（型は未検査の外部入力）。
 * @param signerKey 署名鍵の公開鍵 JWK（`CredentialSigner.publicKeyJwk`）。
 * @returns 正規化した `x5c`（前後の空白を落とし、標準 base64 で再符号化したもの）。
 * @throws 不合格の場合 `VC_SCHEMA_INVALID`（3002。`context.reason` は上記の固定値）。
 */
export function prepareIssuanceX5c(x5c: unknown, signerKey: PublicKeyJwk): readonly string[] {
  const chain = extractX5cChain({ x5c });
  if (chain === undefined) {
    throw reject('invalid_x5c');
  }
  const ders = [chain.leafDer, ...chain.intermediatesDer];
  let leafSpki: Uint8Array | undefined;
  for (const der of ders) {
    let selfSigned: boolean;
    try {
      const cert = parseCertificate(der);
      leafSpki ??= cert.spki;
      selfSigned = isSelfSignedCertificateSync(der);
    } catch {
      throw reject('invalid_x5c');
    }
    if (selfSigned) {
      throw reject('x5c_self_signed');
    }
  }
  const leafKey = leafSpki === undefined ? undefined : spkiToPublicKeyJwk(leafSpki);
  if (leafKey === undefined || !sameEcKey(leafKey, signerKey)) {
    throw reject('x5c_key_mismatch');
  }
  return ders.map((der) => base64.encode(der));
}
