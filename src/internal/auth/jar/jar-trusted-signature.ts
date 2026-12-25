/**
 * `x5c` で署名者を示す Request Object の署名と信頼の検証（`jar-signature.ts` の redirect 系と
 * `dc-api/signed.ts` の DC API が共有する）。失敗は `8030` の固定 `reason` に正規化する。
 */

import { ownProperty } from '../../prototype-safety/own-property.js';
import {
  type CertSignatureAlg,
  parseCertificate,
  type QtspServiceCertificate,
} from '../../trust/etsi-tsl/index.js';
import { verifySignature } from '../../trust/etsi-tsl/verify.js';
import type { RpAuthorizedScope } from '../../trust/rp-access/index.js';
import type { X5cChain } from '../../trust/x509/index.js';
import { jarFailure } from './jar-failure.js';
import { requireTrustedSigner } from './jar-trust-evaluation.js';

/**
 * 非有限 `now`（NaN / Infinity）は下流の各層（Trust Anchor 評価・RP Cert・Request Object 有効期間）で
 * 扱いが食い違い、素の RangeError が漏れる。入口で 1 度だけ弾き 8030 に揃える。
 */
export function requireFiniteNow(options: object): void {
  const now = ownProperty<unknown>(options, 'now');
  if (now !== undefined && !(typeof now === 'number' && Number.isFinite(now))) {
    throw jarFailure('invalid_now');
  }
}

/**
 * `x5c` リーフが Trust Anchor まで到達し、その公開鍵で JWS 署名が検証できることを確かめる。
 *
 * @returns TSL 層で leaf を信頼できたときの認可スコープ（`requireTrustedSigner` の戻り値）。
 * @throws 起点未確認 / 証明書不正 / 署名不正の場合（8030）。
 */
export async function requireTrustedSignature(
  decoded: { readonly signature: Uint8Array; readonly signingInput: Uint8Array },
  chain: X5cChain,
  certAlg: CertSignatureAlg,
  anchors: readonly QtspServiceCertificate[],
  options: object,
): Promise<RpAuthorizedScope | undefined> {
  const rpAuthorizedScope = await requireTrustedSigner(
    chain.leafDer,
    chain.intermediatesDer,
    anchors,
    options,
  );
  let spki: Uint8Array;
  try {
    spki = parseCertificate(chain.leafDer).spki;
  } catch {
    // `requireTrustedSigner` を通った証明書はパースできるはずだが、鎖の途中で例外を
    // 「検証成功」に読み替えないため明示的に拒否する。
    throw jarFailure('invalid_x5c');
  }
  // `verifySignature` は fail-closed（import / verify の失敗は false）。ECDSA の JWS 署名は
  // raw(P1363・64B) で、DER 併用の正規化も同関数が担う。
  const signatureValid = await verifySignature(
    certAlg,
    spki,
    decoded.signature,
    decoded.signingInput,
  );
  if (!signatureValid) {
    throw jarFailure('jar_signature_invalid');
  }
  return rpAuthorizedScope;
}
