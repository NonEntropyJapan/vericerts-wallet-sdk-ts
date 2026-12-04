/**
 * Status List Token を検証する関数を、解決器のオプションの鍵の指定から選ぶ（#4084）。
 *
 * 鍵は `issuerPublicKey`、または `issuerTrustAnchors` + `expectedIssuer` の**どちらか一方**で指定する
 * （`StatusListKeyOptions`）。解決器の本体（`status-list-resolver.ts`）を取得・キャッシュ・fail-open の
 * 配線に集中させるため、鍵の指定の検証と検証関数の選択だけをここに置く。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import type { PublicKeyJwk } from '../../identity/did.js';
import { nonObjectPrototypeProperty } from '../../prototype-safety/own-property.js';
import type { StatusListResolverOptions } from '../status-list-resolver-options.js';
import {
  type VerifiedStatusListToken,
  verifyStatusListToken,
} from '../status-list-token-verify.js';
import { parseStatusListX5cTrust, verifyStatusListTokenWithX5c } from './status-list-x5c.js';

/** Token を `uri` と `now` に照らして検証する関数（鍵の指定方法ごとに {@link createTokenVerifier} が選ぶ）。 */
export type TokenVerifier = (
  token: string,
  uri: string,
  nowSeconds: number,
) => Promise<VerifiedStatusListToken>;

/**
 * 署名検証鍵の指定（`issuerPublicKey`、または `issuerTrustAnchors` + `expectedIssuer`）から検証関数を作る。
 *
 * どちらか一方だけを受理する。両方・どちらも無し・`expectedIssuer` だけ・`issuerTrustAnchors` だけは
 * `VC_SCHEMA_INVALID`（3002）で**生成時**に拒否する。値は `Object.prototype` 由来を除いて 1 度だけ
 * 読む。`issuerPublicKey` は署名の**検証鍵**、`issuerTrustAnchors` は**信頼の起点**なので、継承値を
 * 拾うと攻撃者の鍵・CA で失効リストを検証してしまう。
 */
export function createTokenVerifier(opts: StatusListResolverOptions): TokenVerifier {
  const issuerPublicKey = nonObjectPrototypeProperty<unknown>(opts, 'issuerPublicKey');
  const issuerTrustAnchors = nonObjectPrototypeProperty<unknown>(opts, 'issuerTrustAnchors');
  const expectedIssuer = nonObjectPrototypeProperty<unknown>(opts, 'expectedIssuer');
  if (issuerPublicKey !== undefined) {
    if (
      issuerPublicKey === null ||
      typeof issuerPublicKey !== 'object' ||
      issuerTrustAnchors !== undefined ||
      expectedIssuer !== undefined
    ) {
      throw new VericertsError(ErrorCodes.VC_SCHEMA_INVALID);
    }
    const key = issuerPublicKey as PublicKeyJwk;
    return async (token, uri) => verifyStatusListToken(token, uri, key);
  }
  const trust = parseStatusListX5cTrust(issuerTrustAnchors, expectedIssuer);
  return (token, uri, nowSeconds) => verifyStatusListTokenWithX5c(token, uri, trust, nowSeconds);
}
