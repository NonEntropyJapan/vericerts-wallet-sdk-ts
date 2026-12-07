/**
 * vericerts-anchor へ接続するヘルパー（`createAnchorConnection`）。
 *
 * OID4VCI の受領（`Wallet.receiveCredential`）と Anchor ログイン（`processSIOPv2Request`）の組み合わせに必要な、
 * アンカー固有の確認（発行者がそのアンカーか・宛先が自分か・ログイン要求がそのアンカー宛てか）をまとめる。
 * 受領とログインの実体は既存の経路のままで、署名・envelope・失効の検査は緩めない。
 */

import { ErrorCodes, VericertsError } from '../errors.js';
import { isDidWithinLengthLimit, isValidDidFormat } from '../identity/did-format.js';
import { ownProperty } from '../prototype-safety/own-property.js';
import { assertAnchorLoginRequest } from './login-request.js';
import { assertOperatorCredential } from './operator-credential.js';
import type { AnchorConnection, AnchorConnectionOptions, AnchorWallet } from './types.js';

/** 引数不正。`generateIDToken` の不正なオプションと同じ `RP_IDENTIFIER_INVALID`（10201）で、`context.reason` で項目を示す。 */
function invalidArgument(reason: string): VericertsError {
  return new VericertsError(ErrorCodes.RP_IDENTIFIER_INVALID, { context: { reason } });
}

/** DID（`did:<method>:<id>`。空白・fragment なし）か。 */
function isAnchorDid(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    isValidDidFormat(value) &&
    isDidWithinLengthLimit(value) &&
    // DID URL ではなく DID そのもの（fragment・query・path・空白・制御文字を含まない）。
    // biome-ignore lint/suspicious/noControlCharactersInRegex: 制御文字を明示的に拒否する
    !/[\s#?/\u0000-\u001f\u007f]/.test(value)
  );
}

/** https の origin そのもの（`scheme://host[:port]`。パス・query・fragment・userinfo なし）か。 */
function isHttpsOrigin(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  try {
    const url = new URL(value);
    return (
      url.protocol === 'https:' &&
      url.username === '' &&
      url.password === '' &&
      url.origin === value
    );
  } catch {
    return false;
  }
}

/**
 * アンカーとの接続を作る。
 *
 * @param opts アンカーの発行者 DID と https origin。
 * @returns `receiveOperatorCredential` と `assertAnchorLoginRequest`。
 * @throws `anchorDid` が DID 形式でない・`anchorOrigin` が https の origin（正規化済み。パス・userinfo なし）でない場合
 *   （VericertsError、code `10201`）。
 */
export function createAnchorConnection(opts: AnchorConnectionOptions): AnchorConnection {
  if (typeof opts !== 'object' || opts === null) throw invalidArgument('anchor_options_invalid');
  // own 限定・1 度だけ読む（以降のメソッドは検査済みの値を使う）。
  const anchorDid = ownProperty<unknown>(opts, 'anchorDid');
  const anchorOrigin = ownProperty<unknown>(opts, 'anchorOrigin');
  if (!isAnchorDid(anchorDid)) throw invalidArgument('anchor_did_invalid');
  if (!isHttpsOrigin(anchorOrigin)) throw invalidArgument('anchor_origin_invalid');
  return {
    async receiveOperatorCredential(wallet: AnchorWallet, offerUri: string, receiveOpts) {
      // 既定検証（署名・envelope・失効）を置き換える `verifyReceived` は受け付けない。
      if (receiveOpts !== undefined && (typeof receiveOpts !== 'object' || receiveOpts === null)) {
        throw invalidArgument('receive_options_invalid');
      }
      if (receiveOpts !== undefined && 'verifyReceived' in receiveOpts) {
        throw invalidArgument('verify_received_override_unsupported');
      }
      const persona = await wallet.getActivePersona();
      if (persona === null) throw new VericertsError(ErrorCodes.PERSONA_NOT_FOUND);
      const received = await wallet.receiveCredential(offerUri, receiveOpts);
      assertOperatorCredential(received, anchorDid, persona.did);
      return received;
    },
    assertAnchorLoginRequest(request) {
      assertAnchorLoginRequest(anchorOrigin, request);
    },
  };
}
