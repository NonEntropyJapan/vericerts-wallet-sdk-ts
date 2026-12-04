/**
 * JOSE Header の `x5c` を証明書チェーンに展開する（RFC 7515 §4.1.6）。
 *
 * SD-JWT VC・Status List Token・JAR の `x5c` 鍵解決（受領側）と、発行時の `x5c` 検査
 * （`issuance-x5c.ts`）が同じ抽出を共有する。`auth/jar/jar-x5c.ts` に置いていたが、`trust`（Domain）や
 * `issuer`（Domain）から `auth`（Protocol）への逆方向依存になるため、`trust/x509/` へ移した。
 *
 * **なぜ抽出を独立モジュールにするか。** `x5c`（RFC 7515 §4.1.6）は**攻撃者が中身を選べるヘッダ値**である。
 * 抽出は「配列であること・要素が非空文字列であること・base64（**標準アルファベット**）として
 * デコードできること」をすべて満たさない限り 1 件も採用してはならない。
 *
 * **base64url ではなく標準 base64 である。** RFC 7515 §4.1.6 は `x5c` を「base64-encoded
 * (**not** base64url-encoded) DER」の配列と定めている。JWS の他のセグメントだけが base64url なので、
 * ここで `base64urlnopad` を使うと `+` / `/` を含む正当な証明書が「不正」として落ちる。
 *
 * セキュリティ上の注意:
 * - 戻り値・例外に証明書本文（DER）・DN・鍵素材を含めない。判定は真偽値と DER バイト列のみ。
 */

import { base64 } from '@scure/base';
import { isNonBlankString } from '../../prototype-safety/non-empty-string.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import { MAX_INTERMEDIATES } from '../etsi-tsl/chain.js';

/** `x5c` から取り出したチェーン（先頭 = 署名者のリーフ証明書）。 */
export interface X5cChain {
  /** `x5c[0]`。JAR JWS を署名した RP Access Certificate。 */
  readonly leafDer: Uint8Array;
  /** `x5c[1..]`。リーフから Trust Anchor へ辿る中間 CA 証明書（順不同として扱う）。 */
  readonly intermediatesDer: readonly Uint8Array[];
}

/**
 * JOSE Header の `x5c` を証明書チェーンへ展開する（RFC 7515 §4.1.6）。
 *
 * 次のいずれかを満たさない `x5c` は**チェーンを 1 件も返さない**（fail-closed）:
 * 配列でない / 空配列 / 要素に非文字列・空白のみを含む / 標準 base64 としてデコードできない。
 * 「先頭だけ読めれば残りは無視する」ような部分採用をしないのは、中間証明書が 1 つ壊れている
 * チェーンをリーフのみのチェーンとして扱うと、**Trust Anchor へ到達しないはずの証明書が
 * 「中間なしで到達した」形に化ける**余地を作るためである。
 *
 * @param header デコード済み JOSE Header。
 * @returns リーフと中間証明書の DER。`x5c` が上記条件を満たさない場合は `undefined`。
 */
export function extractX5cChain(header: object): X5cChain | undefined {
  // `x5c` も own 限定で読む。鎖読みだと `x5c` を**持たない**（= 署名者証明書を添付していない）
  // JAR が汚染された `Object.prototype.x5c` を掴み、攻撃者が用意した証明書で検証される。
  const raw = ownProperty<unknown>(header, 'x5c');
  // 枚数は base64 デコードの**前**に O(1) で課す。`verifyCertificateChain` は中間証明書を
  // `MAX_INTERMEDIATES` 枚までしか受け付けず、それを超える x5c は常に拒否されるので、極小エントリを
  // 大量に並べた JAR のデコード・指紋計算・キャッシュ保持に資源を使わない（リーフ分で +1）。
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_INTERMEDIATES + 1) {
    return undefined;
  }
  const ders: Uint8Array[] = [];
  for (const entry of raw) {
    if (!isNonBlankString(entry)) {
      return undefined;
    }
    let der: Uint8Array;
    try {
      // RFC 7515 §4.1.6 は標準 base64（パディング付き）。base64url ではない。
      der = base64.decode(entry.trim());
    } catch {
      return undefined;
    }
    if (der.length === 0) {
      return undefined;
    }
    ders.push(der);
  }
  const [leafDer, ...intermediatesDer] = ders as [Uint8Array, ...Uint8Array[]];
  return { leafDer, intermediatesDer };
}
