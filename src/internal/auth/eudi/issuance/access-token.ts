/**
 * pre-authorized_code の Token Request（access_token の取得）。`receive.ts` から分離（300 行上限のため）。
 *
 * WUA 添付（`buildClientAttestation`）の組み立てを Token Endpoint の解決後まで遅延させる規律と、
 * 組み立て結果の own 限定読みはここに閉じる。例外の `context` は固定識別子のみ。
 */

import { ErrorCodes, VericertsError } from '../../../errors.js';
import { isNonBlankString } from '../../../prototype-safety/non-empty-string.js';
import { ownProperty } from '../../../prototype-safety/own-property.js';
import { dpopProofRebuilder } from '../../oid4vci/dpop-nonce/index.js';
import { requestTokenPreAuthorized } from '../../oid4vci/token/oid4vci-token.js';
import type { ResolvedDeps } from './deps.js';
import type { IssuerEndpoints } from './metadata.js';
import { requestCNonce } from './nonce.js';

/**
 * access_token を取得する。
 *
 * `buildClientAttestation` が指定されている場合のみ、**解決済みの Token Endpoint を `aud` として**
 * `client_assertion` を組み立て、`client_assertion` / `client_assertion_type` を付ける。組み立てを
 * ここまで遅延させるのは、WUA-PoP の `aud` を「実際に送る先」に束縛できるのがこの地点だけだから
 * である（呼び出し側が事前に組み立てると `aud` が推測値になり、PoP がリプレイ可能になる）。
 *
 * 組み立て結果は `ClientAttestation` から own 限定で読んだ値をそのまま渡す（継承値を新しい
 * リテラルへ詰め直すと、下流 `assertClientAssertionPair` が汚染値と正当な指定を区別できない）。
 * 型の無い呼び出し側がオブジェクト以外を返した場合は `as` で流さず 8010 で fail-closed に落とす。
 */
export async function requestAccessToken(
  endpoints: IssuerEndpoints,
  tokenEndpoint: string,
  preAuthorizedCode: string,
  deps: ResolvedDeps,
): ReturnType<typeof requestTokenPreAuthorized> {
  const build = deps.buildClientAttestation;
  if (build === undefined) {
    return requestTokenPreAuthorized(
      tokenEndpoint,
      {
        preAuthorizedCode,
        // 値が undefined でも own プロパティとして載せ、下流の DI 解決が汚染値を掴まないようにする。
        fetchImpl: deps.fetchImpl,
        dpop: deps.createDpopProof?.(tokenEndpoint),
        // `use_dpop_nonce`（RFC 9449 §8）を受けたら nonce 付き proof で 1 回だけ再送する。
        rebuildDpop: dpopProofRebuilder(deps.createDpopProof, tokenEndpoint),
      },
      deps.metrics,
    );
  }
  // WUA-PoP の nonce には、AS が発行し、検証できる c_nonce を使う。
  // Nonce Endpoint を告知していない Issuer には、仕様に反する PoP を送らず fail-closed に倒す。
  // own 限定で読む（`metadata.ts` が常にキーを生やす対と合わせた多層防御。素の読みだと
  // `Object.prototype.nonceEndpoint` の汚染値を「告知された Nonce Endpoint」として採用しうる）。
  const nonceEndpoint = ownProperty<unknown>(endpoints, 'nonceEndpoint');
  if (!isNonBlankString(nonceEndpoint)) {
    throw new VericertsError(ErrorCodes.TOKEN_REQUEST_FAILED, {
      context: { reason: 'nonce_endpoint_unavailable' },
    });
  }
  const { cNonce } = await requestCNonce(nonceEndpoint, deps.fetchImpl);
  const attestation = build(tokenEndpoint, cNonce);
  if (typeof attestation !== 'object' || attestation === null) {
    throw new VericertsError(ErrorCodes.TOKEN_REQUEST_FAILED, {
      context: { reason: 'invalid_client_attestation' },
    });
  }
  // 組み立て結果は own 限定で読む。ここで読めない形（プロトタイプ上の getter で値を出す実装等）
  // をそのまま通すと、`assertClientAssertionPair` も `appendClientAssertionParams` も素通りし、
  // **`client_assertion` を付けないまま** Token Request が送られる。さらに `oid4vci-token.ts` の
  // HTTPS 必須検査は `clientAssertion !== undefined` を条件とするため同時に外れ、
  // `walletAttestation: true` の受領が無言で未認証・平文許容へダウングレードする。
  // 添付すると決めた以上、読めなければ送らずに落とす（fail-closed）。
  const clientAssertion = ownProperty<unknown>(attestation, 'clientAssertion');
  const clientAssertionType = ownProperty<unknown>(attestation, 'clientAssertionType');
  if (!isNonBlankString(clientAssertion) || !isNonBlankString(clientAssertionType)) {
    throw new VericertsError(ErrorCodes.TOKEN_REQUEST_FAILED, {
      context: { reason: 'invalid_client_attestation' },
    });
  }
  return requestTokenPreAuthorized(
    tokenEndpoint,
    {
      preAuthorizedCode,
      fetchImpl: deps.fetchImpl,
      clientAssertion,
      clientAssertionType,
      dpop: deps.createDpopProof?.(tokenEndpoint),
      // `use_dpop_nonce`（RFC 9449 §8）を受けたら nonce 付き proof で 1 回だけ再送する。
      rebuildDpop: dpopProofRebuilder(deps.createDpopProof, tokenEndpoint),
    },
    deps.metrics,
  );
}
