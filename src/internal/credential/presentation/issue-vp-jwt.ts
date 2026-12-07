/**
 * VC Data Model 2.0 の VP を `vp+jwt`（JWS）として署名する（VC なし: `issueVpJwtAsync`、Enveloped VC つき:
 * `issueVpJwtWithCredentialAsync`）。
 *
 * `issue.ts` の `issuePresentation` は VP を `{ iss, iat, vp }` に包む JWT-VP（VC DM 1.1 形式・`typ=JWT`）で、
 * VC Data Model 2.0 の JOSE 表現（vc-jose-cose §3.1.2。`typ=vp+jwt`、ペイロードが VP そのもの）とは別物である。
 * 本関数は後者を作る（既存の `issuePresentation` は変えない）。`issueVpJwtAsync` の VP は `holder` が自分の鍵で署名した
 * ことだけを示し、`verifiableCredential` は持たない（SIOPv2 の anchor ログインが求める「資格を含まない VP」）。
 * VC を載せるときは `issueVpJwtWithCredentialAsync`（`EnvelopedVerifiableCredential`）を使う。
 *
 * ペイロードは VP のクレームそのもの（`@context` / `type` / `holder`）に、OID4VP の verifier バインド
 * （`aud` = verifier の `client_id`、`nonce`）を足したもの。JWT の `vp` / `vc` クレームは持たない
 * （vc-jose-cose §3.1.1: 含めてはならない）。
 *
 * セキュリティ上の注意:
 * - 例外メッセージや `context` に privateKey・JWT を含めない。
 */

import { signCompactJwsAsync } from '../vc/compact-jws.js';
import type { CredentialSignerAlg } from '../vc/jws.js';
import { type AnyCredentialSigner, buildJwsHeader } from '../vc/signer.js';

/** VC Data Model 2.0 の `@context` 先頭要素（先頭でなければならない）。 */
const VC_DATA_MODEL_V2_CONTEXT = 'https://www.w3.org/ns/credentials/v2';

/** Enveloped VC の `id` の接頭辞（VC Data Model 2.0 §5.13 / vc-jose-cose §3.1.2。`application/vc+jwt` の data: URL）。 */
const ENVELOPED_VC_ID_PREFIX = 'data:application/vc+jwt,';

/** `issueVpJwtAsync` の入力（verifier バインド）。 */
export interface IssueVpJwtOptions {
  /** Verifier 識別子（OID4VP の `client_id`）。payload の `aud` に設定する。 */
  readonly audience: string;
  /** Verifier 発行の nonce（リプレイ対策）。payload の `nonce` に設定する。 */
  readonly nonce: string;
}

/**
 * VC を含まない VP を `vp+jwt`（コンパクト JWS）として署名する。
 *
 * header は `buildJwsHeader(signer, 'vp+jwt')`（`signer.kid` 設定時は `alg` と `typ` の間に `kid` を挿入する）、
 * payload は次のとおり:
 * - `@context` = `['https://www.w3.org/ns/credentials/v2']`
 * - `type`     = `['VerifiablePresentation']`
 * - `holder`   = `holder`（署名する DID）
 * - `aud` / `nonce` = `opts`
 *
 * @param holder VP の `holder`（署名鍵に対応する DID）。
 * @param signer 署名鍵（同期 / 非同期どちらも可。`alg` / `kid` を header に反映する）。
 * @param opts audience / nonce。
 * @returns コンパクト `vp+jwt` 文字列（`header.payload.signature`）。
 * @throws 署名演算・外部署名呼び出しが失敗した場合（VericertsError、code `1020`）。
 */
export async function issueVpJwtAsync(
  holder: string,
  signer: AnyCredentialSigner<CredentialSignerAlg>,
  opts: IssueVpJwtOptions,
): Promise<string> {
  return signVp(holder, signer, opts);
}

/** `issueVpJwtWithCredentialAsync` の入力（verifier バインド + 載せる VC）。 */
export interface IssueVpJwtWithCredentialOptions extends IssueVpJwtOptions {
  /** 載せる VC（JWT-VC のコンパクト JWS。署名済みのものをそのまま Enveloped VC の `id` に入れる）。 */
  readonly credential: string;
}

/**
 * VC を Enveloped VC として載せた VP を `vp+jwt`（コンパクト JWS）として署名する。
 *
 * `issueVpJwtAsync` と同じ header / payload（`holder` / `aud` / `nonce` の束縛も同じ）に、`verifiableCredential` を足す:
 * `[{ '@context': ['https://www.w3.org/ns/credentials/v2'], type: ['EnvelopedVerifiableCredential'],
 * id: 'data:application/vc+jwt,<credential>' }]`。VC は再署名・再エンコードせず、渡された JWT をそのまま載せる。
 * JWT の `vp` / `vc` クレームは持たない（vc-jose-cose §3.1.1）。
 *
 * @param holder VP の `holder`（署名鍵に対応する DID）。
 * @param signer 署名鍵（同期 / 非同期どちらも可）。
 * @param opts audience / nonce / 載せる VC。
 * @returns コンパクト `vp+jwt` 文字列。
 * @throws 署名演算・外部署名呼び出しが失敗した場合（VericertsError、code `1020`）。
 */
export async function issueVpJwtWithCredentialAsync(
  holder: string,
  signer: AnyCredentialSigner<CredentialSignerAlg>,
  opts: IssueVpJwtWithCredentialOptions,
): Promise<string> {
  return signVp(holder, signer, opts, [
    {
      '@context': [VC_DATA_MODEL_V2_CONTEXT],
      type: ['EnvelopedVerifiableCredential'],
      id: `${ENVELOPED_VC_ID_PREFIX}${opts.credential}`,
    },
  ]);
}

function signVp(
  holder: string,
  signer: AnyCredentialSigner<CredentialSignerAlg>,
  opts: IssueVpJwtOptions,
  verifiableCredential?: readonly object[],
): Promise<string> {
  const payload = {
    '@context': [VC_DATA_MODEL_V2_CONTEXT],
    type: ['VerifiablePresentation'],
    holder,
    ...(verifiableCredential === undefined ? {} : { verifiableCredential }),
    aud: opts.audience,
    nonce: opts.nonce,
  };
  return signCompactJwsAsync(buildJwsHeader(signer, 'vp+jwt'), payload, signer);
}
