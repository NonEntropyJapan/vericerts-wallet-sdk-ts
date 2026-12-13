/**
 * Wallet Attestation（OID4VCI 1.0 Appendix E。draft-ietf-oauth-attestation-based-client-auth-07）の供給口、
 * 構造検査、PoP の組み立てと、PAR / Token Request へ載せるヘッダ（HAIP 1.0 §4.4.1）。
 *
 * **SDK は Client Attestation JWT を作らない**（Wallet Provider の責務）。呼び出し側が
 * {@link ClientAttestationProvider}（`getClientAttestation`）を注入し、`ctx.audience`（送り先 AS の issuer identifier）
 * を渡して Attestation を取る。**SDK はキャッシュしない**: 1 回の受領フロー（= 1 つの AS）で 1 回だけ呼び、そのフローの
 * PAR と Token Request にだけ使う。別の受領フロー・別の AS には使い回さない（Issuer ごとに別の Attestation を要求できる
 * = 再利用禁止を呼び出し側が守れる形にする）。
 *
 * **WUA（EUDI ARF。`eudi/wua/`）とは別物である。** WUA の `sub` は Wallet Instance 固有で、`client_assertion` で送る
 * 別仕様の入力（pre-authorized_code の `receivePID` / `receiveEAA`）。本モジュールの Attestation の `sub` は `client_id`
 * （Wallet Provider が同じ値を複数の Wallet Instance へ付ける。OID4VCI 1.0 §D の `walletattestation-sub`）で、
 * `client_assertion` とは併用しない。
 *
 * 検査（署名は検証しない。AS の責務）:
 * - ヘッダ `typ` が `oauth-client-attestation+jwt`、`alg` が `none` でない、`x5c` があり末尾が自己署名でない（Trust Anchor を含まない）。
 * - `sub` が非空、`cnf.jwk` がオブジェクト、`exp` が数値で期限切れでない。
 * - PoP の署名鍵が `cnf.jwk` と一致する（`eudi/wua/proof.ts` の `assertSignerBoundToCnf` と同じ規則 `publicKeyJwkMatches`）。
 *   **PoP の署名者は Wallet Instance 鍵**（Attestation の `cnf.jwk` に束縛された鍵。呼び出し側が `clientAttestationSigner` で渡す）で、
 *   persona 鍵（JWT Proof の署名鍵 `signer`）は PoP に使わない。persona 鍵で PoP を作ると、AS / Issuer ごとに別の persona 公開鍵が
 *   見え、Issuer 間で persona を突き合わせる材料になる。署名者の公開 JWK が `cnf.jwk` と違えば、何も送らず拒否する。
 *
 * 失敗は新規コードを採番せず `8010`（`TOKEN_REQUEST_FAILED`）の `context.reason`（固定識別子のみ。JWT・鍵は載せない）:
 * `client_attestation_unavailable`（供給元の失敗）/ `invalid_client_attestation`（構造不正）/ `client_attestation_expired`（期限切れ）/
 * `client_attestation_key_mismatch`（PoP の署名鍵が `cnf.jwk` と不一致）/ `client_id_attestation_sub_mismatch`（`client_id` が `sub` と不一致）。
 * 期限切れ・鍵不一致に `10103` / `10104`（WUA 用）は使わない。`use_attestation_challenge` / `use_fresh_attestation` と
 * Challenge Endpoint は対象外（受けたら既存どおり `8010` で失敗する）。
 */

import { signCompactJws } from '../../credential/vc/compact-jws.js';
import { buildJwsHeader, type CredentialSigner } from '../../credential/vc/signer.js';
import { ErrorCodes, VericertsError } from '../../errors.js';
import { publicKeyJwkMatches } from '../../eudi/wua/jwk-match.js';
import { resolveProofJti } from '../../primitives/proof-jti.js';
import { isNonBlankString } from '../../prototype-safety/non-empty-string.js';
import { nonObjectPrototypeProperty, ownProperty } from '../../prototype-safety/own-property.js';
import { assertLastCertificateNotSelfSigned, decodeAttestationJwt } from './attestation-jwt.js';

/** Client Attestation JWT の `typ`。 */
export const CLIENT_ATTESTATION_TYP = 'oauth-client-attestation+jwt';

/** Client Attestation PoP JWT の `typ`。 */
export const CLIENT_ATTESTATION_POP_TYP = 'oauth-client-attestation-pop+jwt';

/** Client Attestation を運ぶヘッダ名（draft-07 §6.1）。 */
export const CLIENT_ATTESTATION_HEADER = 'OAuth-Client-Attestation';

/** Client Attestation PoP を運ぶヘッダ名（draft-07 §6.1）。 */
export const CLIENT_ATTESTATION_POP_HEADER = 'OAuth-Client-Attestation-PoP';

/**
 * {@link ClientAttestationProvider} へ渡す文脈。Wallet Attestation の `cnf.jwk` に入れる Wallet Instance の公開鍵は
 * 供給元（Wallet Provider）が決める。SDK は PoP の署名者（`clientAttestationSigner`）を供給元へ渡さない。
 */
export interface ClientAttestationContext {
  /** 送り先 AS の issuer identifier（AS Metadata の `issuer`。PoP の `aud` と同じ値）。 */
  readonly audience: string;
}

/**
 * Wallet Attestation（Client Attestation JWT。コンパクト JWT）を返す関数（`getClientAttestation`）。
 * 受領フロー（= AS）ごとに 1 回呼ばれ、SDK はキャッシュしない。
 *
 * @experimental 挙動・シグネチャが変わることがある（v1.0 で `@stable` 昇格予定）。
 */
export type ClientAttestationProvider = (ctx: ClientAttestationContext) => string | Promise<string>;

/** PAR / Token Request へ載せるヘッダ。 */
export interface ClientAttestationHeaders {
  readonly 'OAuth-Client-Attestation': string;
  readonly 'OAuth-Client-Attestation-PoP': string;
}

/**
 * 送信のたびに呼ばれ、PoP を作り直したヘッダを返す関数（`use_dpop_nonce` による再送でも `jti` を使い回さない）。
 * 失敗は {@link rethrowAttestationFailure} が元の例外に戻せるよう、呼び出し側が {@link callAttestationHeaders} 経由で呼ぶ。
 */
export type ClientAttestationHeaderFactory = () => ClientAttestationHeaders;

/** 検査済みの Client Attestation。 */
export interface ParsedClientAttestation {
  readonly jwt: string;
  /** `client_id` として使う値。 */
  readonly sub: string;
  readonly cnfJwk: Record<string, unknown>;
  /** `exp`（秒）。 */
  readonly exp: number;
}

function failure(reason: string): VericertsError {
  return new VericertsError(ErrorCodes.TOKEN_REQUEST_FAILED, { context: { reason } });
}

const invalidAttestation = (): VericertsError => failure('invalid_client_attestation');

/**
 * Client Attestation の構造を検査する（署名は検証しない）。
 *
 * @param jwt {@link ClientAttestationProvider} が返した値（型は未検査の外部入力）。
 * @param nowSeconds 現在時刻（秒）。`exp` の判定に使う。
 * @throws `8010` の `reason`: `invalid_client_attestation`（構造不正）/ `client_attestation_expired`（期限切れ）。
 */
export function parseClientAttestation(jwt: unknown, nowSeconds: number): ParsedClientAttestation {
  const { header, payload } = decodeAttestationJwt(jwt, invalidAttestation);
  const alg = ownProperty<unknown>(header, 'alg');
  if (
    ownProperty<unknown>(header, 'typ') !== CLIENT_ATTESTATION_TYP ||
    !isNonBlankString(alg) ||
    alg === 'none'
  ) {
    throw invalidAttestation();
  }
  assertLastCertificateNotSelfSigned(header, invalidAttestation);
  const sub = ownProperty<unknown>(payload, 'sub');
  const cnf = ownProperty<unknown>(payload, 'cnf');
  const cnfJwk =
    typeof cnf === 'object' && cnf !== null ? ownProperty<unknown>(cnf, 'jwk') : undefined;
  const exp = ownProperty<unknown>(payload, 'exp');
  if (
    !isNonBlankString(sub) ||
    typeof cnfJwk !== 'object' ||
    cnfJwk === null ||
    typeof exp !== 'number' ||
    !Number.isFinite(exp)
  ) {
    throw invalidAttestation();
  }
  if (exp <= nowSeconds) {
    throw failure('client_attestation_expired');
  }
  return { jwt: jwt as string, sub, cnfJwk: cnfJwk as Record<string, unknown>, exp };
}

/** {@link buildClientAttestationPop} の入力。 */
export interface ClientAttestationPopOptions {
  /** 送り先 AS の issuer identifier（PoP の `aud`）。 */
  readonly audience: string;
  /** AS が払い出した challenge（`use_attestation_challenge` / Challenge Endpoint は対象外のため、通常は指定しない）。 */
  readonly challenge?: string;
  /** `jti`（UUIDv4）。省略時は新規生成する。 */
  readonly jti?: string;
}

/**
 * PoP の署名者の公開 JWK が Attestation の `cnf.jwk` と一致することを確かめる。
 *
 * @throws `8010`（`client_attestation_key_mismatch`）。公開 JWK が無い署名者も不一致として拒否する。
 */
function assertSignerBoundToCnf(
  attestation: ParsedClientAttestation,
  signer: CredentialSigner,
): void {
  const signerJwk = nonObjectPrototypeProperty<unknown>(signer, 'publicKeyJwk');
  if (
    typeof signerJwk !== 'object' ||
    signerJwk === null ||
    !publicKeyJwkMatches(attestation.cnfJwk, signerJwk as Record<string, unknown>)
  ) {
    throw failure('client_attestation_key_mismatch');
  }
}

/**
 * Client Attestation PoP JWT を組み立てる（draft-07 §5.2）。
 *
 * header `{ typ: 'oauth-client-attestation-pop+jwt', alg, kid? }`、payload `{ iss, aud, jti, iat, challenge? }`
 * （`iss` は Attestation の `sub`）。署名鍵（`signer.publicKeyJwk`）が Attestation の `cnf.jwk` と一致しなければ拒否する。
 *
 * @param attestation 検査済みの Client Attestation。
 * @param options `aud` と任意の `challenge` / `jti`。
 * @param signer Attestation の `cnf.jwk` に対応する鍵（Wallet Instance 鍵）の署名抽象。persona 鍵は渡さない。
 * @param nowSeconds 現在時刻（秒。`iat`）。
 * @throws `8010`（`client_attestation_key_mismatch`）、`audience` が空のとき `8010`（`invalid_client_attestation`）、
 *         `jti` が UUIDv4 でないとき `4013`、署名演算の失敗は `1020`。
 */
export function buildClientAttestationPop(
  attestation: ParsedClientAttestation,
  options: ClientAttestationPopOptions,
  signer: CredentialSigner,
  nowSeconds: number,
): string {
  assertSignerBoundToCnf(attestation, signer);
  const audience = ownProperty<unknown>(options, 'audience');
  const challenge = ownProperty<unknown>(options, 'challenge');
  if (!isNonBlankString(audience) || (challenge !== undefined && !isNonBlankString(challenge))) {
    throw invalidAttestation();
  }
  const claims = {
    iss: attestation.sub,
    aud: audience,
    jti: resolveProofJti(ownProperty<unknown>(options, 'jti')),
    iat: nowSeconds,
    ...(challenge === undefined ? {} : { challenge }),
  };
  return signCompactJws(buildJwsHeader(signer, CLIENT_ATTESTATION_POP_TYP), claims, signer);
}

/**
 * 供給元から Client Attestation を取り、構造を検査する。
 *
 * @param provider 呼び出し側が注入した供給元。
 * @param audience 送り先 AS の issuer identifier。
 * @throws `8010` の `reason`: `client_attestation_unavailable`（供給元が失敗・非文字列）/ {@link parseClientAttestation} の失敗。
 */
export async function obtainClientAttestation(
  provider: ClientAttestationProvider,
  audience: string,
  nowSeconds: number,
): Promise<ParsedClientAttestation> {
  let jwt: unknown;
  try {
    jwt = await provider({ audience });
  } catch {
    // 供給元の例外には Attestation・利用者情報が載り得るので cause を渡さない。
    throw failure('client_attestation_unavailable');
  }
  if (typeof jwt !== 'string') {
    throw failure('client_attestation_unavailable');
  }
  return parseClientAttestation(jwt, nowSeconds);
}

/**
 * 検査済みの Attestation から、送信のたびに新しい PoP を作るヘッダ生成関数を作る。
 *
 * 署名者が `cnf.jwk` と一致するかは、関数を作る時点（= 最初の送信より前）で確かめる。
 *
 * @param attestation 検査済みの Client Attestation。
 * @param audience 送り先 AS の issuer identifier（PoP の `aud`）。
 * @param signer PoP の署名鍵（Attestation の `cnf.jwk` に対応する Wallet Instance 鍵。persona 鍵は渡さない）。
 * @throws `8010`（`client_attestation_key_mismatch`）。
 */
export function clientAttestationHeaderFactory(
  attestation: ParsedClientAttestation,
  audience: string,
  signer: CredentialSigner,
): ClientAttestationHeaderFactory {
  assertSignerBoundToCnf(attestation, signer);
  return () => {
    const nowSeconds = Math.floor(Date.now() / 1000);
    // 送信の直前にも期限を確かめる（認可 UI の待ち時間の間に切れ得る）。
    if (attestation.exp <= nowSeconds) {
      throw failure('client_attestation_expired');
    }
    return {
      [CLIENT_ATTESTATION_HEADER]: attestation.jwt,
      [CLIENT_ATTESTATION_POP_HEADER]: buildClientAttestationPop(
        attestation,
        { audience },
        signer,
        nowSeconds,
      ),
    };
  };
}

/** ヘッダ生成関数が投げた例外を、送信の `catch`（通信失敗へ正規化する）を通り抜けさせるための包み。 */
class AttestationHeaderFailure extends Error {
  constructor(readonly original: unknown) {
    super('client attestation header failure');
  }
}

/**
 * ヘッダ生成関数を呼ぶ。失敗は {@link AttestationHeaderFailure} に包む（送信側の `catch` が通信失敗へ
 * 丸める前に {@link rethrowAttestationFailure} で元の例外へ戻す）。
 */
export function callAttestationHeaders(
  factory: ClientAttestationHeaderFactory | undefined,
): Readonly<Partial<ClientAttestationHeaders>> {
  if (factory === undefined) {
    return {};
  }
  try {
    return factory();
  } catch (error) {
    throw new AttestationHeaderFailure(error);
  }
}

/** 送信の `catch` で、ヘッダ生成の失敗だけを元の例外のまま投げ直す（それ以外は何もしない）。 */
export function rethrowAttestationFailure(error: unknown): void {
  if (error instanceof AttestationHeaderFailure) {
    throw error.original;
  }
}

/**
 * PAR / Token Request の入力から `clientAttestation`（ヘッダ生成関数）を own 限定で読む。
 * 関数でなければ `undefined`（鎖読みだと、指定していない呼び出しが汚染された関数で PoP を作る）。
 * `clientAssertion` と併用されていれば送信前に拒否する（Q17）。
 */
export function readClientAttestationHeaders(
  request: object,
  clientAssertion: string | undefined,
): ClientAttestationHeaderFactory | undefined {
  const factory = ownProperty<unknown>(request, 'clientAttestation');
  if (typeof factory !== 'function') {
    return undefined;
  }
  if (clientAssertion !== undefined) {
    throw failure('client_assertion_conflict');
  }
  return factory as ClientAttestationHeaderFactory;
}
