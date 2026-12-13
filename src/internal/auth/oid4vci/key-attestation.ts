/**
 * Key Attestation（OID4VCI 1.0 §D.1 / HAIP 1.0 §4.5.1）の供給口と、送信前の**構造検査**。
 *
 * **SDK は Key Attestation を生成しない。** 生成・署名は鍵保管コンポーネント / Wallet Provider の責務で、
 * 呼び出し側が {@link KeyAttestationProvider} を注入する（コンパクト JWT を返す）。SDK は返された JWT を
 * Credential Request の proof へ載せる前に、構造だけを検査する。**署名の検証はしない**（Issuer の責務。
 * Wallet Provider の鍵を SDK は持たない）。不合格は 1 バイトも送らず `8020`（`reason: key_attestation_invalid`）で拒否する。
 *
 * 検査する項目（いずれも JWT をデコードしただけの値で判定する）:
 * - ヘッダ `typ` が `key-attestation+jwt`、`alg` が `none` でない非空文字列で、Issuer が `proof_signing_alg_values_supported` を
 *   告知しているならその中にある。
 * - ヘッダ `x5c` がある（HAIP §4.5.1。OID4VCI Appendix D は `kid` / `trust_chain` も許すが HAIP は `x5c` を要求する）。
 *   末尾の証明書が自己署名でない（Trust Anchor を含めない。判定は `trust/x509/self-signed-sync.ts` の共通関数）。
 * - `iat` が数値、`attested_keys` が非空で**この proof の鍵の JWK を含む**（D.1: JWT proof は `attested_keys` の鍵で署名する。
 *   `attestation` proof type では Credential を束縛する Holder 鍵）。`exp` は `jwt` proof と併用するとき必須。
 * - Issuer が `c_nonce` を出しているなら、attestation の `nonce` が一致する。
 *
 * 例外の `context` は固定識別子のみ。JWT・証明書・鍵素材は載せない。
 */

import { base64urlnopad } from '@scure/base';
import { ErrorCodes, VericertsError } from '../../errors.js';
import type { PublicKeyJwk } from '../../identity/did.js';
import { isNonBlankString } from '../../prototype-safety/non-empty-string.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import { parseJsonWithoutPrototype } from '../../prototype-safety/parse-json.js';
import { parseCertificate } from '../../trust/etsi-tsl/x509.js';
import { sameEcKey } from '../../trust/x509/issuance-x5c.js';
import { isSelfSignedCertificateSync } from '../../trust/x509/self-signed-sync.js';
import { extractX5cChain } from '../../trust/x509/x5c-chain.js';

/** Key Attestation JWT の `typ`（OID4VCI 1.0 §D.1）。 */
export const KEY_ATTESTATION_TYP = 'key-attestation+jwt';

/** Key Attestation JWT 1 本の長さの上限（x5c を含めても十分な範囲。攻撃者でなく呼び出し側の供給物だが、巨大値を署名入力・送信へ回さない）。 */
const MAX_KEY_ATTESTATION_LENGTH = 64 * 1024;

/**
 * `KeyAttestationProvider` へ渡す文脈。**利用者固有の値（Holder DID・WUA・ペルソナ ID など）は載せない**
 * （HAIP 1.0 §11.1。Key Attestation は Issuer ごとに別々に取得でき、利用者を横断して紐付けられてはならない）。
 */
export interface KeyAttestationContext {
  /** Credential Issuer Identifier（Credential Request の送り先 Issuer）。 */
  readonly audience: string;
  /** Issuer が払い出した `c_nonce`。Issuer が nonce を要求しないなら `undefined`。attestation の `nonce` に載せる。 */
  readonly nonce: string | undefined;
  /** attestation の `attested_keys` に載せる公開鍵（この Credential を束縛する Holder 鍵）。 */
  readonly attestedKeys: readonly PublicKeyJwk[];
}

/**
 * Key Attestation（コンパクト JWT）を返す関数。呼び出しごとに Issuer 向けに取得する（SDK はキャッシュしない）。
 *
 * @experimental 挙動・シグネチャが変わることがある（v1.0 で `@stable` 昇格予定）。
 */
export type KeyAttestationProvider = (ctx: KeyAttestationContext) => string | Promise<string>;

/** 検査の期待値。 */
export interface KeyAttestationExpectation {
  /** Issuer の `proof_signing_alg_values_supported`（告知が無ければ `undefined`）。 */
  readonly algs: readonly string[] | undefined;
  /** この proof の鍵（`attested_keys` に含まれていなければならない）。 */
  readonly attestedKey: PublicKeyJwk;
  /** Issuer の `c_nonce`（出していなければ `undefined`）。 */
  readonly nonce: string | undefined;
  /** `exp` を必須にするか（`jwt` proof と併用するとき `true`）。 */
  readonly requireExp: boolean;
}

function invalid(): VericertsError {
  return new VericertsError(ErrorCodes.CREDENTIAL_REQUEST_FAILED, {
    context: { reason: 'key_attestation_invalid' },
  });
}

/** コンパクト JWT のセグメントを JSON オブジェクトへ読む（配列・非オブジェクトは不正）。 */
function readSegment(segment: string): object {
  let parsed: unknown;
  try {
    parsed = parseJsonWithoutPrototype(new TextDecoder().decode(base64urlnopad.decode(segment)));
  } catch {
    throw invalid();
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw invalid();
  }
  return parsed;
}

/** `x5c` の末尾（Trust Anchor 側）の証明書が自己署名でないこと。 */
function assertLastCertificateNotSelfSigned(header: object): void {
  const chain = extractX5cChain(header);
  if (chain === undefined) {
    throw invalid();
  }
  const last = chain.intermediatesDer.at(-1) ?? chain.leafDer;
  let selfSigned: boolean;
  try {
    parseCertificate(last);
    selfSigned = isSelfSignedCertificateSync(last);
  } catch {
    throw invalid();
  }
  if (selfSigned) {
    throw invalid();
  }
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value);
}

/**
 * Key Attestation JWT の構造を検査する（署名は検証しない）。
 *
 * @param jwt {@link KeyAttestationProvider} が返したコンパクト JWT。
 * @param expected 検査の期待値。
 * @throws 構造不正の場合（VericertsError、code `8020`、`context.reason: "key_attestation_invalid"`）。
 */
export function assertKeyAttestationStructure(
  jwt: unknown,
  expected: KeyAttestationExpectation,
): void {
  if (!isNonBlankString(jwt) || jwt.length > MAX_KEY_ATTESTATION_LENGTH) {
    throw invalid();
  }
  const segments = jwt.split('.');
  if (segments.length !== 3 || segments.some((segment) => segment.length === 0)) {
    throw invalid();
  }
  const header = readSegment(segments[0] as string);
  const payload = readSegment(segments[1] as string);

  const alg = ownProperty<unknown>(header, 'alg');
  if (
    ownProperty<unknown>(header, 'typ') !== KEY_ATTESTATION_TYP ||
    !isNonBlankString(alg) ||
    alg === 'none' ||
    (expected.algs !== undefined && !expected.algs.includes(alg))
  ) {
    throw invalid();
  }
  assertLastCertificateNotSelfSigned(header);

  const exp = ownProperty<unknown>(payload, 'exp');
  const attestedKeys = ownProperty<unknown>(payload, 'attested_keys');
  if (
    !isFiniteNumber(ownProperty<unknown>(payload, 'iat')) ||
    (exp === undefined ? expected.requireExp : !isFiniteNumber(exp)) ||
    !Array.isArray(attestedKeys) ||
    attestedKeys.length === 0 ||
    !attestedKeys.some(
      (key) =>
        typeof key === 'object' &&
        key !== null &&
        sameEcKey(key as PublicKeyJwk, expected.attestedKey),
    )
  ) {
    throw invalid();
  }
  // Issuer が `c_nonce` を出しているなら attestation の `nonce` は一致しなければならない（鮮度。D.1）。
  if (expected.nonce !== undefined && ownProperty<unknown>(payload, 'nonce') !== expected.nonce) {
    throw invalid();
  }
}
