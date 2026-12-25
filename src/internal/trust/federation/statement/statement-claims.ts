/**
 * Entity Statement のクレーム構文検証（OpenID Federation 1.1 §3.2）。
 *
 * `statement.ts` の `parseEntityStatement` が使う（1 ファイル 300 行以下のため分割）。
 * 不正な形はすべて `TRUST_CHAIN_INVALID`（fail-closed）。
 *
 * Trust Mark の発行者を信頼するかの判定（§7.3）はここでは行わない。
 *
 * セキュリティ上の注意:
 * - 例外メッセージや `context` に JWT・URL・鍵などの入力データを含めない。
 */

import { decodeCompactJws } from '../../../credential/vc/jws.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import type { PublicKeyJwk } from '../../../identity/did.js';
import { isNonEmptyString } from '../../../prototype-safety/non-empty-string.js';
import { ownProperty } from '../../../prototype-safety/own-property.js';
import type { JsonWebKeySet } from '../federation-types.js';
import { isJsonObject } from '../metadata-policy/operators.js';

/**
 * Entity Statement の `jwks.keys` に許容する鍵数の上限。
 *
 * 自己署名 Entity Configuration の本文は攻撃者が自由に書ける。全鍵に同じ `kid` を付ければ全鍵に対して
 * ECDSA 検証を同期実行させられるため、鍵数に上限が無いと 1 MiB 未満の Statement 1 通で呼び出しスレッドを
 * 数十秒停止できる。実運用の Federation エンティティが公開する署名鍵は数本（ローテーション
 * 中でも 10 本未満）なので 32 で十分余裕がある。
 */
export const MAX_JWKS_KEYS = 32;

/** 値が文字列なら受理する JWK の共通パラメータ（RFC 7517 §4）。 */
const JWK_STRING_MEMBERS = ['use', 'alg', 'kid', 'x5u', 'x5t', 'x5t#S256'] as const;

/** Entity Configuration にだけ置けるクレーム（§3.1.2）。 */
const CONFIGURATION_ONLY_CLAIMS = [
  'authority_hints',
  'trust_anchor_hints',
  'trust_marks',
  'trust_mark_issuers',
  'trust_mark_owners',
] as const;

/**
 * Subordinate Statement にだけ置けるクレーム（§3.1.3）。`metadata_policy_crit` は種別を問わず
 * `assertNoCriticalExtensions` が拒否するため載せない。
 */
const SUBORDINATE_ONLY_CLAIMS = ['metadata_policy', 'constraints', 'source_endpoint'] as const;

function invalid(): never {
  throw new VericertsError(ErrorCodes.TRUST_CHAIN_INVALID);
}

/**
 * `https` スキームとホストを持ち、userinfo・fragment を持たない URL 文字列かを判定する。
 *
 * `URL` は空白の除去や `\` の `/` への読み替えで不正な文字列も受理するため、生の文字列も検査する。
 */
function isHttpsUri(value: unknown, allowQuery: boolean): value is string {
  if (
    typeof value !== 'string' ||
    /[\s\p{Cc}\\#]/u.test(value) ||
    !/^https:\/\/[^/?@]+(?:[/?]|$)/i.test(value) ||
    (!allowQuery && value.includes('?'))
  ) {
    return false;
  }
  try {
    new URL(value);
    return true;
  } catch {
    return false;
  }
}

/** Entity Identifier（§1.2: `https` URL。port と path は可、query と fragment は不可）かを判定する。 */
function isEntityIdentifier(value: unknown): value is string {
  return isHttpsUri(value, false);
}

/** 要素がすべて文字列の配列かを判定する。 */
function isStringArray(value: unknown): value is readonly string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

/** JWK 1 件の `kty`（必須）と共通パラメータの型を検証する（RFC 7517 §4）。 */
function assertJwk(key: unknown): void {
  if (!isJsonObject(key) || !isNonEmptyString(ownProperty<unknown>(key, 'kty'))) {
    invalid();
  }
  for (const member of JWK_STRING_MEMBERS) {
    const value = ownProperty<unknown>(key, member);
    if (value !== undefined && typeof value !== 'string') {
      invalid();
    }
  }
  const keyOps = ownProperty<unknown>(key, 'key_ops');
  if (keyOps !== undefined && !(isStringArray(keyOps) && new Set(keyOps).size === keyOps.length)) {
    invalid();
  }
  const x5c = ownProperty<unknown>(key, 'x5c');
  if (x5c !== undefined && !(isStringArray(x5c) && x5c.length > 0)) {
    invalid();
  }
}

/**
 * `jwks` クレームを JWK Set（RFC 7517 §5）として検証する。
 *
 * `kty` ごとの鍵パラメータ（RFC 7518）は検査しない。使えない鍵は署名検証で不成立になる。
 *
 * @param value payload の `jwks` 値（未検証）。
 * @returns 検証済み JsonWebKeySet。
 * @throws `keys` が非空配列でない / 要素が JWK でない / 鍵数が `MAX_JWKS_KEYS` 超の場合
 *   （TRUST_CHAIN_INVALID）。
 */
export function parseJwks(value: unknown): JsonWebKeySet {
  if (!isJsonObject(value)) {
    return invalid();
  }
  const keys = ownProperty<unknown>(value, 'keys');
  if (!Array.isArray(keys) || keys.length === 0 || keys.length > MAX_JWKS_KEYS) {
    return invalid();
  }
  keys.forEach(assertJwk);
  return { keys: keys as readonly PublicKeyJwk[] };
}

/** `authority_hints` / `trust_anchor_hints`: Entity Identifier の非空配列（§3.1.2）。 */
function assertEntityHints(value: unknown): void {
  if (!Array.isArray(value) || value.length === 0 || !value.every(isEntityIdentifier)) {
    invalid();
  }
}

/** `metadata`: Entity Type ごとの JSON object で、その直下の値は `null` 不可（§5）。 */
function assertMetadata(value: unknown): void {
  if (
    !isJsonObject(value) ||
    !Object.values(value).every(
      (parameters) =>
        isJsonObject(parameters) &&
        Object.values(parameters).every((parameter) => parameter !== null),
    )
  ) {
    invalid();
  }
}

/** Trust Mark JWT（署名は検証しない）の `trust_mark_type` を取り出す。署名の無い JWT は拒否する。 */
function trustMarkTypeOf(jwt: unknown): unknown {
  if (typeof jwt !== 'string') {
    return invalid();
  }
  try {
    const { header, payload } = decodeCompactJws(jwt);
    const alg = ownProperty<unknown>(header, 'alg');
    if (!isNonEmptyString(alg) || alg === 'none') {
      return invalid();
    }
    return ownProperty<unknown>(payload, 'trust_mark_type');
  } catch {
    // 形式不正の詳細は入力を含み得るため伝播させない。
    return invalid();
  }
}

/** `trust_marks`: 各要素の `trust_mark_type` が `trust_mark` JWT 内の値と一致すること（§3.1.2）。 */
function assertTrustMarks(value: unknown): void {
  if (!Array.isArray(value)) {
    invalid();
  }
  for (const mark of value) {
    if (!isJsonObject(mark)) {
      invalid();
    }
    const type = ownProperty<unknown>(mark, 'trust_mark_type');
    if (
      !isNonEmptyString(type) ||
      trustMarkTypeOf(ownProperty<unknown>(mark, 'trust_mark')) !== type
    ) {
      invalid();
    }
  }
}

/** Trust Mark 種別識別子をメンバ名に持つ object を検証する。 */
function assertByTrustMarkType(value: unknown, isMember: (member: unknown) => boolean): void {
  if (
    !isJsonObject(value) ||
    !Object.entries(value).every(([type, member]) => type !== '' && isMember(member))
  ) {
    invalid();
  }
}

/** `trust_mark_owners` の値: `sub`（Entity Identifier）と `jwks`（JWK Set）を持つ object。 */
function isTrustMarkOwner(value: unknown): boolean {
  if (!isJsonObject(value) || !isEntityIdentifier(ownProperty<unknown>(value, 'sub'))) {
    return false;
  }
  parseJwks(ownProperty<unknown>(value, 'jwks'));
  return true;
}

/**
 * `iss` と、Entity Statement の種別に依存する任意クレームを検証する（§3.2）。
 *
 * `metadata_policy` と `constraints` の中身の構文は、それぞれ `metadata_policy` の適用と
 * `parseConstraints` が検証する。
 *
 * @param payload デコード済み JWT payload。
 * @throws `iss` が Entity Identifier でない / 種別に許されないクレームがある / クレームの構文が不正な場合
 *   （TRUST_CHAIN_INVALID）。
 */
export function assertStatementClaims(payload: Record<string, unknown>): void {
  if (!isEntityIdentifier(payload.iss)) {
    invalid();
  }
  const forbidden =
    payload.iss === payload.sub ? SUBORDINATE_ONLY_CLAIMS : CONFIGURATION_ONLY_CLAIMS;
  if (forbidden.some((claim) => payload[claim] !== undefined)) {
    invalid();
  }
  if (payload.authority_hints !== undefined) {
    assertEntityHints(payload.authority_hints);
  }
  if (payload.trust_anchor_hints !== undefined) {
    assertEntityHints(payload.trust_anchor_hints);
  }
  if (payload.metadata !== undefined) {
    assertMetadata(payload.metadata);
  }
  if (payload.trust_marks !== undefined) {
    assertTrustMarks(payload.trust_marks);
  }
  if (payload.trust_mark_issuers !== undefined) {
    // 値は発行者の Entity Identifier 配列（空配列は「誰でも発行可」）。
    assertByTrustMarkType(
      payload.trust_mark_issuers,
      (issuers) => Array.isArray(issuers) && issuers.every(isEntityIdentifier),
    );
  }
  if (payload.trust_mark_owners !== undefined) {
    assertByTrustMarkType(payload.trust_mark_owners, isTrustMarkOwner);
  }
  // fetch endpoint の URL（§8.1）は query を持てる。
  if (payload.source_endpoint !== undefined && !isHttpsUri(payload.source_endpoint, true)) {
    invalid();
  }
}
