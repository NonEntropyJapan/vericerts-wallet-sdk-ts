/**
 * DCQL（Digital Credentials Query Language）クエリのパース・構造検証。
 *
 * OpenID for Verifiable Presentations 1.0（Draft 24+）準拠。
 *
 * **評価（`dcql.ts`）と分けてある理由。** 「RP が送ってきた JSON を型のある構造体にする」ことと
 * 「その構造体を保持クレデンシャルに突き合わせる」ことは失敗の意味が違う（前者は `8030` で
 * 拒否、後者は「マッチしない」）。1 ファイル 300 行の上限に収めるための分割でもある。
 * 型定義は `dcql.ts` が持ち、本モジュールは**型としてのみ**参照する（実行時の import は
 * 一方向 — `dcql.ts` が本モジュールを読む — に保つ）。
 *
 * セキュリティ上の注意:
 * - 例外メッセージ・`context` にクレーム値や VC 本文を含めない。
 */

import { base64urlnopad } from '@scure/base';
import { ErrorCodes, VericertsError } from '../../errors.js';
import { isNonEmptyString } from '../../prototype-safety/non-empty-string.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import type {
  DcqlClaim,
  DcqlClaimPathElement,
  DcqlClaimSet,
  DcqlCredential,
  DcqlMeta,
  DcqlQuery,
  DcqlTrustedAuthority,
} from './dcql.js';
import {
  MAX_DCQL_AKI_VALUE_LENGTH,
  MAX_DCQL_ARRAY_LENGTH,
  MAX_DCQL_CLAIM_SET_LENGTH,
  MAX_DCQL_CLAIM_SETS,
  MAX_DCQL_CLAIMS_PER_CREDENTIAL,
  MAX_DCQL_CREDENTIALS,
  MAX_DCQL_PATH_LENGTH,
  MAX_DCQL_TRUSTED_AUTHORITIES,
  rejectOversized,
} from './limits.js';

/** `parseDcqlQuery` が 8030 に倒す理由（Wallet が評価できない DCQL 条件）。 */
const UNSUPPORTED_DCQL_MEMBER = { reason: 'unsupported_dcql_member' } as const;

/** クエリのトップレベルで Wallet が評価できない（黙って捨てると要求が緩む）メンバ。 */
const UNSUPPORTED_QUERY_MEMBERS = ['credential_sets'] as const;

/** `claims[].id` の不正（非空文字列でない・重複・`claim_sets` を使うのに無い・`claim_sets` が `claims` に無い id を参照）。 */
const INVALID_CLAIM_ID = { reason: 'invalid_claim_id' } as const;

/** `claim_sets` の形式不正（配列でない・空・選択肢が空配列・`claims` が無い など）。 */
const INVALID_CLAIM_SETS = { reason: 'invalid_claim_sets' } as const;

/** `claims[].path` の不正（空・文字列 / 非負整数 / null 以外の要素）。 */
const INVALID_CLAIM_PATH = { reason: 'invalid_claim_path' } as const;

/** `reason` つきの 8030（`context` に値・本文を載せない）。 */
function parseFailed(context: { readonly reason: string }): VericertsError {
  return new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED, { context });
}

/** `trusted_authorities` の形式不正（配列でない・空・`type` / `values` 不正など）を 8030 に倒す理由。 */
const INVALID_TRUSTED_AUTHORITIES = { reason: 'invalid_trusted_authorities' } as const;

/** `trusted_authorities` で Wallet が評価できる type（HAIP が要求する唯一の type）。 */
const TRUSTED_AUTHORITY_TYPE_AKI = 'aki';

/** base64url（パディングなし）の文字集合。 */
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

/** 評価対応済みの `meta` メンバ。これ以外（`doctype_values` 等）は制約として評価できない。 */
const SUPPORTED_META_MEMBERS: ReadonlySet<string> = new Set(['vct_values', 'type_values']);

/**
 * `multiple` を検証する。
 *
 * `multiple: false` は DCQL の既定値と同じで「1 件だけ返す」という意味しか持たず、要求を緩めない。
 * 受理して無視する。`true`（複数提示の要求）は評価できないので拒否する。boolean 以外も、意味を
 * 決められない以上は拒否する（fail-closed）。
 */
function rejectUnsupportedMultiple(raw: object): void {
  const multiple = ownProperty<unknown>(raw, 'multiple');
  if (multiple !== undefined && multiple !== false) {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED, {
      context: UNSUPPORTED_DCQL_MEMBER,
    });
  }
}

/** `type_values`（文字列配列の非空配列）か。内側の配列も非空で、要素はすべて文字列であること。 */
function isTypeValues(value: unknown): value is readonly (readonly string[])[] {
  return (
    Array.isArray(value) &&
    value.length > 0 &&
    value.every((inner) => isStringArray(inner) && inner.length > 0)
  );
}

/**
 * `meta` が評価未対応の制約メンバ（`type_values` / `doctype_value(s)` 等）を持つか。
 *
 * 黙って捨てると Verifier が絞り込んだつもりの要求に無関係な VC が通る（fail-open）ため、パースでは
 * 8030、評価（`dcql.ts`）では「マッチしない」に倒す。own の列挙可能キーだけを見る。
 */
export function hasUnsupportedMetaMember(meta: object): boolean {
  return Object.keys(meta).some((key) => !SUPPORTED_META_MEMBERS.has(key));
}

/** `raw` が評価未対応メンバのいずれかを own に持つなら 8030（`unsupported_dcql_member`）。 */
function rejectUnsupportedMembers(raw: object, members: readonly string[]): void {
  if (members.some((member) => Object.hasOwn(raw, member))) {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED, {
      context: UNSUPPORTED_DCQL_MEMBER,
    });
  }
}

/**
 * `claim_sets`（`claims[].id` の配列の非空配列）をパースし、各 `id` が `claims` に存在することを確かめる。
 *
 * `claim_sets` を使うときは `claims` の全要素が `id` を持つこと（無い要素は参照できない）。選択肢の件数・
 * 各選択肢の長さは評価の前に上限で縛る（組み合わせは展開しないが、入力サイズに比例させない）。
 */
function parseClaimSets(
  rawClaimSets: unknown,
  claims: readonly DcqlClaim[] | undefined,
): readonly DcqlClaimSet[] {
  // `claims` が無いのに `claim_sets` がある要件は、参照先が無いので拒否する。
  if (claims === undefined) {
    throw parseFailed(INVALID_CLAIM_SETS);
  }
  rejectOversized(rawClaimSets, MAX_DCQL_CLAIM_SETS);
  // 穴あき配列の穴を `undefined` として読み、各要素の検査で拒否する（`map` / `every` は穴を飛ばす）。
  const sets = Array.isArray(rawClaimSets) ? Array.from(rawClaimSets as unknown[]) : [];
  if (sets.length === 0) {
    throw parseFailed(INVALID_CLAIM_SETS);
  }
  const claimIds = new Set<string>();
  for (const claim of claims) {
    // `claim_sets` を使うのに `id` を持たないクレームは参照できない。パース済みの `claim` は
    // `Object.prototype` を継承するので、`id` も own 限定で読む（汚染された継承値を `id` にしない）。
    const id = ownProperty<string>(claim, 'id');
    if (id === undefined) {
      throw parseFailed(INVALID_CLAIM_ID);
    }
    claimIds.add(id);
  }
  return sets.map((set) => {
    rejectOversized(set, MAX_DCQL_CLAIM_SET_LENGTH);
    const ids = Array.isArray(set) ? Array.from(set as unknown[]) : [];
    if (ids.length === 0 || !ids.every(isNonEmptyString)) {
      throw parseFailed(INVALID_CLAIM_SETS);
    }
    if (!ids.every((id) => claimIds.has(id))) {
      throw parseFailed(INVALID_CLAIM_ID);
    }
    return ids;
  });
}

/** 文字列配列か（空要素なし）。 */
function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((v) => typeof v === 'string');
}

/**
 * Claims Path Pointer（OID4VP §7）か。非空で、各要素は文字列・非負整数・`null` のいずれか。
 *
 * 添字で読み、穴（own でない添字）は不正とする（`every` は穴を飛ばすので使わない）。
 */
function isClaimPath(value: unknown): value is readonly DcqlClaimPathElement[] {
  if (!Array.isArray(value) || value.length === 0) {
    return false;
  }
  for (let index = 0; index < value.length; index += 1) {
    if (!Object.hasOwn(value, index)) {
      return false;
    }
    const element: unknown = value[index];
    if (
      element !== null &&
      typeof element !== 'string' &&
      !(typeof element === 'number' && Number.isSafeInteger(element) && element >= 0)
    ) {
      return false;
    }
  }
  return true;
}

/**
 * 単一 DCQL クレーム条件をパース・検証する。
 *
 * `id` / `path` / `values` は own 限定・1 回読みで読む（`parseDcqlQuery` の JSDoc 参照）。
 */
function parseClaim(raw: unknown): DcqlClaim {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
  }
  const id = ownProperty<unknown>(raw, 'id');
  if (id !== undefined && !isNonEmptyString(id)) {
    throw parseFailed(INVALID_CLAIM_ID);
  }
  const path = ownProperty<unknown>(raw, 'path');
  rejectOversized(path, MAX_DCQL_PATH_LENGTH);
  if (!isClaimPath(path)) {
    throw parseFailed(INVALID_CLAIM_PATH);
  }
  const values = ownProperty<unknown>(raw, 'values');
  rejectOversized(values, MAX_DCQL_ARRAY_LENGTH);
  if (values !== undefined && !Array.isArray(values)) {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
  }
  const claim: DcqlClaim = {
    ...(id !== undefined ? { id } : {}),
    path,
    ...(values !== undefined ? { values: values as readonly unknown[] } : {}),
  };
  return claim;
}

/** `trusted_authorities` の形式不正（8030、`reason: 'invalid_trusted_authorities'`）。値・要素は載せない。 */
function invalidTrustedAuthorities(): VericertsError {
  return new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED, {
    context: INVALID_TRUSTED_AUTHORITIES,
  });
}

/**
 * `aki` の値（base64url・パディングなし。デコード結果が 1 バイト以上）か。
 *
 * 文字集合と長さを先に見てからデコードする（巨大な文字列をデコードさせない）。`@scure/base` は
 * 末尾ビットが 0 でない非正準な表現を拒否するので、同じバイト列を表す別表記は通らず、評価側の
 * 文字列の完全一致と整合する。
 */
function isAkiValue(value: unknown): value is string {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > MAX_DCQL_AKI_VALUE_LENGTH ||
    !BASE64URL_PATTERN.test(value)
  ) {
    return false;
  }
  try {
    return base64urlnopad.decode(value).length > 0;
  } catch {
    return false;
  }
}

/**
 * `trusted_authorities` の 1 要素をパース・検証する。
 *
 * `type` / `values` は own 限定・1 回読みで読む。`aki` 以外の type（`etsi_tl` / `openid_federation` 等）は、
 * 評価できない条件を黙って捨てると要求が緩むため、その要素だけを不一致として扱うことはせず要求全体を
 * `unsupported_dcql_member` で拒否する。
 */
function parseTrustedAuthority(raw: unknown): DcqlTrustedAuthority {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw invalidTrustedAuthorities();
  }
  const type = ownProperty<unknown>(raw, 'type');
  if (typeof type !== 'string') {
    throw invalidTrustedAuthorities();
  }
  if (type !== TRUSTED_AUTHORITY_TYPE_AKI) {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED, {
      context: UNSUPPORTED_DCQL_MEMBER,
    });
  }
  const values = ownProperty<unknown>(raw, 'values');
  rejectOversized(values, MAX_DCQL_TRUSTED_AUTHORITIES);
  // `Array.from` は穴あき配列の穴を `undefined` として読む（`every` は穴を飛ばすので、穴が検査をすり抜ける）。
  const list = Array.isArray(values) ? Array.from(values as unknown[]) : [];
  if (list.length === 0 || !list.every(isAkiValue)) {
    throw invalidTrustedAuthorities();
  }
  return { type: TRUSTED_AUTHORITY_TYPE_AKI, values: list };
}

/**
 * 単一 DCQL クレデンシャル要件をパース・検証する。
 *
 * `id` / `format` / `meta` / `meta.vct_values` / `claims` / `claim_sets` / `trusted_authorities` は own 限定・1 回読みで読む
 * （`parseDcqlQuery` の JSDoc 参照）。
 */
function parseCredential(raw: unknown): DcqlCredential {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
  }
  rejectUnsupportedMultiple(raw);
  const id = ownProperty<unknown>(raw, 'id');
  const format = ownProperty<unknown>(raw, 'format');
  if (!isNonEmptyString(id) || !isNonEmptyString(format)) {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
  }

  let meta: DcqlMeta | undefined;
  const rawMeta = ownProperty<unknown>(raw, 'meta');
  if (rawMeta !== undefined) {
    if (typeof rawMeta !== 'object' || rawMeta === null || Array.isArray(rawMeta)) {
      throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
    }
    if (hasUnsupportedMetaMember(rawMeta)) {
      throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED, {
        context: UNSUPPORTED_DCQL_MEMBER,
      });
    }
    const vctValues = ownProperty<unknown>(rawMeta, 'vct_values');
    // `vct_values` は非空配列必須（DCQL）。空配列は「制約なし」ではなく不正として拒否する。
    rejectOversized(vctValues, MAX_DCQL_ARRAY_LENGTH);
    if (vctValues !== undefined && (!isStringArray(vctValues) || vctValues.length === 0)) {
      throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
    }
    // `type_values` も同じ扱い（OID4VP 1.0 の jwt_vc_json / jwt_vc_json-ld で必須のメタ）。
    // 外側・内側とも非空を要求する（空は「制約なし」ではなく不正）。
    const typeValues = ownProperty<unknown>(rawMeta, 'type_values');
    rejectOversized(typeValues, MAX_DCQL_ARRAY_LENGTH);
    if (typeValues !== undefined) {
      if (!isTypeValues(typeValues)) {
        throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
      }
      for (const inner of typeValues) {
        rejectOversized(inner, MAX_DCQL_ARRAY_LENGTH);
      }
    }
    meta = {
      ...(vctValues !== undefined ? { vct_values: vctValues as readonly string[] } : {}),
      ...(typeValues !== undefined
        ? { type_values: typeValues as readonly (readonly string[])[] }
        : {}),
    };
  }

  let claims: readonly DcqlClaim[] | undefined;
  const rawClaims = ownProperty<unknown>(raw, 'claims');
  if (rawClaims !== undefined) {
    if (!Array.isArray(rawClaims)) {
      throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
    }
    rejectOversized(rawClaims, MAX_DCQL_CLAIMS_PER_CREDENTIAL);
    claims = Array.from(rawClaims as unknown[], (claim) => parseClaim(claim));
    // `claims[].id` の重複は `claim_sets` の参照を曖昧にするので拒否する。
    const claimIds = new Set<string>();
    for (const claim of claims) {
      const claimId = ownProperty<string>(claim, 'id');
      if (claimId !== undefined) {
        if (claimIds.has(claimId)) {
          throw parseFailed(INVALID_CLAIM_ID);
        }
        claimIds.add(claimId);
      }
    }
  }

  let claimSets: readonly DcqlClaimSet[] | undefined;
  const rawClaimSets = ownProperty<unknown>(raw, 'claim_sets');
  if (rawClaimSets !== undefined) {
    claimSets = parseClaimSets(rawClaimSets, claims);
  }

  let trustedAuthorities: readonly DcqlTrustedAuthority[] | undefined;
  const rawTrustedAuthorities = ownProperty<unknown>(raw, 'trusted_authorities');
  if (rawTrustedAuthorities !== undefined) {
    rejectOversized(rawTrustedAuthorities, MAX_DCQL_TRUSTED_AUTHORITIES);
    if (!Array.isArray(rawTrustedAuthorities) || rawTrustedAuthorities.length === 0) {
      throw invalidTrustedAuthorities();
    }
    trustedAuthorities = Array.from(rawTrustedAuthorities, (entry) => parseTrustedAuthority(entry));
  }

  const credential: DcqlCredential = {
    id,
    format,
    ...(meta !== undefined ? { meta } : {}),
    ...(claims !== undefined ? { claims } : {}),
    ...(claimSets !== undefined ? { claim_sets: claimSets } : {}),
    ...(trustedAuthorities !== undefined ? { trusted_authorities: trustedAuthorities } : {}),
  };
  return credential;
}

/**
 * DCQL クエリ（JSON object）をパース・構造検証する。
 *
 * この関数自体が**公開 SDK API**（`src/exports/auth.ts` からエクスポート）であり、SDK 内部の
 * 呼び出し元（`request.ts` の `decodeJsonParam` / `parseJarRequest`）のように `raw` が
 * `parseJsonWithoutPrototype` 由来の null プロトタイプであるとは限らない。利用者が通常の
 * `JSON.parse` の戻り値や手組みのオブジェクトリテラル（`Object.prototype` を継承）をそのまま
 * 渡し得るため、`raw` およびネストした `credentials[i]` / `credentials[i].meta` /
 * `credentials[i].claims[j]` の各メンバは own 限定・1 回読みで読む（`own-property.ts` の規約）。
 * 鎖読みのままだと、例えば `format` を持たないクレデンシャル要件でも
 * `Object.prototype.format` の汚染値が「指定された」ものとして扱われ、`8030` で拒否すべき
 * 不正なクエリ構造がパースを通過し得る。
 *
 * @param raw url-decode 済みの DCQL JSON object。
 * @returns 構造検証済み `DcqlQuery`。
 * 評価できない条件（クエリの `credential_sets`、要件の `multiple`、`trusted_authorities` の
 * `aki` 以外の type、`meta` の `vct_values` 以外のメンバ、空の `vct_values`）は黙って捨てずに fail-closed で
 * 拒否する（`context.reason: 'unsupported_dcql_member'`）。
 *
 * @throws `credentials` 欠落・型不正・必須フィールド欠落・評価未対応の条件があるとき（VericertsError、code `8030`）。
 */
export function parseDcqlQuery(raw: Record<string, unknown>): DcqlQuery {
  rejectUnsupportedMembers(raw, UNSUPPORTED_QUERY_MEMBERS);
  const rawCredentials = ownProperty<unknown>(raw, 'credentials');
  rejectOversized(rawCredentials, MAX_DCQL_CREDENTIALS);
  if (!Array.isArray(rawCredentials) || rawCredentials.length === 0) {
    throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
  }
  const credentials = rawCredentials.map(parseCredential);

  // 要件 id の重複は曖昧なマッチ結果を生むため拒否する。
  const ids = new Set<string>();
  for (const credential of credentials) {
    if (ids.has(credential.id)) {
      throw new VericertsError(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED, {
        context: { reason: 'duplicate_credential_id' },
      });
    }
    ids.add(credential.id);
  }
  return { credentials };
}
