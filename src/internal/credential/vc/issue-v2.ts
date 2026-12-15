/**
 * VC 2.0 の VC-JWT（VC-JOSE-COSE `vc+jwt`）として W3C VC を発行する。
 *
 * `issueCredential`（`issue.ts`）が出す `vc` claim 形（JWT-VC 1.1 系。`typ: JWT`、日付は
 * `issuanceDate` / `expirationDate`）とは別の出力で、こちらは次の形だけを出す。
 *
 * - header は `typ: vc+jwt`。
 * - `vc` claim で包まず、payload 自体が VC 本体になる。本体のメンバ（`credentialStatus` /
 *   `credentialSchema` / `evidence` / `termsOfUse` / `refreshService` など）はそのまま載る。
 * - 日付は `validFrom`（必須）/ `validUntil`（任意）。
 * - envelope（`iss` / `sub` / `jti` / `nbf` / `exp`）は本体と同じ値で、`iat` は発行時刻。
 *
 * 署名・Art.9 ガード・`kid` の扱いは `issue.ts` と共通（signing-input の組み立ては
 * `signingInputFromPayload` を共有する）。生成物は `verifyCredential` が flat 形として検証できる。
 *
 * セキュリティ上の注意:
 * - 例外メッセージや `context` に privateKey・VC 本文を含めない。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { isEpochSeconds } from '../../primitives/option-guard.js';
import { deepSnapshot } from '../../prototype-safety/deep-snapshot.js';
import { defineDataProperty } from '../../prototype-safety/define-data-property.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import { assertVerifiableCredentialV2Members } from '../presentation/vc-assert.js';
import { assembleCompactJws } from './compact-jws.js';
import { headerSourceWithDidKeyKid } from './did-key-kid.js';
import { type IssueCredentialOptions, signingInputFromPayload } from './issue.js';
import type { CredentialSignerAlg } from './jws.js';
import { isoToNumericDate } from './numeric-date.js';
import { type AnyCredentialSigner, buildJwsHeader, type CredentialSigner } from './signer.js';
import type { VerifiableCredentialV2 } from './vc.js';

/** 2.0 の形で発行するときに `opts` へ付けるフラグ（`Wallet.issueCredential` で形を選ぶ）。 */
export interface IssueCredentialV2Options extends IssueCredentialOptions {
  /** `true` で VCDM 2.0 の VC-JWT（`typ: vc+jwt`、`vc` で包まない、`validFrom` / `validUntil`）で発行する。 */
  readonly vcdm2: true;
}

/** 1.1 の日付名と `vc` 包み。2.0 の形では持てない（持っていたら署名せず 3002）。 */
const FORBIDDEN_MEMBERS = ['issuanceDate', 'expirationDate', 'vc'] as const;

/**
 * 発行側が値を決める envelope 名。本体が同名のメンバを持つときは、値が envelope と一致していなければ
 * 署名せず 3002（一致していれば本体のメンバは envelope と同じ 1 つにまとまる）。
 */
const ENVELOPE_MEMBERS = ['iss', 'sub', 'jti', 'nbf', 'exp', 'iat'] as const;

/** 本体のメンバのうち、固定の並びで先に payload へ置くもの（`envelope` 名とは別に extras から除く）。 */
const PLACED_MEMBERS: ReadonlySet<string> = new Set([
  '@context',
  'type',
  'issuer',
  'validFrom',
  'validUntil',
  'credentialSubject',
  'id',
]);

/**
 * VC 本体を VC-JWT の payload へ写し、signing-input を組み立てる（同期版 / 非同期版で共有）。
 *
 * 本体は**一度だけ**読んでスナップショット（own かつ列挙可能。入れ子も含めアクセサの評価は 1 回）に写し、
 * 検査・envelope の計算・payload への転記はすべてそのスナップショットに対して行う。
 * これにより、検査した値と署名される値がずれない。プロトタイプ鎖は辿らない（汚染値は載らない）。
 *
 * payload の並びは、`@context` / `type` / `issuer` / `validFrom` / `credentialSubject`、`validUntil`
 * と `exp`、`id` と `jti`、その他のメンバの順（`signBitstringStatusListCredential` の出力を変えないため）。
 *
 * @throws 構造不正・日付不正・`issuanceDate` / `expirationDate` / `vc` の存在・envelope 名の食い違い・
 *   `iat` 不正（code `3002`）、Art.9 特別カテゴリ属性を含む（code `10607`）。
 */
function buildV2SigningInput(
  vc: VerifiableCredentialV2,
  signer: AnyCredentialSigner<CredentialSignerAlg>,
  opts: IssueCredentialOptions,
): string {
  if (typeof vc !== 'object' || vc === null || Array.isArray(vc)) {
    throw new VericertsError(ErrorCodes.VC_SCHEMA_INVALID);
  }
  const body = deepSnapshot({ ...vc }) as Record<string, unknown>;
  const { issuer, credentialSubject, validFrom, validUntil } =
    assertVerifiableCredentialV2Members(body);
  const iat = ownProperty<number>(opts, 'nowSeconds') ?? Math.floor(Date.now() / 1000);
  const id = ownProperty<unknown>(body, 'id');
  if (
    !isEpochSeconds(iat) ||
    (id !== undefined && typeof id !== 'string') ||
    FORBIDDEN_MEMBERS.some((name) => ownProperty<unknown>(body, name) !== undefined)
  ) {
    throw new VericertsError(ErrorCodes.VC_SCHEMA_INVALID);
  }
  const subjectId = ownProperty<unknown>(credentialSubject, 'id');
  const expected: Record<(typeof ENVELOPE_MEMBERS)[number], unknown> = {
    iss: issuer,
    sub: typeof subjectId === 'string' ? subjectId : undefined,
    jti: id,
    nbf: isoToNumericDate(validFrom),
    exp: validUntil === undefined ? undefined : isoToNumericDate(validUntil),
    iat,
  };
  for (const name of ENVELOPE_MEMBERS) {
    const given = ownProperty<unknown>(body, name);
    if (given !== undefined && given !== expected[name]) {
      throw new VericertsError(ErrorCodes.VC_SCHEMA_INVALID);
    }
  }
  // `kid` は signer の明示指定を優先し、無ければ発行者が署名鍵自身の `did:key` のときだけ自動で載せる。
  const header = buildJwsHeader(headerSourceWithDidKeyKid(issuer, signer), 'vc+jwt');
  const payload: Record<string, unknown> = {
    iss: issuer,
    nbf: expected.nbf,
    iat,
    '@context': ownProperty<unknown>(body, '@context'),
    type: ownProperty<unknown>(body, 'type'),
    issuer,
    validFrom,
    credentialSubject,
  };
  if (typeof subjectId === 'string') {
    payload.sub = subjectId;
  }
  if (validUntil !== undefined) {
    payload.validUntil = validUntil;
    payload.exp = expected.exp;
  }
  if (id !== undefined) {
    payload.id = id;
    payload.jti = id;
  }
  // 残りのメンバはそのまま載せる。`__proto__` という own キーでも setter を踏まないよう defineProperty で写す。
  const envelope: ReadonlySet<string> = new Set(ENVELOPE_MEMBERS);
  for (const key of Object.keys(body)) {
    const value = ownProperty<unknown>(body, key);
    if (!PLACED_MEMBERS.has(key) && !envelope.has(key) && value !== undefined) {
      defineDataProperty(payload, key, value);
    }
  }
  return signingInputFromPayload(header, payload);
}

/**
 * VC を VC 2.0 の VC-JWT（`typ: vc+jwt`、コンパクト JWS）として発行する。
 *
 * @param vc 発行する VC 本体（VCDM 2.0。`validFrom` 必須・`validUntil` 任意。`@context` の先頭は v2）。
 * @param signer JWT-VC 署名鍵（`alg` / `kid` を header に反映する）。
 * @param opts `iat` の基準時刻（省略時は現在時刻）。
 * @returns コンパクト JWT-VC 文字列（`header.payload.signature`）。
 * @throws 本体が VCDM 2.0 の形でない（`@context` 先頭が v2 でない・必須欄の欠落や型不正・
 *   `issuanceDate` / `expirationDate` / `vc` メンバがある・本体の envelope 名が発行側の値と食い違う）場合、
 *   日付が解釈不能な場合（VericertsError、code `3002`）、Art.9 特別カテゴリ属性を含む場合（code `10607`）、
 *   signer による署名演算が失敗した場合（code `1020`）。いずれも署名より前に判定する（`1020` を除く）。
 */
export function issueCredentialV2(
  vc: VerifiableCredentialV2,
  signer: CredentialSigner<CredentialSignerAlg>,
  opts: IssueCredentialOptions = {},
): string {
  const signingInput = buildV2SigningInput(vc, signer, opts);
  const signature = signer.sign(new TextEncoder().encode(signingInput));
  return assembleCompactJws(signingInput, signature);
}

/**
 * VC を VC 2.0 の VC-JWT として発行する（非同期署名対応版。KMS / HSM 向け）。
 *
 * payload・header の組み立ては {@link issueCredentialV2} と同一で、署名だけを `await` する。
 * 同じ `opts.nowSeconds` を渡した場合の出力は同期版とバイト単位で一致する。
 *
 * @param vc 発行する VC 本体。
 * @param signer JWT-VC 署名鍵（同期 / 非同期のどちらも可）。
 * @param opts `iat` の基準時刻（省略時は現在時刻）。
 * @returns コンパクト JWT-VC 文字列の Promise。
 * @throws {@link issueCredentialV2} と同じ。
 */
export async function issueCredentialV2Async(
  vc: VerifiableCredentialV2,
  signer: AnyCredentialSigner<CredentialSignerAlg>,
  opts: IssueCredentialOptions = {},
): Promise<string> {
  const signingInput = buildV2SigningInput(vc, signer, opts);
  const signature = await signer.sign(new TextEncoder().encode(signingInput));
  return assembleCompactJws(signingInput, signature);
}
