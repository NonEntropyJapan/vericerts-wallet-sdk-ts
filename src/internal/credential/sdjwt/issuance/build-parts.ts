/**
 * SD-JWT VC の署名前の組み立て（Disclosure・payload・JWS ヘッダ → signing-input）。
 *
 * `sdjwt.ts` の `createSdJwt`（同期）/ `createSdJwtAsync`（非同期）が共有する。署名の await 有無だけが
 * 異なり、ここまでの処理は完全に同一。`sdjwt.ts` が 300 行を超えていたため、`x5c` の出力（HAIP 1.0 §6.1.1）を
 * 足すのに合わせて分離した。公開面は変えない（`createSdJwt` / `CreateSdJwtOptions` は `sdjwt.ts`）。
 *
 * セキュリティ上の注意:
 * - 例外メッセージや `context` に salt・開示値・JWT・証明書を含めない。
 */

import { base64urlText } from '../../../base64url.js';
import { ErrorCodes } from '../../../errors.js';
import { assertEpochSeconds } from '../../../primitives/option-guard.js';
import { defineDataProperty } from '../../../prototype-safety/define-data-property.js';
import { ownProperty } from '../../../prototype-safety/own-property.js';
import { prepareIssuanceX5c } from '../../../trust/x509/issuance-x5c.js';
import { type AnyCredentialSigner, buildJwsHeader } from '../../vc/signer.js';
import { type Disclosure, encodeDisclosure } from '../disclosure.js';
import { assertNoSpecialCategoryInSdJwtIssuance } from '../gdpr-guard.js';
import { NON_DISCLOSABLE_CLAIMS } from '../non-disclosable-claims.js';
import type { ConfirmationClaim, CreateSdJwtOptions, StatusReference } from '../sdjwt.js';
import { resolveIssuanceTyp, type SdJwtVcTyp } from '../typ.js';

/** ハッシュアルゴリズム識別子（`_sd_alg`）。本 SDK は SHA-256 固定。 */
export const SD_ALG = 'sha-256';

/** SD-JWT 発行の中間成果物（署名前）。同期版 / 非同期版で共有する。 */
export interface SdJwtIssuanceParts {
  /** Issuer-signed JWT の signing-input（`base64url(header).base64url(payload)`）。 */
  readonly signingInput: string;
  /** `~` 連結済みの Disclosure 群（開示クレームが無ければ空文字列）。 */
  readonly disclosureParts: string;
}

/**
 * Disclosure と payload を組み立て、Issuer-signed JWT の signing-input を作る（署名前まで）。
 *
 * header は `{ alg, kid?, x5c?, typ }`（`typ` の既定は `dc+sd-jwt`。旧 `vc+sd-jwt` は `opts.typ` で明示
 * 指定した場合のみ。`x5c` は `opts.x5c` を渡したときだけ出力する）。開示クレームは Disclosure へ分離し、その digest を
 * payload の `_sd` に格納する。残りのクレームと `vct` / `iss` / `cnf` / `status` は平文で残す。
 * `iat`（発行時刻）は `claims` に明示が無い限り既定で付与する。
 *
 * @param signer Issuer の JWT-VC 署名鍵（`alg` / `kid` を header に反映する）。
 * @param opts vct / 開示クレーム / 平文クレーム / cnf / status 等。
 * @returns signing-input と `~` 連結済み Disclosure 群。
 * @throws payload / Disclosure が Art.9 特別カテゴリ属性を含む場合（VericertsError、code `10607`）、
 *         `opts.x5c` が不合格の場合（code `3002`、`context.reason`: `invalid_x5c` / `x5c_self_signed` /
 *         `x5c_key_mismatch`。いずれも署名より前）。
 */
export function buildSdJwtIssuanceParts(
  signer: AnyCredentialSigner,
  opts: CreateSdJwtOptions,
): SdJwtIssuanceParts {
  const disclosures: Disclosure[] = [];
  const sd: string[] = [];
  const plainClaims: Record<string, unknown> = {};

  // 任意プロパティは自身のプロパティに限って読む。継承値を拾うと、その項目を省略
  // した正当な発行でも汚染値が **issuer-signed payload（= 署名対象）** に焼き付く（`cnf` = 攻撃者
  // の鍵への Holder バインド、`status` = 攻撃者の失効リスト参照、`salts` = 既知 salt による事前計算）。
  const cnf = ownProperty<ConfirmationClaim>(opts, 'cnf');
  const status = ownProperty<StatusReference>(opts, 'status');
  const issuer = ownProperty<string>(opts, 'issuer');
  const nowSeconds = ownProperty<number>(opts, 'nowSeconds');
  const salts = ownProperty<Readonly<Record<string, string>>>(opts, 'salts');
  // `x5c` も own 限定で読む（継承値を拾うと、省略した発行のヘッダに攻撃者の証明書チェーンが載る）。
  // 署名より前に検査する（自己署名・Trust Anchor 混入・signer 鍵との不一致を、署名鍵を使う前に拒否する）。
  const rawX5c = ownProperty<unknown>(opts, 'x5c');
  const x5c = rawX5c === undefined ? undefined : prepareIssuanceX5c(rawX5c, signer.publicKeyJwk);

  // 「隠すクレームの一覧そのもの」も自身のプロパティに限って読む。従来は
  // 「隠せるクレーム」を塞いだが、`disclosureClaims` を**省略した**発行で汚染値が一覧に化けると、
  // 平文で載るはずのクレームが Disclosure へ移される。Holder はその Disclosure を落とせるため、
  // 検証結果からクレームが消える（発行者の意図しない選択的開示）。
  const disclosureSet = new Set(ownProperty<readonly string[]>(opts, 'disclosureClaims') ?? []);
  // クレーム集合そのものも own 限定で **1 度だけ** 読み、以降はこのローカルだけを使う。
  // 2 度読むと、1 回目（下の列挙）と 2 回目（既定 `iat` の判定）で別の値を返す own アクセサにより
  // 「列挙したクレーム集合」と「`iat` を明示したかの判定」が食い違う。1 回目に `iat` なし・
  // 2 回目に `iat` ありを返せば、平文にも既定にも `iat` が載らない**署名済み SD-JWT** ができ、
  // 未来 `iat` 判定（4014）がその資格情報について無言でスキップされる（`time-claims.ts` は
  // 存在するクレームしか評価しない）。逆順にすれば平文／Disclosure と `_sd` を食い違わせられる。
  // 鎖読み（`opts.claims`）をやめる意味もある: `claims` を**省略した**呼び出しに
  // `Object.prototype.claims` の汚染がクレーム集合を丸ごと供給する経路が消える。
  const claims = ownProperty<Readonly<Record<string, unknown>>>(opts, 'claims') ?? {};
  for (const [name, value] of Object.entries(claims)) {
    // 登録済み JWT クレーム（`iat` / `exp` / `nbf` / `iss` / `vct` / `cnf` / `status`）と構造
    // クレームは選択的開示の対象にしない（`iss` / `nbf` / `exp` / `cnf` / `vct` / `status` は
    // draft-ietf-oauth-sd-jwt-vc §2.2.2.3 の MUST NOT。`iat` は同 §2.2.2.3 が MAY とする中で
    // 本 SDK が追加で課すハードニング。詳細は `NON_DISCLOSABLE_CLAIMS` の注記）。
    // Disclosure 側へ回すと issuer-signed payload から平文が消え、`assertTimeClaims` の
    // 期限切れ判定（3024）・未発効判定（3025）・未来 `iat` 判定（4014）が無言でスキップされる
    // （time-claims.ts は「クレームが無ければ評価しない」設計のため）。
    if (disclosureSet.has(name) && !NON_DISCLOSABLE_CLAIMS.has(name)) {
      const salt = salts !== undefined ? ownProperty<string>(salts, name) : undefined;
      const disclosure = encodeDisclosure(name, value, salt);
      disclosures.push(disclosure);
      sd.push(disclosure.digest);
    } else {
      // `plainClaims[name] = value` は `name` が `__proto__` のとき own プロパティを作らず
      // オブジェクトのプロトタイプを差し替えるため、そのクレームが**署名済み payload から
      // 無言で消える**。`defineDataProperty`（記述子ごと `null` プロトタイプで組む
      // `Object.defineProperty` ラッパ）なら `__proto__` でも通常の own データプロパティに
      // なる（記述子リテラルを直接渡すと `Object.prototype.get` 汚染で
      // `defineProperty` 自体が TypeError を投げる）。
      defineDataProperty(plainClaims, name, value);
    }
  }

  const payload: Record<string, unknown> = {
    ...plainClaims,
    // `vct` は型上必須だが、省略された JS 呼び出しで継承値がそのまま**署名済み payload** の
    // 型識別子になる（検証側の `expectedVct` 突合を攻撃者が選んだ値で通す）。own 限定で読む。
    vct: ownProperty<string>(opts, 'vct'),
    _sd: sd,
    _sd_alg: SD_ALG,
  };
  // `iat` は SD-JWT VC の標準クレームで既定付与し、`claims` 明示時は上書きしない。
  // `in` はプロトタイプ鎖を辿るため `Object.hasOwn` を使う: 汚染下で未指定の発行を「明示済み」と
  // 誤判定すると既定 `iat` が付かず 4014 判定が無言で消える（time-claims.ts）。
  if (!Object.hasOwn(claims, 'iat')) {
    // 非有限・負値・文字列の `iat` は 4014 判定を無効化する。
    const now = nowSeconds ?? Math.floor(Date.now() / 1000);
    payload.iat = assertEpochSeconds(now, ErrorCodes.SIG_INVALID);
  }
  if (issuer !== undefined) {
    payload.iss = issuer;
  }
  if (cnf !== undefined) {
    payload.cnf = cnf;
  }
  if (status !== undefined) {
    payload.status = status;
  }

  const header = buildJwsHeader(
    signer,
    resolveIssuanceTyp(ownProperty<SdJwtVcTyp>(opts, 'typ')),
    x5c,
  );
  const headerSeg = base64urlText(JSON.stringify(header));
  // payload の直列化は 1 回だけ行い、同じ文字列を「署名対象の base64url」と「Art.9 走査対象」の
  // 両方に使う。走査した値と署名バイト列が定義上一致するため、検査後に payload を読み直す余地が
  // ない（発行時のガード。詳細は `gdpr-guard.ts`）。署名前に走るので fail-closed。
  const payloadJson = JSON.stringify(payload);
  const encodedDisclosures = disclosures.map((d) => d.encoded);
  assertNoSpecialCategoryInSdJwtIssuance(payloadJson, encodedDisclosures);
  return {
    signingInput: `${headerSeg}.${base64urlText(payloadJson)}`,
    disclosureParts: encodedDisclosures.join('~'),
  };
}
