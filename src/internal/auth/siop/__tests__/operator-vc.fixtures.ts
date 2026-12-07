/**
 * 運営 VC（`VeriCertsOperatorCredential`）のテスト fixture。
 *
 * vericerts-anchor#172 の決定どおり、JWT-VC（`jwt_vc_json`）で、JWT の envelope クレーム（`iss` / `sub` / `nbf` / `exp`）を
 * VC 本体とそろえて載せる。実鍵で署名する（モック署名器は使わない）。SIOPv2 ログイン（#38）と
 * Anchor 接続ヘルパー（#37）のテストが共有する。
 */

import { VC_V2_CONTEXT } from '../../../credential/presentation/vp.js';
import { signCompactJws } from '../../../credential/vc/compact-jws.js';
import { issueCredential } from '../../../credential/vc/issue.js';
import { createPrivateKeySigner } from '../../../credential/vc/signer.js';
import { createDidKey } from '../../../identity/method-key.js';
import { getSecp256k1PublicKey } from '../../../keymanager/signer.js';

export const OPERATOR_VC_TYPE = 'VeriCertsOperatorCredential';

/** アンカー（運営 VC の発行者）の決定論的な secp256k1 秘密鍵。 */
export const ANCHOR_PRIVATE_KEY = new Uint8Array(32).fill(21);

/** 上記鍵から導いた did:key。`createWallet` の Resolver で解決できる、テスト用のアンカー DID。 */
export const ANCHOR_DID = createDidKey(
  'secp256k1',
  getSecp256k1PublicKey(ANCHOR_PRIVATE_KEY, true),
).id;

/** 別のアンカー（発行者の取り違えを作る）の DID と鍵。 */
export const OTHER_ANCHOR_PRIVATE_KEY = new Uint8Array(32).fill(22);
export const OTHER_ANCHOR_DID = createDidKey(
  'secp256k1',
  getSecp256k1PublicKey(OTHER_ANCHOR_PRIVATE_KEY, true),
).id;

export interface OperatorVcOptions {
  /**
   * envelope クレーム（JWT の `iss` / `sub` / `nbf` / `exp` / `jti`）の改変。署名は正しいまま、VC 本体と食い違わせる
   * （受領側の envelope↔body 検査が 3002 で拒否すべきケースを作る）。
   */
  readonly envelope?: {
    /** payload から取り除くクレーム。 */
    readonly omit?: readonly ('iss' | 'sub' | 'nbf' | 'exp' | 'jti')[];
    /** payload の `exp` を、VC 本体の `expirationDate` と異なる値（秒）にする。 */
    readonly exp?: number;
  };
  /** `credentialSubject.id`（運営 VC を受け取る人の DID）。 */
  readonly subjectDid: string;
  /** `issuer`（既定は `ANCHOR_DID`）。署名鍵は `signingKey`（既定は `ANCHOR_PRIVATE_KEY`）。 */
  readonly issuerDid?: string;
  readonly signingKey?: Uint8Array;
  /** VC の `type`（既定は `['VerifiableCredential', OPERATOR_VC_TYPE]`）。 */
  readonly types?: readonly string[];
  /**
   * `true` で VC-JOSE-COSE（VC 2.0）の flat 形（`vc` で包まず payload 自体が VC 本体。日付は `validFrom` / `validUntil`）にする。
   * envelope クレーム（`iss` / `sub` / `jti` / `nbf` / `exp`）は VC 本体と一致させる。
   */
  readonly flat?: boolean;
  /** `credentialSubject` へ足す属性。 */
  readonly claims?: Readonly<Record<string, unknown>>;
}

/** 署名済みの運営 VC（JWT-VC。既定では envelope の `iss` / `sub` / `nbf` / `exp` / `jti` が VC 本体と一致する）。 */
export function buildOperatorVc(options: OperatorVcOptions): string {
  const now = Date.now();
  const vc = {
    '@context': [VC_V2_CONTEXT],
    id: 'urn:uuid:7c1f0c1e-6a3b-4a52-9d52-0f0c8f3b2a10',
    type: [...(options.types ?? ['VerifiableCredential', OPERATOR_VC_TYPE])],
    issuer: options.issuerDid ?? ANCHOR_DID,
    credentialSubject: { id: options.subjectDid, role: 'operator', ...options.claims },
    issuanceDate: new Date(now - 60_000).toISOString(),
    expirationDate: new Date(now + 86_400_000).toISOString(),
  };
  const signer = createPrivateKeySigner(options.signingKey ?? ANCHOR_PRIVATE_KEY, 'ES256K');
  if (options.flat === true) {
    const { issuanceDate, expirationDate, ...body } = vc;
    const flat = { ...body, validFrom: issuanceDate, validUntil: expirationDate };
    return signCompactJws(
      { alg: 'ES256K', typ: 'JWT' },
      {
        ...flat,
        iss: vc.issuer,
        sub: options.subjectDid,
        jti: vc.id,
        nbf: Math.floor(Date.parse(issuanceDate) / 1000),
        exp: Math.floor(Date.parse(expirationDate) / 1000),
      },
      signer,
    );
  }
  const envelope = options.envelope;
  if (envelope === undefined) return issueCredential(vc, signer);
  // `issueCredential` と同じ写像で payload を組み、指定されたクレームだけ食い違わせて再署名する。
  const claims: Record<string, unknown> = {
    iss: vc.issuer,
    sub: options.subjectDid,
    jti: vc.id,
    nbf: Math.floor(Date.parse(vc.issuanceDate) / 1000),
    exp: envelope.exp ?? Math.floor(Date.parse(vc.expirationDate) / 1000),
  };
  for (const name of envelope.omit ?? []) delete claims[name];
  return signCompactJws({ alg: 'ES256K', typ: 'JWT' }, { ...claims, vc }, signer);
}

/** 運営 VC を求める `dcql_query`（`type_values` で型を絞る。ログイン要求にそのまま載せる）。 */
export const OPERATOR_DCQL_QUERY = {
  credentials: [
    {
      id: 'operator',
      format: 'jwt_vc_json',
      meta: { type_values: [[OPERATOR_VC_TYPE]] },
    },
  ],
} as const;
