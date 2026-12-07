/**
 * 運営 VC（`VeriCertsOperatorCredential`）のテスト fixture。
 *
 * vericerts-anchor#172 の決定どおり、JWT-VC（`jwt_vc_json`）で、JWT の envelope クレーム（`iss` / `sub` / `nbf` / `exp`）を
 * VC 本体とそろえて載せる。実鍵で署名する（モック署名器は使わない）。SIOPv2 ログイン（#38）と
 * Anchor 接続ヘルパー（#37）のテストが共有する。
 */

import { VC_V2_CONTEXT } from '../../../credential/presentation/vp.js';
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
  /** `credentialSubject.id`（運営 VC を受け取る人の DID）。 */
  readonly subjectDid: string;
  /** `issuer`（既定は `ANCHOR_DID`）。署名鍵は `signingKey`（既定は `ANCHOR_PRIVATE_KEY`）。 */
  readonly issuerDid?: string;
  readonly signingKey?: Uint8Array;
  /** VC の `type`（既定は `['VerifiableCredential', OPERATOR_VC_TYPE]`）。 */
  readonly types?: readonly string[];
  /** `credentialSubject` へ足す属性。 */
  readonly claims?: Readonly<Record<string, unknown>>;
}

/** 署名済みの運営 VC（JWT-VC。envelope の `iss` / `sub` / `nbf` / `exp` が VC 本体と一致する）。 */
export function buildOperatorVc(options: OperatorVcOptions): string {
  const now = Date.now();
  return issueCredential(
    {
      '@context': [VC_V2_CONTEXT],
      id: 'urn:uuid:7c1f0c1e-6a3b-4a52-9d52-0f0c8f3b2a10',
      type: [...(options.types ?? ['VerifiableCredential', OPERATOR_VC_TYPE])],
      issuer: options.issuerDid ?? ANCHOR_DID,
      credentialSubject: { id: options.subjectDid, role: 'operator', ...options.claims },
      issuanceDate: new Date(now - 60_000).toISOString(),
      expirationDate: new Date(now + 86_400_000).toISOString(),
    },
    createPrivateKeySigner(options.signingKey ?? ANCHOR_PRIVATE_KEY, 'ES256K'),
  );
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
