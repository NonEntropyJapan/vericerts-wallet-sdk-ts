/** Anchor 接続ヘルパーのテスト fixture（実 Wallet・実鍵）。 */

import {
  credentialStub,
  setupWallet,
} from '../../../wallet/__tests__/credential/receive-credential-fixtures.js';
import type { Wallet } from '../../../wallet/types.js';
import { createPrivateKeySigner } from '../../credential/vc/signer.js';

/** ID Token / VP に署名する鍵（ログインのテスト用。holder DID との対応は `processSIOPv2Request` が見ない）。 */
const LOGIN_SIGNER = createPrivateKeySigner(new Uint8Array(32).fill(11), 'ES256');

export interface AnchorWalletFixture {
  readonly wallet: Wallet;
  /** アクティブペルソナの DID（運営 VC の `credentialSubject.id`）。 */
  readonly holderDid: string;
  readonly loginSigner: typeof LOGIN_SIGNER;
  /** Credential Endpoint が指定の VC を返す OID4VCI の stub。 */
  readonly stubFor: typeof credentialStub;
}

/** アクティブペルソナを持つ Wallet。 */
export async function setupAnchorWallet(): Promise<AnchorWalletFixture> {
  const wallet = await setupWallet();
  const persona = await wallet.getActivePersona();
  if (persona === null) throw new Error('active persona missing');
  return { wallet, holderDid: persona.did, loginSigner: LOGIN_SIGNER, stubFor: credentialStub };
}

/** Anchor のログイン要求（`authorization_request`。応答先と client_id は `origin` 配下）。 */
export function anchorLoginRequest(origin: string, dcqlQuery?: unknown): Record<string, unknown> {
  const endpoint = `${origin}/v1/login/authorization-responses`;
  return {
    response_type: 'vp_token id_token',
    response_mode: 'direct_post',
    client_id: endpoint,
    redirect_uri: endpoint,
    scope: 'openid',
    nonce: 'nonce-AbCdEf0123456789',
    state: 'state-0123456789AbCdEf',
    id_token_type: 'subject_signed_id_token',
    client_metadata: {
      subject_syntax_types_supported: ['did:key', 'did'],
      id_token_signing_alg_values_supported: ['ES256'],
    },
    ...(dcqlQuery === undefined ? {} : { dcql_query: dcqlQuery }),
  };
}
