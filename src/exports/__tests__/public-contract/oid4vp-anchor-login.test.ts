/**
 * Anchor ログインで運営 VC を載せる公開契約（#38）。`@vericerts/vericerts-wallet-sdk/oid4vp` と `/credential` から引いた
 * 公開面だけで、`dcql_query` 付きの要求に VC を Enveloped VC で載せた `vp+jwt` を返せることを確かめる。
 * 内部パス経由では「公開したつもりの面」が通っているかを確かめられないので `../../oid4vp.js` を使う。
 */

import { describe, expect, test } from 'bun:test';
import { ErrorCodes } from '../../common.js';
import { createPrivateKeySigner, issueCredential } from '../../credential.js';
import { type ProcessSIOPv2Options, processSIOPv2Request } from '../../oid4vp.js';

const HOLDER_DID = 'did:key:zHolderPublicContract';
const CLIENT_ID = 'https://anchor.example.com/v1/login/authorization-responses';
const holderSigner = createPrivateKeySigner(new Uint8Array(32).fill(11), 'ES256');
const anchorSigner = createPrivateKeySigner(new Uint8Array(32).fill(21), 'ES256K');

const operatorVc = issueCredential(
  {
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    type: ['VerifiableCredential', 'VeriCertsOperatorCredential'],
    issuer: 'did:example:anchor',
    credentialSubject: { id: HOLDER_DID },
    issuanceDate: '2026-01-01T00:00:00Z',
  },
  anchorSigner,
);

const loginRequest = (dcqlQuery?: unknown) => ({
  response_type: 'vp_token id_token',
  response_mode: 'direct_post',
  client_id: CLIENT_ID,
  redirect_uri: CLIENT_ID,
  scope: 'openid',
  nonce: 'nonce-AbCdEf0123456789',
  state: 'state-0123456789AbCdEf',
  id_token_type: 'subject_signed_id_token',
  client_metadata: {
    subject_syntax_types_supported: ['did:key'],
    id_token_signing_alg_values_supported: ['ES256'],
  },
  ...(dcqlQuery === undefined ? {} : { dcql_query: dcqlQuery }),
});

const operatorQuery = {
  credentials: [
    {
      id: 'operator',
      format: 'jwt_vc_json',
      meta: { type_values: [['VeriCertsOperatorCredential']] },
    },
  ],
};

const payloadOf = (jwt: string): Record<string, unknown> =>
  JSON.parse(Buffer.from(jwt.split('.')[1] ?? '', 'base64url').toString('utf8'));

describe('./oid4vp: processSIOPv2Request の credential オプション', () => {
  const options: ProcessSIOPv2Options = { nowSeconds: 1_700_000_000, credential: operatorVc };

  test('dcql_query に合致する VC を Enveloped VC で載せた vp_token を返す', async () => {
    const response = await processSIOPv2Request(
      loginRequest(operatorQuery),
      HOLDER_DID,
      holderSigner,
      options,
    );
    const vp = payloadOf(response.vpToken ?? '');
    expect(vp.verifiableCredential).toEqual([
      expect.objectContaining({
        type: ['EnvelopedVerifiableCredential'],
        id: `data:application/vc+jwt,${operatorVc}`,
      }),
    ]);
    expect(vp).not.toHaveProperty('vp');
    expect(vp).not.toHaveProperty('vc');
  });

  test('dcql_query があるのに VC を渡さないと 3080 で失敗し、VC なしの VP を返さない', async () => {
    await expect(
      processSIOPv2Request(loginRequest(operatorQuery), HOLDER_DID, holderSigner, {
        nowSeconds: 1_700_000_000,
      }),
    ).rejects.toMatchObject({ code: ErrorCodes.VC_REQUIREMENT_MISMATCH });
  });

  test('dcql_query が無い要求は、VC を渡されても VC を載せない', async () => {
    const response = await processSIOPv2Request(loginRequest(), HOLDER_DID, holderSigner, options);
    expect(payloadOf(response.vpToken ?? '')).not.toHaveProperty('verifiableCredential');
  });
});
