/**
 * vericerts-anchor へ接続する最小の例（`createWallet` → `receiveOperatorCredential` →
 * `assertAnchorLoginRequest` → `processSIOPv2Request`）。
 *
 * パッケージの公開 entry だけを import する。`bun run typecheck` が型検査する
 * （tsconfig の `paths` で公開 entry をソースへ向けている。公開 entry の型そのものは `bun run smoke:types` が確かめる）。
 */

import {
  createWallet,
  MemoryStorage,
  type PersonaSigner,
  type Wallet,
} from '@vericerts/vericerts-wallet-sdk';
import { createAnchorConnection } from '@vericerts/vericerts-wallet-sdk/anchor';
import { processSIOPv2Request } from '@vericerts/vericerts-wallet-sdk/oid4vp';

/** アンカーごとの設定。運営者から受け取る 2 つの値。 */
const anchor = createAnchorConnection({
  // 運営 VC の `issuer` に載る、アンカーの DID（Issuer Metadata の `credential_issuer` ではない）。
  anchorDid: 'did:web:anchor.example.com',
  // ログイン要求の応答先（`redirect_uri` / `client_id`）の https origin。パス・末尾の `/` は付けない。
  anchorOrigin: 'https://anchor.example.com',
});

/** 1. Wallet を用意し、ペルソナを作ってアクティブにする（運営 VC の宛先 = アクティブペルソナの DID）。 */
export async function createAnchorWallet(mnemonic: string): Promise<Wallet> {
  const wallet = await createWallet({ storage: new MemoryStorage() });
  await wallet.importMnemonic(mnemonic);
  const persona = await wallet.createPersona();
  await wallet.setActivePersona(persona.id);
  return wallet;
}

/**
 * 2. アンカーの Credential Offer（`openid-credential-offer://...`）から運営 VC を受領する。
 *    署名・envelope（`iss` / `sub` / `nbf` / `exp`）の検査は `wallet.receiveCredential` が行い、アンカー発行の
 *    運営 VC（`VeriCertsOperatorCredential`、発行者 = `anchorDid`、宛先 = アクティブな holder DID）でなければ失敗する。
 *    返った `raw`（JWT-VC）を保存しておく。
 */
export async function receiveOperatorVc(wallet: Wallet, offerUri: string): Promise<string> {
  const received = await anchor.receiveOperatorCredential(wallet, offerUri);
  return received.raw;
}

/**
 * 3. ログイン要求（アンカーの `authorization_request`）に応える。
 *    先にアンカー宛てか確かめてから（別の RP に ID Token / VP を返さないため）、要求が運営 VC を求めていれば
 *    受領した運営 VC を載せた `vp_token` を作る。合う運営 VC を渡せなければ `3080` で失敗する（VC なしでログインしない）。
 *
 * @param loginSigner アクティブペルソナの署名鍵（ホストが保持する `KeyManager` / `PersonaManager` から
 *   `resolvePersonaSigner` で得る）。
 * @returns `redirectUri` へ `direct_post`（`id_token` / `vp_token` / `state`）で送る値。送信は呼び出し側の責務。
 */
export async function respondToAnchorLogin(
  wallet: Wallet,
  loginSigner: PersonaSigner,
  operatorVc: string,
  authorizationRequest: Readonly<Record<string, unknown>>,
) {
  anchor.assertAnchorLoginRequest(authorizationRequest);
  const persona = await wallet.getActivePersona();
  if (persona === null) throw new Error('active persona is required');
  const response = await processSIOPv2Request(
    authorizationRequest,
    persona.did,
    loginSigner.signer,
    {
      nowSeconds: Math.floor(Date.now() / 1000),
      credential: operatorVc,
    },
  );
  return {
    redirectUri: response.redirectUri,
    form: { id_token: response.idToken, vp_token: response.vpToken, state: response.state },
  };
}
