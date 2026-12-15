/**
 * `Wallet.receiveCredential` の Key Attestation（HAIP 1.0 §4.5.1）。
 *
 * `opts.keyAttestationProvider` はプロトタイプメソッドでも採用し、元の `opts` を `this` に束縛して呼ぶ
 * （`{ ...opts }` で落とさない。wallet#3983 と同じ DI の落とし穴）。
 */

import { describe, expect, it } from 'bun:test';
import { base64urlnopad } from '@scure/base';
import {
  buildClientAttestationJwt,
  buildKeyAttestation,
} from '../../../../internal/auth/oid4vci/__tests__/key-attestation-fixtures.js';
import {
  AS,
  AS_METADATA_URL,
  asMetadataResponse,
  authorizationCodeOfferURI,
  CONFIGURATION_ID,
  CONFIGURATION_SCOPE,
  CREDENTIAL_URL,
  createStubFetch,
  credentialResponse,
  ISSUER_METADATA_URL,
  issuerMetadataResponse,
  PAR_URL,
  parResponse,
  preAuthorizedOfferURI,
  REDIRECT_URI,
  TOKEN_URL,
  tokenResponse,
} from '../../../../internal/auth/oid4vci/facade/__tests__/facade-fixtures.js';
import {
  type CredentialSigner,
  createPrivateKeySigner,
} from '../../../../internal/credential/vc/signer.js';
import type { PublicKeyJwk } from '../../../../internal/identity/did.js';
import { setupWallet } from '../receive-credential-fixtures.js';

class AttestingOpts {
  readonly receivers: unknown[] = [];
  readonly verifyReceived = (): void => {};
  constructor(readonly fetchImpl: ReturnType<typeof createStubFetch>['fetchImpl']) {}
  keyAttestationProvider(ctx: {
    readonly attestedKeys: readonly PublicKeyJwk[];
    readonly nonce: string | undefined;
  }): string {
    this.receivers.push(this);
    return buildKeyAttestation(ctx.attestedKeys[0] as PublicKeyJwk, ctx.nonce);
  }
}

describe('Wallet.receiveCredential: keyAttestationProvider', () => {
  it('プロトタイプメソッドの provider が元のインスタンスを this に呼ばれ、key_attestation ヘッダに載る', async () => {
    const stub = createStubFetch({
      [ISSUER_METADATA_URL]: () =>
        issuerMetadataResponse({
          credential_configurations_supported: {
            [CONFIGURATION_ID]: {
              scope: CONFIGURATION_SCOPE,
              proof_types_supported: { jwt: { key_attestations_required: {} } },
            },
          },
        }),
      [TOKEN_URL]: tokenResponse(),
      [CREDENTIAL_URL]: credentialResponse,
    });
    const opts = new AttestingOpts(stub.fetchImpl);
    const wallet = await setupWallet();
    await wallet.receiveCredential(preAuthorizedOfferURI(), opts);
    expect(opts.receivers).toEqual([opts]);
    const body = JSON.parse(stub.callTo(CREDENTIAL_URL)?.body ?? '{}') as {
      proof: { jwt: string };
    };
    const header = JSON.parse(
      new TextDecoder().decode(base64urlnopad.decode(body.proof.jwt.split('.')[0] ?? '')),
    ) as Record<string, unknown>;
    expect(typeof header.key_attestation).toBe('string');
  });
});

describe('Wallet.receiveCredential: getClientAttestation（Wallet Attestation。OID4VCI 1.0 Appendix E）', () => {
  it('プロトタイプメソッドの getClientAttestation が元のインスタンスを this に呼ばれ、PAR と Token にヘッダが載る', async () => {
    const stub = createStubFetch({
      [ISSUER_METADATA_URL]: () =>
        issuerMetadataResponse({
          authorization_servers: [AS],
          credential_configurations_supported: {
            [CONFIGURATION_ID]: { scope: CONFIGURATION_SCOPE },
          },
        }),
      [AS_METADATA_URL]: () => asMetadataResponse(),
      [PAR_URL]: parResponse,
      [TOKEN_URL]: tokenResponse(),
      [CREDENTIAL_URL]: credentialResponse,
    });
    // PoP の署名者は Wallet Instance 鍵（persona 鍵ではない）。Attestation の `cnf.jwk` はその公開鍵。
    const walletInstance = createPrivateKeySigner(new Uint8Array(32).fill(7), 'ES256');
    class WalletAttestingOpts {
      constructor(readonly instanceSigner: CredentialSigner) {}
      readonly receivers: unknown[] = [];
      readonly redirectUri = REDIRECT_URI;
      readonly verifyReceived = (): void => {};
      readonly fetchImpl = stub.fetchImpl;
      authorize(): Promise<{ code: string; state: string; iss: string }> {
        return Promise.resolve({
          code: 'authz-code-value',
          state: stub.formTo(PAR_URL)?.get('state') ?? '',
          iss: AS,
        });
      }
      get clientAttestationSigner(): CredentialSigner {
        return this.instanceSigner;
      }
      getClientAttestation(): string {
        this.receivers.push(this);
        return buildClientAttestationJwt(this.instanceSigner.publicKeyJwk);
      }
    }
    const wallet = await setupWallet();
    const opts = new WalletAttestingOpts(walletInstance);
    await wallet.receiveCredential(authorizationCodeOfferURI(), opts);
    expect(opts.receivers).toEqual([opts]);
    expect(stub.callTo(PAR_URL)?.headers['OAuth-Client-Attestation']).toBeString();
    expect(stub.callTo(TOKEN_URL)?.headers['OAuth-Client-Attestation-PoP']).toBeString();
  });
});
