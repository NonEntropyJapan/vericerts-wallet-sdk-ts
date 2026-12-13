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
    class WalletAttestingOpts {
      constructor(readonly holderKey: PublicKeyJwk) {}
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
      getClientAttestation(): string {
        this.receivers.push(this);
        return buildClientAttestationJwt(this.holderKey);
      }
    }
    const wallet = await setupWallet();
    // PoP の署名鍵はアクティブペルソナの鍵で、Attestation の `cnf.jwk` と一致しなければならない。鍵は Key Attestation の
    // 供給元に渡る `attestedKeys[0]`（= その署名鍵の公開鍵）から得る。
    let holderKey: PublicKeyJwk | undefined;
    const keyStub = createStubFetch({
      [ISSUER_METADATA_URL]: () =>
        issuerMetadataResponse({
          credential_configurations_supported: {
            [CONFIGURATION_ID]: {
              proof_types_supported: { jwt: { key_attestations_required: {} } },
            },
          },
        }),
      [TOKEN_URL]: tokenResponse(),
      [CREDENTIAL_URL]: credentialResponse,
    });
    await wallet.receiveCredential(preAuthorizedOfferURI(), {
      fetchImpl: keyStub.fetchImpl,
      verifyReceived: () => {},
      keyAttestationProvider: (ctx) => {
        holderKey = ctx.attestedKeys[0];
        return buildKeyAttestation(ctx.attestedKeys[0] as PublicKeyJwk, ctx.nonce);
      },
    });
    const opts = new WalletAttestingOpts(holderKey as PublicKeyJwk);
    await wallet.receiveCredential(authorizationCodeOfferURI(), opts);
    expect(opts.receivers).toEqual([opts]);
    expect(stub.callTo(PAR_URL)?.headers['OAuth-Client-Attestation']).toBeString();
    expect(stub.callTo(TOKEN_URL)?.headers['OAuth-Client-Attestation-PoP']).toBeString();
  });
});
