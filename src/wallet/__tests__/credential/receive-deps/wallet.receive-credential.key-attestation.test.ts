/**
 * `Wallet.receiveCredential` の Key Attestation（HAIP 1.0 §4.5.1）。
 *
 * `opts.keyAttestationProvider` はプロトタイプメソッドでも採用し、元の `opts` を `this` に束縛して呼ぶ
 * （`{ ...opts }` で落とさない。wallet#3983 と同じ DI の落とし穴）。
 */

import { describe, expect, it } from 'bun:test';
import { base64urlnopad } from '@scure/base';
import { buildKeyAttestation } from '../../../../internal/auth/oid4vci/__tests__/key-attestation-fixtures.js';
import {
  CONFIGURATION_ID,
  CONFIGURATION_SCOPE,
  CREDENTIAL_URL,
  createStubFetch,
  credentialResponse,
  ISSUER_METADATA_URL,
  issuerMetadataResponse,
  preAuthorizedOfferURI,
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
