/**
 * `createWallet({ signedIssuerMetadata })` と `Wallet.receiveCredential`（OID4VCI 1.0 §12.2.3 / #4086）。
 *
 * - 署名付き Metadata は `createWallet` の階層だけに出す。`receiveCredential` の `opts` には
 *   出さない: `opts.signedIssuerMetadata` は読まれず、呼び出しごとに要求・緩和できない。
 * - 署名付き Metadata の検証は `issuerTrustAnchors`（`createWallet`）まで行い、失敗は 3004。
 *
 * ネットワークは `opts.fetchImpl` の注入のみで再現し、グローバル `fetch` は差し替えない。
 */

import { describe, expect, it } from 'bun:test';
import { withPollutedPrototypeAsync } from '../../../../internal/__tests__/prototype-pollution.fixtures.js';
import {
  jwtResponse,
  makeMetadataChain,
  signedMetadataClaims,
  signMetadata,
} from '../../../../internal/auth/eudi/issuance/__tests__/signed-metadata-fixtures.js';
import {
  CONFIGURATION_ID,
  CREDENTIAL_URL,
  createStubFetch,
  credentialResponse,
  ISSUER_METADATA_URL,
  issuerMetadataResponse,
  preAuthorizedOfferURI,
  TOKEN_URL,
  tokenResponse,
} from '../../../../internal/auth/oid4vci/facade/__tests__/facade-fixtures.js';
import { RECEIVE_DEPS_KEYS } from '../../../../internal/auth/oid4vci/facade/deps.js';
import { MemoryStorage } from '../../../../storage/storage.js';
import { createWallet } from '../../../factory.js';
import type { WalletOptions } from '../../../options.js';
import { failureOf } from '../../failure.fixtures.js';
import { TEST_MNEMONIC } from '../receive-credential-fixtures.js';

const CLAIMS = signedMetadataClaims({
  token_endpoint: TOKEN_URL,
  credential_endpoint: CREDENTIAL_URL,
});

async function walletWith(options: Omit<WalletOptions, 'storage'>) {
  const wallet = await createWallet({ storage: new MemoryStorage(), ...options });
  await wallet.importMnemonic(TEST_MNEMONIC);
  await wallet.setActivePersona((await wallet.createPersona()).id);
  return wallet;
}

/** Metadata の応答だけを差し替えた Issuer スタブ。 */
function stubWith(metadata: () => Response) {
  return createStubFetch({
    [ISSUER_METADATA_URL]: metadata,
    [TOKEN_URL]: tokenResponse(),
    [CREDENTIAL_URL]: credentialResponse,
  });
}

/** 本テストの主題は Metadata の取得なので、受領 VC の署名検証は明示の hook で置換する。 */
const SKIP_VERIFY = { verifyReceived: () => {} };

describe('Wallet.receiveCredential + signedIssuerMetadata（createWallet の階層）', () => {
  it('署名付き Metadata（require）から Credential を受領できる', async () => {
    const fx = makeMetadataChain();
    const stub = stubWith(() => jwtResponse(signMetadata(fx, { claims: CLAIMS })));
    const wallet = await walletWith({
      signedIssuerMetadata: 'require',
      issuerTrustAnchors: fx.anchors,
    });

    const vc = await wallet.receiveCredential(preAuthorizedOfferURI(), {
      fetchImpl: stub.fetchImpl,
      ...SKIP_VERIFY,
    });

    expect(vc.type).toEqual([CONFIGURATION_ID]);
    expect(stub.callTo(ISSUER_METADATA_URL)?.headers.Accept).toContain('application/jwt');
  });

  it('require: 署名なし JSON は 3004(signed_metadata_required)', async () => {
    const fx = makeMetadataChain();
    const stub = stubWith(() => issuerMetadataResponse());
    const wallet = await walletWith({
      signedIssuerMetadata: 'require',
      issuerTrustAnchors: fx.anchors,
    });

    expect(
      await failureOf(() =>
        wallet.receiveCredential(preAuthorizedOfferURI(), {
          fetchImpl: stub.fetchImpl,
          ...SKIP_VERIFY,
        }),
      ),
    ).toEqual({ code: '3004', reason: 'signed_metadata_required' });
  });

  it('prefer: 署名付きの検証失敗は 3004(signed_metadata_untrusted)で、取り直さない', async () => {
    const fx = makeMetadataChain();
    const stub = stubWith(() => jwtResponse(signMetadata(fx, { claims: CLAIMS })));
    const wallet = await walletWith({
      signedIssuerMetadata: 'prefer',
      issuerTrustAnchors: makeMetadataChain().anchors,
    });

    expect(
      await failureOf(() =>
        wallet.receiveCredential(preAuthorizedOfferURI(), {
          fetchImpl: stub.fetchImpl,
          ...SKIP_VERIFY,
        }),
      ),
    ).toEqual({ code: '3004', reason: 'signed_metadata_untrusted' });
    expect(stub.calls.filter((call) => call.url === ISSUER_METADATA_URL)).toHaveLength(1);
  });

  it('issuerTrustAnchors 未設定で署名付きが返ると、実行時に 3004(signed_metadata_untrusted)', async () => {
    const fx = makeMetadataChain();
    const stub = stubWith(() => jwtResponse(signMetadata(fx, { claims: CLAIMS })));
    const wallet = await walletWith({ signedIssuerMetadata: 'prefer' });

    expect(
      await failureOf(() =>
        wallet.receiveCredential(preAuthorizedOfferURI(), {
          fetchImpl: stub.fetchImpl,
          ...SKIP_VERIFY,
        }),
      ),
    ).toEqual({ code: '3004', reason: 'signed_metadata_untrusted' });
  });
});

describe('signedIssuerMetadata は receiveCredential の deps に出さない', () => {
  it('RECEIVE_DEPS_KEYS に含まれない', () => {
    expect(RECEIVE_DEPS_KEYS as readonly string[]).not.toContain('signedIssuerMetadata');
  });

  it('opts.signedIssuerMetadata は読まれない（require を渡しても、署名なしの Issuer を拒否しない）', async () => {
    const stub = stubWith(() => issuerMetadataResponse());
    const wallet = await walletWith({});

    const vc = await wallet.receiveCredential(preAuthorizedOfferURI(), {
      fetchImpl: stub.fetchImpl,
      ...SKIP_VERIFY,
      signedIssuerMetadata: 'require',
    } as never);

    expect(vc.type).toEqual([CONFIGURATION_ID]);
    expect(stub.callTo(ISSUER_METADATA_URL)?.headers.Accept).toBe('application/json');
  });

  it('Object.prototype の汚染で署名付き Metadata が有効化されず、receiveCredential も拒否しない', async () => {
    const stub = stubWith(() => issuerMetadataResponse());
    const wallet = await walletWith({});

    const vc = await withPollutedPrototypeAsync({ signedIssuerMetadata: 'require' }, () =>
      wallet.receiveCredential(preAuthorizedOfferURI(), {
        fetchImpl: stub.fetchImpl,
        ...SKIP_VERIFY,
      }),
    );

    expect(vc.type).toEqual([CONFIGURATION_ID]);
    expect(stub.callTo(ISSUER_METADATA_URL)?.headers.Accept).toBe('application/json');
  });
});
