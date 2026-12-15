/**
 * ファサード `receiveCredential` の呼び出し単位プロファイル `profile: 'haip'`（HAIP 1.0 §4）。
 *
 * - `'haip'` で `createDpopProof` が関数でなければ、Offer の取得・Metadata 取得を含む通信の前に
 *   `8010`（`dpop_proof_required`）で拒否する。SDK は既定の DPoP 鍵を組み立てない。
 * - `'haip'` 以外の値は `3002`（`unknown_profile`）で拒否する（通信 0 回）。
 * - 未指定は従来どおり（Bearer でも受領できる）。
 * - `createDpopProof` が `Object.prototype` 由来のときは `profile` の有無によらず `8010` / `invalid_receive_deps`。
 */

import { afterEach, describe, expect, test } from 'bun:test';
import { ErrorCodes } from '../../../../../errors.js';
import { receiveCredential } from '../../receive.js';
import {
  AS,
  AS_METADATA_URL,
  asMetadataResponse,
  authorizationCodeDeps,
  authorizationCodeOfferURI,
  CREDENTIAL_URL,
  createStubFetch,
  credentialResponse,
  facadeDeps,
  ISSUER_METADATA_URL,
  issuerMetadataResponse,
  PAR_URL,
  parResponse,
  preAuthorizedOfferURI,
  type StubFetch,
  TOKEN_URL,
  tokenResponse,
} from '../facade-fixtures.js';

function preAuthorizedStub(tokenType: string): StubFetch {
  return createStubFetch({
    [ISSUER_METADATA_URL]: () => issuerMetadataResponse(),
    [TOKEN_URL]: tokenResponse(tokenType),
    [CREDENTIAL_URL]: credentialResponse,
  });
}

function authorizationCodeStub(tokenType: string): StubFetch {
  return createStubFetch({
    [ISSUER_METADATA_URL]: () => issuerMetadataResponse({ authorization_servers: [AS] }),
    [AS_METADATA_URL]: () => asMetadataResponse(),
    [PAR_URL]: parResponse,
    [TOKEN_URL]: tokenResponse(tokenType),
    [CREDENTIAL_URL]: credentialResponse,
  });
}

const proofFor = (htu: string): string => `dpop-proof-for-${htu}`;

describe("receiveCredential: profile: 'haip' は createDpopProof を必須にする", () => {
  test.each([
    ['未指定', {}],
    ['undefined', { createDpopProof: undefined }],
    ['非関数（文字列）', { createDpopProof: 'not-a-function' }],
  ])('pre-authorized_code: createDpopProof が%sなら通信前に 8010 dpop_proof_required', async (_l, extra) => {
    const stub = preAuthorizedStub('DPoP');
    await expect(
      receiveCredential(
        preAuthorizedOfferURI(),
        facadeDeps(stub, { profile: 'haip', ...extra } as never),
      ),
    ).rejects.toMatchObject({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      context: { reason: 'dpop_proof_required' },
    });
    expect(stub.calls).toHaveLength(0);
  });

  test('authorization_code: createDpopProof が無ければ Issuer Metadata・PAR を含む通信前に 8010 dpop_proof_required', async () => {
    const stub = authorizationCodeStub('DPoP');
    await expect(
      receiveCredential(
        authorizationCodeOfferURI(),
        authorizationCodeDeps(stub, { profile: 'haip' }),
      ),
    ).rejects.toMatchObject({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      context: { reason: 'dpop_proof_required' },
    });
    expect(stub.calls).toHaveLength(0);
  });

  test('createDpopProof を渡せば pre-authorized_code の Token / Credential に proof が付く', async () => {
    const stub = preAuthorizedStub('DPoP');
    await receiveCredential(
      preAuthorizedOfferURI(),
      facadeDeps(stub, { profile: 'haip', createDpopProof: proofFor }),
    );
    expect(stub.callTo(TOKEN_URL)?.headers.DPoP).toBe(proofFor(TOKEN_URL));
    expect(stub.callTo(CREDENTIAL_URL)?.headers.DPoP).toBe(proofFor(CREDENTIAL_URL));
  });

  test('createDpopProof を渡せば authorization_code の PAR / Token / Credential に proof が付く（profile 未指定。haip での Wallet Attestation 必須は receive-client-attestation.test.ts）', async () => {
    const stub = authorizationCodeStub('DPoP');
    await receiveCredential(
      authorizationCodeOfferURI(),
      authorizationCodeDeps(stub, { createDpopProof: proofFor }),
    );
    expect(stub.callTo(PAR_URL)?.headers.DPoP).toBe(proofFor(PAR_URL));
    expect(stub.callTo(TOKEN_URL)?.headers.DPoP).toBe(proofFor(TOKEN_URL));
    expect(stub.callTo(CREDENTIAL_URL)?.headers.DPoP).toBe(proofFor(CREDENTIAL_URL));
  });

  test('AS が Bearer を返しても受領でき、Credential に DPoP ヘッダを付けない（sender-constrained は強制しない）', async () => {
    const stub = preAuthorizedStub('Bearer');
    await receiveCredential(
      preAuthorizedOfferURI(),
      facadeDeps(stub, { profile: 'haip', createDpopProof: proofFor }),
    );
    const credential = stub.callTo(CREDENTIAL_URL);
    expect(credential?.headers.Authorization).toStartWith('Bearer ');
    expect(credential?.headers.DPoP).toBeUndefined();
  });
});

describe('receiveCredential: 未知の profile は 3002 unknown_profile', () => {
  test.each([
    ['HAIP', 'HAIP'],
    ['foo', 'foo'],
    ['空文字', ''],
    ['数値', 1],
    ['null', null],
  ])('profile=%s は createDpopProof を渡していても通信前に拒否する', async (_l, profile) => {
    const stub = preAuthorizedStub('DPoP');
    await expect(
      receiveCredential(
        preAuthorizedOfferURI(),
        facadeDeps(stub, { profile, createDpopProof: proofFor } as never),
      ),
    ).rejects.toMatchObject({
      code: ErrorCodes.VC_SCHEMA_INVALID,
      context: { reason: 'unknown_profile' },
    });
    expect(stub.calls).toHaveLength(0);
  });
});

describe('receiveCredential: profile 未指定は従来どおり', () => {
  test('createDpopProof が無くても Bearer で受領できる', async () => {
    const stub = preAuthorizedStub('Bearer');
    const vc = await receiveCredential(preAuthorizedOfferURI(), facadeDeps(stub));
    expect(vc.raw.length).toBeGreaterThan(0);
    expect(stub.callTo(TOKEN_URL)?.headers.DPoP).toBeUndefined();
    expect(stub.callTo(CREDENTIAL_URL)?.headers.DPoP).toBeUndefined();
  });
});

describe('receiveCredential: Object.prototype に createDpopProof / profile が混入しても使わない', () => {
  const proto = Object.prototype as unknown as Record<string, unknown>;
  afterEach(() => {
    delete proto.createDpopProof;
    delete proto.profile;
  });

  test.each([
    ['profile あり', { profile: 'haip' as const }],
    ['profile なし', {}],
  ])('汚染された createDpopProof は %s でも 8010 invalid_receive_deps（dpop_proof_required ではない）', async (_l, own) => {
    const stub = preAuthorizedStub('DPoP');
    const deps = facadeDeps(stub, own);
    proto.createDpopProof = () => 'polluted-proof';
    await expect(receiveCredential(preAuthorizedOfferURI(), deps)).rejects.toMatchObject({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      context: { reason: 'invalid_receive_deps' },
    });
    expect(stub.calls).toHaveLength(0);
  });

  test('汚染された profile は指定していない呼び出しを HAIP 扱いにせず 8010 invalid_receive_deps', async () => {
    const stub = preAuthorizedStub('Bearer');
    const deps = facadeDeps(stub);
    proto.profile = 'haip';
    await expect(receiveCredential(preAuthorizedOfferURI(), deps)).rejects.toMatchObject({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      context: { reason: 'invalid_receive_deps' },
    });
    expect(stub.calls).toHaveLength(0);
  });
});
