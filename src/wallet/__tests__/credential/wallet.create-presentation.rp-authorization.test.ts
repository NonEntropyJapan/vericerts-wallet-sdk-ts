/**
 * `Wallet.createPresentation` の RP 認可判定（`authorizeRequestedClaims`）の配線。
 *
 * - 認可スコープ（RP Access Certificate）を持つ JAR の要求は、スコープ外の claim を署名の前に
 *   `10310` / `10311` で拒否する（VP は作られない）。
 * - 認可スコープが無い要求（直接形式）は従来どおり VP を作れる（RP Access Certificate を必須にしない）。
 */

import { describe, expect, it } from 'bun:test';
import {
  jarClaims,
  makeJarSigner,
  signJar,
} from '../../../internal/auth/jar/__tests__/jar-fixtures.js';
import type { VerifiableCredential } from '../../../internal/credential/index.js';
import { ErrorCodes, VericertsError } from '../../../internal/errors.js';
import { MemoryStorage } from '../../../storage/storage.js';
import { createWallet } from '../../factory.js';

const TEST_MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const CLIENT_ID = 'https://verifier.example.com';
const REQUEST_URI = `${CLIENT_ID}/request/123`;
const DCQL = {
  credentials: [
    {
      id: 'degree',
      format: 'jwt_vc_json',
      claims: [{ path: ['credentialSubject', 'name'] }],
    },
  ],
};

const VC: VerifiableCredential = {
  '@context': ['https://www.w3.org/ns/credentials/v2'],
  type: ['VerifiableCredential', 'UniversityDegree'],
  issuer: 'did:example:issuer',
  credentialSubject: { name: 'Bob' },
  issuanceDate: '2025-01-01T00:00:00Z',
  id: 'urn:vc:bob',
};

async function setupWallet() {
  const wallet = await createWallet({ storage: new MemoryStorage() });
  await wallet.importMnemonic(TEST_MNEMONIC);
  const persona = await wallet.createPersona();
  await wallet.setActivePersona(persona.id);
  await wallet.storeCredential(VC);
  return wallet;
}

/** `request_uri` の GET に `jwt` を返す fetch（GET の記録つき）。 */
function jarFetch(jwt: string) {
  return async () =>
    new Response(jwt, {
      status: 200,
      headers: { 'Content-Type': 'application/oauth-authz-req+jwt' },
    });
}

function referenceUri(): string {
  return `openid4vp://?request_uri=${encodeURIComponent(REQUEST_URI)}`;
}

async function codeOf(run: () => Promise<unknown>): Promise<string | null> {
  try {
    await run();
    return null;
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    return (error as VericertsError).code;
  }
}

function scopedJar(attributes: string[]) {
  const verifier = makeJarSigner({ scope: { attributes } });
  const jar = signJar(verifier, {
    claims: jarClaims({ dcql_query: DCQL, response_uri: `${CLIENT_ID}/callback` }),
  });
  return { options: { trustAnchors: verifier.anchors, fetchImpl: jarFetch(jar) } };
}

describe('Wallet.createPresentation: RP 認可判定', () => {
  it('認可スコープ内の claim だけを要求する JAR は VP を作れる', async () => {
    const wallet = await setupWallet();
    const { options } = scopedJar(['name']);
    const result = await wallet.createPresentation(referenceUri(), ['urn:vc:bob'], options);
    expect(result.verifiableCredential).toHaveLength(1);
  });

  it('スコープ外の claim を要求する JAR は署名の前に 10310 で拒否する', async () => {
    const wallet = await setupWallet();
    const { options } = scopedJar(['family_name']);
    expect(
      await codeOf(() => wallet.createPresentation(referenceUri(), ['urn:vc:bob'], options)),
    ).toBe(ErrorCodes.RP_ACCESS_SCOPE_VIOLATION);
  });

  it('スコープが空の RP も全 claim 未認可で拒否する（「スコープ無し」と取り違えない）', async () => {
    const wallet = await setupWallet();
    const { options } = scopedJar([]);
    expect(
      await codeOf(() => wallet.createPresentation(referenceUri(), ['urn:vc:bob'], options)),
    ).toBe(ErrorCodes.RP_ACCESS_SCOPE_VIOLATION);
  });

  it('認可スコープが無い直接形式は、どんな claim を要求しても従来どおり VP を作れる', async () => {
    const wallet = await setupWallet();
    const direct = new URLSearchParams({
      response_type: 'vp_token',
      client_id: CLIENT_ID,
      response_mode: 'direct_post',
      response_uri: `${CLIENT_ID}/callback`,
      nonce: 'n-0S6_WzA2Mj-0123456789',
      state: 'af0ifjsldkj',
      dcql_query: JSON.stringify(DCQL),
    });
    const result = await wallet.createPresentation(`openid4vp://?${direct.toString()}`, [
      'urn:vc:bob',
    ]);
    expect(result.verifiableCredential).toHaveLength(1);
  });
});
