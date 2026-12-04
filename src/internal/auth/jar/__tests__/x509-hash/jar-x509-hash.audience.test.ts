/**
 * `x509_hash` 要求の VP / KB-JWT の `aud`（OID4VP 1.0 Appendix B: `aud` は Client Identifier の値）。
 *
 * `PresentationRequest.clientId` は prefix 付き（`x509_hash:<hash>`）のまま返り、VP Token の構築は
 * `request.clientId` をそのまま `aud` に使う。つまり prefix 付きの値が `aud` になることを固定する。
 */

import { describe, expect, it } from 'bun:test';
import { createSdJwt } from '../../../../credential/sdjwt/sdjwt.js';
import type { CredentialAlg } from '../../../../credential/vc/jws.js';
import { createPrivateKeySigner } from '../../../../credential/vc/signer.js';
import type { PublicKeyJwk } from '../../../../identity/did.js';
import { getSecp256k1PublicKey } from '../../../../keymanager/signer.js';
import { buildVPTokenTemplate } from '../../../oid4vp/oid4vp.js';
import { fetchJAR } from '../../fetch-jar.js';
import { makeJarSigner, REQUEST_URI } from '../jar-fixtures.js';
import { NOW, signX509HashJar, x509HashClientId } from './jar-x509-hash-fixtures.js';

const SESSION_KEY = new Uint8Array(32).fill(11);
const ISSUER_KEY = new Uint8Array(32).fill(7);
const SESSION_ALG = 'ES256K' as CredentialAlg;

function toJwk(pub: Uint8Array, crv: string): PublicKeyJwk {
  const b64u = (b: Uint8Array): string => Buffer.from(b).toString('base64url');
  return { kty: 'EC', crv, x: b64u(pub.subarray(1, 33)), y: b64u(pub.subarray(33, 65)) };
}

describe('x509_hash 要求の KB-JWT aud', () => {
  it('KB-JWT の aud は prefix 付きの client_id になる', async () => {
    const verifier = makeJarSigner();
    const request = await fetchJAR(REQUEST_URI, {
      trustAnchors: verifier.anchors,
      now: NOW,
      fetchImpl: async () => new Response(signX509HashJar(verifier), { status: 200 }),
    });
    const sdJwt = createSdJwt(createPrivateKeySigner(ISSUER_KEY, 'ES256'), {
      vct: 'https://example.com/credentials/identity',
      issuer: 'did:example:issuer',
      cnf: { jwk: toJwk(getSecp256k1PublicKey(SESSION_KEY, false), 'secp256k1') },
      disclosureClaims: ['name'],
      claims: { name: 'Alice', sub: 'did:example:agent' },
      salts: { name: 'salt-name' },
    });
    const template = buildVPTokenTemplate(request, {
      format: 'vc+sd-jwt',
      sdJwt,
      disclosedClaims: ['name'],
      alg: SESSION_ALG,
      iatSeconds: NOW,
    });
    expect(template.payload.aud).toBe(x509HashClientId(verifier.rp.der));
    expect(String(template.payload.aud).startsWith('x509_hash:')).toBe(true);
  });
});
