/**
 * JAR 署名検証が、TSL 層で信頼できた leaf（RP Access Certificate）の認可スコープだけを取り出して
 * `PresentationRequest.rpAuthorizedScope` へ載せることの回帰テスト。
 *
 * 認可スコープは提示前の認可判定（`authorizeRequestedClaims`）の適用条件になる。TSL 層で信頼できない
 * 要求（OIDF / ARF 層のみ）にスコープが付くと RP Access Certificate を持たない要求まで判定対象になり、
 * 付くべき要求に付かないと認可が黙って外れる。どちらも取り違えないことを固定する。
 */

import { describe, expect, it } from 'bun:test';
import { withPollutedPrototypeAsync } from '../../../__tests__/prototype-pollution.fixtures.js';
import { ErrorCodes, type VericertsError } from '../../../errors.js';
import { spkiToBase64 } from '../../../trust/arf/__tests__/arf-fixtures.js';
import { parseCertificate } from '../../../trust/etsi-tsl/index.js';
import { createRpCertJudgmentCache } from '../../../trust/rp-access/index.js';
import { fetchJAR } from '../fetch-jar.js';
import { verifyJarSignatureOutcome } from '../jar-signature.js';
import { buildArfTrustAnchor } from './arf-trust-anchor-fixtures.js';
import {
  CLIENT_ID,
  type JarSigner,
  jarClaims,
  makeJarSigner,
  REQUEST_URI,
  signJar,
} from './jar-fixtures.js';

const SCOPE = {
  attributes: ['urn:eudi:pid:1:family_name'],
  purposes: ['identification'],
  categories: ['identification'],
};
const SCOPED = makeJarSigner({ scope: SCOPE });

function jarFetch(jwt: string) {
  return async () =>
    new Response(jwt, {
      status: 200,
      headers: { 'Content-Type': 'application/oauth-authz-req+jwt' },
    });
}

async function arfOnly(verifier: JarSigner) {
  const spki = parseCertificate(verifier.rp.der).spki;
  return buildArfTrustAnchor([{ id: CLIENT_ID, role: 'relying-party', spki: spkiToBase64(spki) }]);
}

describe('verifyJarSignatureOutcome: 認可スコープの取り出し', () => {
  it('TSL 層で信頼できた leaf の認可スコープを返す', async () => {
    const outcome = await verifyJarSignatureOutcome(signJar(SCOPED), {
      trustAnchors: SCOPED.anchors,
    });
    expect(outcome.rpAuthorizedScope).toEqual(SCOPE);
  });

  it('スコープ拡張を持たない leaf は「スコープ無し」ではなく空スコープを返す', async () => {
    const plain = makeJarSigner();
    const outcome = await verifyJarSignatureOutcome(signJar(plain), {
      trustAnchors: plain.anchors,
    });
    expect(outcome.rpAuthorizedScope).toEqual({
      attributes: [],
      purposes: [],
      categories: [],
    });
  });

  it('RP Cert 判定キャッシュのヒット時も同じスコープを返す', async () => {
    const options = {
      trustAnchors: SCOPED.anchors,
      rpCertJudgmentCache: createRpCertJudgmentCache(),
    };
    const first = await verifyJarSignatureOutcome(signJar(SCOPED), options);
    const second = await verifyJarSignatureOutcome(signJar(SCOPED), options);
    expect(first.rpAuthorizedScope).toEqual(SCOPE);
    expect(second.rpAuthorizedScope).toEqual(SCOPE);
  });

  it('ARF 層のみで信頼した leaf にはスコープを付けない（RP Access Certificate として検証していない）', async () => {
    const arfTrustAnchor = await arfOnly(SCOPED);
    const outcome = await verifyJarSignatureOutcome(signJar(SCOPED), {
      trustAnchors: [],
      arfTrustAnchor,
    });
    expect(Object.hasOwn(outcome, 'rpAuthorizedScope')).toBe(false);
  });
});

describe('fetchJAR: PresentationRequest への載せ方', () => {
  it('TSL 層で信頼できた要求は rpAuthorizedScope を持つ', async () => {
    const request = await fetchJAR(REQUEST_URI, {
      trustAnchors: SCOPED.anchors,
      fetchImpl: jarFetch(signJar(SCOPED)),
    });
    expect(request.rpAuthorizedScope).toEqual(SCOPE);
  });

  it('ARF 層のみで信頼した要求は rpAuthorizedScope のキーを持たない', async () => {
    const arfTrustAnchor = await arfOnly(SCOPED);
    const request = await fetchJAR(REQUEST_URI, {
      trustAnchors: [],
      arfTrustAnchor,
      fetchImpl: jarFetch(signJar(SCOPED)),
    });
    expect(Object.hasOwn(request, 'rpAuthorizedScope')).toBe(false);
  });

  it('Object.prototype の汚染値を verifier / rpAuthorizedScope / purpose に採らない', async () => {
    const arfTrustAnchor = await arfOnly(SCOPED);
    const polluted = { attributes: ['*'], purposes: [], categories: [] };
    const request = await withPollutedPrototypeAsync(
      {
        rpAuthorizedScope: polluted,
        verifier: { clientIdPrefix: 'x509_hash', x509Hash: 'x' },
      },
      () =>
        fetchJAR(REQUEST_URI, {
          trustAnchors: [],
          arfTrustAnchor,
          fetchImpl: jarFetch(signJar(SCOPED)),
        }),
    );
    expect(Object.hasOwn(request, 'rpAuthorizedScope')).toBe(false);
    expect(Object.hasOwn(request, 'verifier')).toBe(false);
    expect(Object.hasOwn(request, 'purpose')).toBe(false);
  });

  it('JAR の purpose クレームを request.purpose に載せ、未宣言ならキーを生やさない', async () => {
    const withPurpose = await fetchJAR(REQUEST_URI, {
      trustAnchors: SCOPED.anchors,
      fetchImpl: jarFetch(signJar(SCOPED, { claims: jarClaims({ purpose: 'identification' }) })),
    });
    const without = await fetchJAR(REQUEST_URI, {
      trustAnchors: SCOPED.anchors,
      fetchImpl: jarFetch(signJar(SCOPED)),
    });
    expect(withPurpose.purpose).toBe('identification');
    expect(Object.hasOwn(without, 'purpose')).toBe(false);
  });

  it('文字列でない purpose は未宣言へ丸めず 8030 で拒否する', async () => {
    const jar = signJar(SCOPED, {
      claims: jarClaims({ purpose: ['identification'] }),
    });
    try {
      await fetchJAR(REQUEST_URI, {
        trustAnchors: SCOPED.anchors,
        fetchImpl: jarFetch(jar),
      });
      throw new Error('should have thrown');
    } catch (err) {
      const error = err as VericertsError;
      expect(error.code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
      expect(error.context).toMatchObject({ reason: 'invalid_purpose' });
    }
  });
});
