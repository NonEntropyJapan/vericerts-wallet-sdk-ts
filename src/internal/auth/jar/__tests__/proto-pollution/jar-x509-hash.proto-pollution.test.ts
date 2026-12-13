/**
 * `x509_hash` 経路の `Object.prototype` 汚染耐性。
 *
 * `client_id` / `x5c` / `expectedClientId` / `trustAnchors` をプロトタイプ鎖で読むと、それらを**持たない**
 * 要求・ヘッダ・オプションが汚染値で束縛を満たしてしまう（hash 束縛が攻撃者の選んだ値に化ける）。
 */

import { describe, expect, it } from 'bun:test';
import { withPollutedPrototypeAsync } from '../../../../__tests__/prototype-pollution.fixtures.js';
import { verifyJarSignature } from '../../jar-signature.js';
import { makeJarSigner, signJar, toX5cEntry } from '../jar-fixtures.js';
import {
  expectReason,
  NOW,
  signX509HashJar,
  x509HashClaims,
  x509HashClientId,
} from '../x509-hash/jar-x509-hash-fixtures.js';

const VERIFIER = makeJarSigner();
const TRUST = { trustAnchors: VERIFIER.anchors, now: NOW } as const;
const LEAF = VERIFIER.rp.der;

describe('verifyJarSignature: x509_hash の Object.prototype 汚染', () => {
  it('client_id を持たない要求は汚染された client_id で x509_hash 経路に入らない', async () => {
    const claims = x509HashClaims(LEAF, { client_id: undefined });
    await withPollutedPrototypeAsync({ client_id: x509HashClientId(LEAF) }, async () => {
      await expectReason(
        verifyJarSignature(signJar(VERIFIER, { claims }), TRUST),
        'jar_iss_client_id_mismatch',
      );
    });
  });

  it('x5c を持たないヘッダは汚染された x5c を採用せず missing_x5c', async () => {
    await withPollutedPrototypeAsync({ x5c: [toX5cEntry(LEAF)] }, async () => {
      await expectReason(
        verifyJarSignature(signX509HashJar(VERIFIER, { omitX5c: true }), TRUST),
        'missing_x5c',
      );
    });
  });

  it('汚染された expectedClientId は deep link の client_id として扱わない（受理される）', async () => {
    await withPollutedPrototypeAsync(
      { expectedClientId: x509HashClientId(new Uint8Array([1])) },
      async () => {
        await verifyJarSignature(signX509HashJar(VERIFIER), TRUST);
      },
    );
  });

  it('汚染された trustAnchors は Trust Anchor として採用されず jar_trust_anchors_unconfigured', async () => {
    await withPollutedPrototypeAsync({ trustAnchors: VERIFIER.anchors }, async () => {
      await expectReason(
        verifyJarSignature(signX509HashJar(VERIFIER), { now: NOW } as never),
        'jar_trust_anchors_unconfigured',
      );
    });
  });

  it('汚染された bindX509HashResponseUriToSanOrigin はオプション未指定の呼び出しに効かない（別 origin の response_uri を従来どおり受理）', async () => {
    const portal = makeJarSigner({ origin: 'https://portal.example.com' });
    const claims = x509HashClaims(portal.rp.der, { response_uri: 'https://other.example.org/cb' });
    const jar = signX509HashJar(portal, { claims });
    await withPollutedPrototypeAsync({ bindX509HashResponseUriToSanOrigin: true }, async () => {
      await verifyJarSignature(jar, { trustAnchors: portal.anchors, now: NOW });
    });
    // 同じ JAR は、own プロパティで明示したときだけ拒否される（汚染値との差が検査の有無を示す）。
    await expectReason(
      verifyJarSignature(jar, {
        trustAnchors: portal.anchors,
        now: NOW,
        bindX509HashResponseUriToSanOrigin: true,
      }),
      'jar_x509_hash_response_uri_origin_mismatch',
    );
  });

  it('汚染後に元へ戻っている（他テストへ漏れない）', () => {
    expect(Object.hasOwn(Object.prototype, 'client_id')).toBe(false);
  });
});
