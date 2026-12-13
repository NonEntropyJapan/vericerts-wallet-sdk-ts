/**
 * `revokedSerials` が x5c の中間証明書にも効くこと（#45）。
 *
 * 中間 CA が失効しても、これまではリーフのシリアルしか照合しなかったため受理されていた。
 * `x509_hash` / URL 型 `client_id` の両方で `rp_cert_untrusted`（8030）になること、失効集合を渡さなければ
 * 従来どおり受理されること、判定キャッシュが古い「受理」を返さないことを固定する。
 */

import { describe, it } from 'bun:test';
import { createRpCertJudgmentCache } from '../../../../trust/rp-access/cache.js';
import { verifyJarSignature } from '../../jar-signature.js';
import { type ChainSigner, makeChainSigner } from '../jar-chain-fixtures.js';
import { signJar, toX5cEntry } from '../jar-fixtures.js';
import { expectReason, NOW, signX509HashJar, x509HashClaims } from './jar-x509-hash-fixtures.js';

const REJECTED = 'rp_cert_untrusted';

function x509HashJar(signer: ChainSigner): string {
  return signX509HashJar(signer, {
    claims: x509HashClaims(signer.rp.der),
    header: { x5c: signer.x5cChain.map((der) => toX5cEntry(der)) },
  });
}

/** URL 型 `client_id`（`iss == client_id`、SAN origin 一致）。 */
function urlJar(signer: ChainSigner): string {
  return signJar(signer, {
    header: { x5c: signer.x5cChain.map((der) => toX5cEntry(der)) },
  });
}

function trust(signer: ChainSigner, revoked?: readonly string[]) {
  return {
    trustAnchors: signer.anchors,
    now: NOW,
    ...(revoked === undefined ? {} : { revokedSerials: new Set(revoked) }),
  };
}

describe('x509_hash: 中間証明書の失効', () => {
  it('中間のシリアルを revokedSerials に入れると 8030 rp_cert_untrusted で拒否される', async () => {
    const signer = makeChainSigner(1);
    const jar = x509HashJar(signer);
    await verifyJarSignature(jar, trust(signer));
    await expectReason(verifyJarSignature(jar, trust(signer, ['c8'])), REJECTED);
  });

  it('リーフのシリアルを入れた場合は従来どおり拒否される', async () => {
    const signer = makeChainSigner(1);
    await expectReason(verifyJarSignature(x509HashJar(signer), trust(signer, ['fa'])), REJECTED);
  });

  it('revokedSerials を渡さなければ、中間があっても受理される（未確認のまま）', async () => {
    const signer = makeChainSigner(2);
    await verifyJarSignature(x509HashJar(signer), trust(signer));
  });

  it('無関係なシリアルだけの失効集合なら受理される', async () => {
    const signer = makeChainSigner(2);
    await verifyJarSignature(x509HashJar(signer), trust(signer, ['01', 'ff']));
  });

  it.each([
    ['ルートに近い中間', 'c8'],
    ['リーフに近い中間', 'c9'],
  ])('中間が複数: どれか 1 枚が失効していれば拒否される（%s）', async (_label, serial) => {
    const signer = makeChainSigner(2);
    await expectReason(verifyJarSignature(x509HashJar(signer), trust(signer, [serial])), REJECTED);
  });
});

describe('URL 型 client_id: 中間証明書の失効', () => {
  it('中間のシリアルを revokedSerials に入れると 8030 rp_cert_untrusted で拒否される', async () => {
    const signer = makeChainSigner(1);
    const jar = urlJar(signer);
    await verifyJarSignature(jar, trust(signer));
    await expectReason(verifyJarSignature(jar, trust(signer, ['c8'])), REJECTED);
  });

  it('revokedSerials を渡さなければ受理される', async () => {
    const signer = makeChainSigner(1);
    await verifyJarSignature(urlJar(signer), trust(signer));
  });
});

describe('rpCertJudgmentCache: 中間の失効', () => {
  it('中間のシリアルを足した呼び出しで、古い「受理」がキャッシュから返らない', async () => {
    const signer = makeChainSigner(1);
    const jar = x509HashJar(signer);
    const cache = createRpCertJudgmentCache();
    const withCache = (revoked?: readonly string[]) => ({
      ...trust(signer, revoked),
      rpCertJudgmentCache: cache,
    });

    await verifyJarSignature(jar, withCache(['01'])); // 受理がキャッシュされる
    await verifyJarSignature(jar, withCache(['01'])); // ヒットしても受理
    await expectReason(verifyJarSignature(jar, withCache(['01', 'c8'])), REJECTED);
    // 失効が効いた後でも、元の失効集合の受理は別エントリとして残る。
    await verifyJarSignature(jar, withCache(['01']));
  });
});
