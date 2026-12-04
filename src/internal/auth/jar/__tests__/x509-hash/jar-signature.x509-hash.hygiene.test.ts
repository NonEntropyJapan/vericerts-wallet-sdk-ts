/**
 * `verifyJarSignature` の `x509_hash` 経路に課す HAIP 1.0 §5 の追加 MUST。
 *
 * - 要求に署名する証明書（x5c リーフ）は自己署名であってはならない。Wallet の Trust Anchor 一覧に
 *   登録済みでも拒否する（`chain.ts` の登録済み自己署名リーフ受理は x509_hash 経路では拒否側に倒す）。
 * - `x5c` に Trust Anchor の証明書を含めない（Wallet は含まれていれば拒否する）。
 * 判定は `trust/x509/self-signed.ts`（後続の署名付きメタデータ・Status List Token と共通）。
 */

import { describe, it } from 'bun:test';
import { makeRpCertificate } from '../../../../trust/rp-access/__tests__/fixtures.js';
import { withUnsupportedSignatureAlg } from '../../../../trust/x509/__tests__/unsupported-alg-cert.js';
import { verifyJarSignature } from '../../jar-signature.js';
import { CLIENT_ID, makeJarSigner, signJar, toX5cEntry } from '../jar-fixtures.js';
import {
  expectReason,
  makeIntermediateSigner,
  NOW,
  signX509HashJar,
  x5cOf,
} from './jar-x509-hash-fixtures.js';

const VERIFIER = makeJarSigner();
const TRUST = { trustAnchors: VERIFIER.anchors, now: NOW } as const;

describe('verifyJarSignature: x509_hash の HAIP 追加 MUST', () => {
  function selfSignedSigner(serial: number) {
    const selfSigned = makeRpCertificate({
      subject: { organizationName: 'Self Signed Verifier', country: 'DE' },
      kind: 'ec',
      origin: CLIENT_ID,
      serial,
    });
    return { ca: selfSigned, rp: selfSigned, kind: 'ec' as const, anchors: [] };
  }

  it('自己署名リーフは Trust Anchor 一覧に無ければ jar_x509_hash_self_signed_leaf', async () => {
    const signer = selfSignedSigner(310);
    await expectReason(
      verifyJarSignature(signX509HashJar(signer), { ...TRUST }),
      'jar_x509_hash_self_signed_leaf',
    );
  });

  it('自己署名リーフは Wallet の Trust Anchor 一覧に登録済みでも拒否する（登録は免罪にならない）', async () => {
    const signer = selfSignedSigner(311);
    const anchors = [{ certDer: signer.rp.der, granted: true }];
    await expectReason(
      verifyJarSignature(signX509HashJar({ ...signer, anchors }), {
        trustAnchors: anchors,
        now: NOW,
      }),
      'jar_x509_hash_self_signed_leaf',
    );
  });

  it('署名アルゴリズム未対応（SHA-384 系）の自己発行リーフも、登録済みでも jar_x509_hash_self_signed_leaf', async () => {
    const base = selfSignedSigner(312);
    const der = withUnsupportedSignatureAlg(base.rp.der);
    const anchors = [{ certDer: der, granted: true }];
    const signer = { ...base, rp: { ...base.rp, der }, anchors };
    await expectReason(
      verifyJarSignature(signX509HashJar(signer), { trustAnchors: anchors, now: NOW }),
      'jar_x509_hash_self_signed_leaf',
    );
  });

  it('x5c に Trust Anchor 自身が含まれていれば jar_x509_hash_trust_anchor_in_x5c', async () => {
    const jar = signX509HashJar(VERIFIER, { header: x5cOf(VERIFIER.rp.der, VERIFIER.ca.der) });
    await expectReason(verifyJarSignature(jar, TRUST), 'jar_x509_hash_trust_anchor_in_x5c');
  });

  it('中間 CA が Trust Anchor 一覧にある場合も（x5c に含めれば）拒否する', async () => {
    const signer = makeIntermediateSigner();
    const anchors = [{ certDer: signer.intermediate.der, granted: true }];
    const jar = signX509HashJar(signer, { header: x5cOf(signer.rp.der, signer.intermediate.der) });
    await expectReason(
      verifyJarSignature(jar, { trustAnchors: anchors, now: NOW }),
      'jar_x509_hash_trust_anchor_in_x5c',
    );
  });

  it('URL 型 client_id の経路は自己署名リーフ・Trust Anchor 混入の判定を受けない（従来どおり）', async () => {
    // x5c に Trust Anchor を足しても URL 型は従来どおり受理される（回帰: 既存経路は変えない）。
    await verifyJarSignature(
      signJar(VERIFIER, {
        header: { x5c: [toX5cEntry(VERIFIER.rp.der), toX5cEntry(VERIFIER.ca.der)] },
      }),
      TRUST,
    );
  });
});
