/**
 * 署名付き Credential Issuer Metadata の検証失敗（OID4VCI 1.0 §12.2.3 / HAIP §4.1・§7 / #4086）。
 *
 * 信頼を確立できない署名付き Metadata は、`prefer` でも `require` でも `3004` で拒否する。
 * 平文 JSON への取り直し・再取得はしない（取得 = `fetchImpl` の呼び出しは 1 回）。`reason` は固定値で、
 * 署名や証明書の不備（`signed_metadata_invalid`）と信頼の確立不能（`signed_metadata_untrusted`）を分ける。
 * Trust Anchor が空・未設定のまま署名付きが返った場合も実行時に `signed_metadata_untrusted`。
 */

import { describe, expect, test } from 'bun:test';
import { ErrorCodes, VericertsError } from '../../../../errors.js';
import type { QtspServiceCertificate } from '../../../../trust/etsi-tsl/index.js';
import { makeRpCertificate } from '../../../../trust/rp-access/__tests__/fixtures.js';
import { withUnsupportedSignatureAlg } from '../../../../trust/x509/__tests__/unsupported-alg-cert.js';
import { createSignedMetadataFetcher } from '../signed-metadata.js';
import { ISSUER } from './issuance-fixtures.js';
import {
  es256SignerOf,
  makeMetadataChain,
  NOW,
  signedMetadataClaims,
  signedMetadataStub,
  signMetadata,
} from './signed-metadata-fixtures.js';

const INVALID = 'signed_metadata_invalid';
const UNTRUSTED = 'signed_metadata_untrusted';

/** 1 ケース分の入力（署名付き JWT と、Wallet が持つ Trust Anchor・基準時刻）。 */
interface Scenario {
  readonly jwt: string;
  readonly anchors: readonly QtspServiceCertificate[] | undefined;
  readonly now?: number;
}

/** 検証に落ちる署名付き Metadata の作り方（`reason` が期待する分類）。 */
const SCENARIOS: { name: string; reason: string; build: () => Scenario }[] = [
  {
    name: 'typ が openidvci-issuer-metadata+jwt でない',
    reason: INVALID,
    build: () => {
      const fx = makeMetadataChain();
      return { jwt: signMetadata(fx, { header: { typ: 'JWT' } }), anchors: fx.anchors };
    },
  },
  {
    name: 'typ が無い',
    reason: INVALID,
    build: () => {
      const fx = makeMetadataChain();
      return { jwt: signMetadata(fx, { header: { typ: undefined } }), anchors: fx.anchors };
    },
  },
  {
    name: 'alg=none',
    reason: INVALID,
    build: () => {
      const fx = makeMetadataChain();
      return { jwt: signMetadata(fx, { header: { alg: 'none' } }), anchors: fx.anchors };
    },
  },
  {
    name: 'alg=HS256（MAC）',
    reason: INVALID,
    build: () => {
      const fx = makeMetadataChain();
      return { jwt: signMetadata(fx, { header: { alg: 'HS256' } }), anchors: fx.anchors };
    },
  },
  {
    name: 'x5c が無い',
    reason: INVALID,
    build: () => {
      const fx = makeMetadataChain();
      return { jwt: signMetadata(fx, { x5c: undefined }), anchors: fx.anchors };
    },
  },
  {
    name: 'x5c が配列でない',
    reason: INVALID,
    build: () => {
      const fx = makeMetadataChain();
      const x5c = 'AAAA' as unknown as readonly string[];
      return { jwt: signMetadata(fx, { x5c }), anchors: fx.anchors };
    },
  },
  {
    name: 'leaf の鍵と無関係な鍵で署名されている（署名不一致）',
    reason: INVALID,
    build: () => {
      const fx = makeMetadataChain();
      const other = es256SignerOf(makeRpCertificate({ subject: {}, kind: 'ec' }).privateKey);
      return { jwt: signMetadata(fx, { signer: other }), anchors: fx.anchors };
    },
  },
  {
    name: 'leaf の鍵が P-256 でない（RSA）',
    reason: INVALID,
    build: () => {
      const fx = makeMetadataChain({ leafKind: 'rsa' });
      return { jwt: signMetadata(fx), anchors: fx.anchors };
    },
  },
  {
    name: 'sub が取得元の Credential Issuer Identifier と違う',
    reason: INVALID,
    build: () => {
      const fx = makeMetadataChain();
      const claims = signedMetadataClaims({ sub: 'https://other.example.eu' });
      return { jwt: signMetadata(fx, { claims }), anchors: fx.anchors };
    },
  },
  {
    name: 'sub が無い',
    reason: INVALID,
    build: () => {
      const fx = makeMetadataChain();
      const claims = signedMetadataClaims({ sub: undefined });
      return { jwt: signMetadata(fx, { claims }), anchors: fx.anchors };
    },
  },
  {
    name: 'iat が無い',
    reason: INVALID,
    build: () => {
      const fx = makeMetadataChain();
      const claims = signedMetadataClaims({ iat: undefined });
      return { jwt: signMetadata(fx, { claims }), anchors: fx.anchors };
    },
  },
  {
    name: 'exp が過ぎている',
    reason: INVALID,
    build: () => {
      const fx = makeMetadataChain();
      const claims = signedMetadataClaims({ exp: NOW - 1 });
      return { jwt: signMetadata(fx, { claims }), anchors: fx.anchors };
    },
  },
  {
    name: 'exp が数値でない',
    reason: INVALID,
    build: () => {
      const fx = makeMetadataChain();
      const claims = signedMetadataClaims({ exp: 'soon' });
      return { jwt: signMetadata(fx, { claims }), anchors: fx.anchors };
    },
  },
  {
    name: '本文が JWS として読めない',
    reason: INVALID,
    build: () => ({ jwt: 'not-a-jwt', anchors: makeMetadataChain().anchors }),
  },
  {
    name: 'Trust Anchor が空',
    reason: UNTRUSTED,
    build: () => ({ jwt: signMetadata(makeMetadataChain()), anchors: [] }),
  },
  {
    name: 'Trust Anchor が未設定',
    reason: UNTRUSTED,
    build: () => ({ jwt: signMetadata(makeMetadataChain()), anchors: undefined }),
  },
  {
    name: 'Trust Anchor が granted でない',
    reason: UNTRUSTED,
    build: () => {
      const fx = makeMetadataChain();
      return {
        jwt: signMetadata(fx),
        anchors: fx.anchors.map((anchor) => ({ ...anchor, granted: false })),
      };
    },
  },
  {
    name: 'チェーンが Wallet の Trust Anchor に届かない',
    reason: UNTRUSTED,
    build: () => ({ jwt: signMetadata(makeMetadataChain()), anchors: makeMetadataChain().anchors }),
  },
  {
    name: 'x5c に Trust Anchor の証明書を含む（HAIP §4.1 の MUST NOT）',
    reason: UNTRUSTED,
    build: () => {
      const fx = makeMetadataChain();
      const x5c = [...fx.x5c, Buffer.from(fx.ca.der).toString('base64')];
      return { jwt: signMetadata(fx, { x5c }), anchors: fx.anchors };
    },
  },
  {
    name: 'leaf が自己署名で、Trust Anchor 一覧にも載っている（一覧一致は免罪にならない）',
    reason: UNTRUSTED,
    build: () => {
      const leaf = makeRpCertificate({ subject: {}, kind: 'ec', origin: ISSUER });
      const fx = {
        x5c: [Buffer.from(leaf.der).toString('base64')],
        signer: es256SignerOf(leaf.privateKey),
      };
      return { jwt: signMetadata(fx), anchors: [{ certDer: leaf.der, granted: true }] };
    },
  },
  {
    name: 'leaf が署名アルゴリズム未対応（SHA-384 系）の自己発行で、Trust Anchor 一覧に載っている',
    reason: UNTRUSTED,
    build: () => {
      const leaf = makeRpCertificate({ subject: {}, kind: 'ec', origin: ISSUER });
      const der = withUnsupportedSignatureAlg(leaf.der);
      const fx = {
        x5c: [Buffer.from(der).toString('base64')],
        signer: es256SignerOf(leaf.privateKey),
      };
      return { jwt: signMetadata(fx), anchors: [{ certDer: der, granted: true }] };
    },
  },
  {
    name: 'leaf が自己署名で、一覧に無い',
    reason: UNTRUSTED,
    build: () => {
      const leaf = makeRpCertificate({ subject: {}, kind: 'ec', origin: ISSUER });
      const fx = {
        x5c: [Buffer.from(leaf.der).toString('base64')],
        signer: es256SignerOf(leaf.privateKey),
      };
      return { jwt: signMetadata(fx), anchors: makeMetadataChain().anchors };
    },
  },
  {
    name: 'leaf の SAN が sub と一致しない',
    reason: UNTRUSTED,
    build: () => {
      const fx = makeMetadataChain({ san: 'https://other.example.eu' });
      return { jwt: signMetadata(fx), anchors: fx.anchors };
    },
  },
  {
    name: 'leaf の dNSName がワイルドカード',
    reason: UNTRUSTED,
    build: () => {
      const fx = makeMetadataChain({ san: null, dnsNames: ['*.example.eu'] });
      return { jwt: signMetadata(fx), anchors: fx.anchors };
    },
  },
  {
    name: 'leaf が期限切れ',
    reason: UNTRUSTED,
    build: () => {
      const fx = makeMetadataChain({ leafNotAfter: new Date(Date.now() - 3_600_000) });
      return { jwt: signMetadata(fx), anchors: fx.anchors };
    },
  },
  {
    name: '基準時刻が証明書の有効期間の外',
    reason: UNTRUSTED,
    build: () => {
      const fx = makeMetadataChain();
      return { jwt: signMetadata(fx), anchors: fx.anchors, now: NOW + 5 * 86_400 };
    },
  },
];

/** 失敗した `VericertsError`（投げなければ失敗）。 */
async function failureOf(run: () => Promise<unknown>): Promise<VericertsError> {
  try {
    await run();
  } catch (e) {
    expect(e).toBeInstanceOf(VericertsError);
    return e as VericertsError;
  }
  throw new Error('should throw');
}

describe.each(['prefer', 'require'] as const)('署名付き Metadata の検証失敗（%s）', (policy) => {
  test.each(SCENARIOS)('$name は 3004 で拒否し、平文へ取り直さない', async ({ build, reason }) => {
    const scenario = build();
    // 取得は 1 回だけ（平文 JSON へ取り直せば呼び出し記録に残る）。
    const stub = signedMetadataStub(scenario.jwt);

    const error = await failureOf(() =>
      createSignedMetadataFetcher(
        {
          policy,
          issuerTrustAnchors: scenario.anchors,
        },
        () => scenario.now ?? NOW,
      )(ISSUER, stub.fetchImpl),
    );

    expect(error.code).toBe(ErrorCodes.ISSUER_COMMUNICATION_FAILED);
    expect(error.context).toEqual({ reason });
    expect(stub.calls).toHaveLength(1);
  });
});
