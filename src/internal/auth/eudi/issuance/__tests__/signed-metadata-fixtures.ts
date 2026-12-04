/**
 * 署名付き Credential Issuer Metadata（OID4VCI 1.0 §12.2.3 / HAIP §4.1・§7 / #4086）のテスト用フィクスチャ。
 *
 * CA・中間 CA・leaf の X.509 v3 証明書は `trust/rp-access` のテストビルダで本物の DER を作り、leaf の
 * 秘密鍵で Metadata JWT に ES256 署名する。モック検証器は使わない（チェーン・SAN・署名のどれかを素通り
 * させると、テストだけが緑のまま fail-open が残る）。
 *
 * HAIP §4.1 の MUST NOT に沿い、**`x5c` は Trust Anchor を含めない**（`[leaf]` または `[leaf, 中間 CA]`）。
 * 含めた場合の拒否は個別のテストが `x5c` を組み替えて確かめる。
 */

import type { KeyObject } from 'node:crypto';
import { base64, base64urlnopad } from '@scure/base';
import { signCompactJws } from '../../../../credential/vc/compact-jws.js';
import { type CredentialSigner, createPrivateKeySigner } from '../../../../credential/vc/signer.js';
import type { FetchLike } from '../../../../fetch-di.js';
import type { QtspServiceCertificate } from '../../../../trust/etsi-tsl/index.js';
import {
  makeRpCertificate,
  type RpCertFixture,
} from '../../../../trust/rp-access/__tests__/fixtures.js';
import { CREDENTIAL_URL, ISSUER, METADATA_URL } from './issuance-fixtures.js';

/** 検証基準時刻（Unix 秒）。証明書の既定の有効期間（±1 日）の内側。実時計に依らず注入する。 */
export const NOW = Math.floor(Date.now() / 1000);

/** 署名付き Metadata の `typ`（OID4VCI 1.0 §12.2.3）。 */
export const SIGNED_METADATA_TYP = 'openidvci-issuer-metadata+jwt';

/** 生成した Trust Anchor・中間 CA・leaf・`x5c` 一式。 */
export interface MetadataChainFixture {
  readonly ca: RpCertFixture;
  readonly leaf: RpCertFixture;
  /** `issuerTrustAnchors` に渡す Trust Anchor（CA の自己署名証明書）。 */
  readonly anchors: readonly QtspServiceCertificate[];
  /** `x5c`（標準 base64。Trust Anchor を含まない）。 */
  readonly x5c: readonly string[];
  /** leaf の秘密鍵で署名する ES256 署名器。 */
  readonly signer: CredentialSigner<'ES256'>;
}

/** {@link makeMetadataChain} の入力。 */
export interface MetadataChainOptions {
  /** CA と leaf の間に中間 CA を挟む（`x5c` は `[leaf, 中間]`）。 */
  readonly intermediate?: boolean;
  /** leaf の URI SAN。既定は {@link ISSUER}。`null` なら SAN を載せない。 */
  readonly san?: string | null;
  /** leaf の dNSName SAN。 */
  readonly dnsNames?: readonly string[];
  /** leaf の鍵種別。既定 `'ec'`（P-256）。`'rsa'` は ES256 で検証できない鍵の検証用。 */
  readonly leafKind?: 'ec' | 'rsa';
  readonly leafNotAfter?: Date;
}

/** Node の EC 秘密鍵から生の 32 バイトスカラーを取り出す（SDK の署名器へ渡す形）。 */
function rawPrivateKey(key: KeyObject): Uint8Array {
  const jwk = key.export({ format: 'jwk' }) as { d?: string };
  return base64urlnopad.decode(jwk.d as string);
}

/** 秘密鍵から ES256 署名器を作る。 */
export function es256SignerOf(key: KeyObject): CredentialSigner<'ES256'> {
  return createPrivateKeySigner(rawPrivateKey(key), 'ES256');
}

/** CA（Trust Anchor）→ [中間 CA →] leaf のチェーンを作る。 */
export function makeMetadataChain(opts: MetadataChainOptions = {}): MetadataChainFixture {
  const ca = makeRpCertificate({ subject: { organizationName: 'Metadata CA' }, kind: 'ec' });
  const middle = opts.intermediate
    ? makeRpCertificate({
        subject: { organizationName: 'Metadata Intermediate CA' },
        kind: 'ec',
        ca: true,
        serial: 20,
        issuer: { name: ca.subjectName, privateKey: ca.privateKey, kind: 'ec' },
      })
    : undefined;
  const parent = middle ?? ca;
  const leaf = makeRpCertificate({
    subject: { organizationName: 'Metadata Issuer' },
    kind: opts.leafKind ?? 'ec',
    serial: 21,
    ...(opts.san === null ? {} : { origin: opts.san ?? ISSUER }),
    ...(opts.dnsNames === undefined ? {} : { dnsNames: opts.dnsNames }),
    ...(opts.leafNotAfter === undefined ? {} : { notAfter: opts.leafNotAfter }),
    issuer: { name: parent.subjectName, privateKey: parent.privateKey, kind: 'ec' },
  });
  return {
    ca,
    leaf,
    anchors: [{ certDer: ca.der, granted: true }],
    x5c: [leaf.der, ...(middle === undefined ? [] : [middle.der])].map((der) => base64.encode(der)),
    // RSA leaf は P-256 署名器を作れないので、証明書と無関係な鍵で代用する（鍵解決が先に落ちる）。
    signer: es256SignerOf(
      opts.leafKind === 'rsa'
        ? makeRpCertificate({ subject: {}, kind: 'ec' }).privateKey
        : leaf.privateKey,
    ),
  };
}

/** 署名付き Metadata が運ぶ既定のクレーム（メタデータ項目はトップレベル。§12.2.3）。 */
export function signedMetadataClaims(
  overrides: Readonly<Record<string, unknown>> = {},
): Record<string, unknown> {
  return {
    sub: ISSUER,
    iat: NOW,
    credential_issuer: ISSUER,
    credential_endpoint: CREDENTIAL_URL,
    ...overrides,
  };
}

/** {@link signMetadata} の入力。 */
export interface SignMetadataOptions {
  /** `x5c` ヘッダ。`undefined` なら載せない（既定は `fx.x5c`）。 */
  readonly x5c?: readonly string[] | undefined;
  /** 署名器（既定は `fx.signer`）。 */
  readonly signer?: CredentialSigner<'ES256'>;
  /** 追加・上書きする JOSE ヘッダ。 */
  readonly header?: Record<string, unknown>;
  /** payload（既定は {@link signedMetadataClaims}）。 */
  readonly claims?: Record<string, unknown>;
}

/** `x5c` つきの署名付き Issuer Metadata（`typ: openidvci-issuer-metadata+jwt`）に署名する。 */
export function signMetadata(
  fx: Pick<MetadataChainFixture, 'x5c' | 'signer'>,
  opts: SignMetadataOptions = {},
): string {
  const x5c = 'x5c' in opts ? opts.x5c : fx.x5c;
  return signCompactJws(
    {
      alg: 'ES256',
      typ: SIGNED_METADATA_TYP,
      ...(x5c === undefined ? {} : { x5c }),
      ...opts.header,
    },
    opts.claims ?? signedMetadataClaims(),
    opts.signer ?? fx.signer,
  );
}

/** 署名付き Metadata の応答（`Content-Type: application/jwt`）。 */
export function jwtResponse(jwt: string, contentType = 'application/jwt'): Response {
  return new Response(jwt, { status: 200, headers: { 'Content-Type': contentType } });
}

/** 要求ヘッダまで記録するスタブ（`Accept` の確認用）。URL でルーティングする。 */
export interface RecordingFetch {
  readonly fetchImpl: FetchLike;
  readonly calls: { url: string; headers: Record<string, string> }[];
}

/** URL → 応答のルーティング表からスタブを作る。ルートに無い URL は 404。 */
export function recordingFetch(routes: Readonly<Record<string, () => Response>>): RecordingFetch {
  const calls: { url: string; headers: Record<string, string> }[] = [];
  const fetchImpl: FetchLike = (url, init) => {
    calls.push({ url, headers: init.headers });
    const route = Object.hasOwn(routes, url) ? routes[url] : undefined;
    return Promise.resolve(route === undefined ? new Response('', { status: 404 }) : route());
  };
  return { fetchImpl, calls };
}

/** Metadata の well-known URL だけが署名付き JWT を返すスタブ。 */
export function signedMetadataStub(jwt: string, contentType?: string): RecordingFetch {
  return recordingFetch({ [METADATA_URL]: () => jwtResponse(jwt, contentType) });
}
