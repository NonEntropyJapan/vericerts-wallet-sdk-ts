/**
 * Status List Token の `x5c` 鍵解決（HAIP 1.0 §6.1 / #4084）のテスト用フィクスチャ。
 *
 * CA・中間 CA・leaf の X.509 v3 証明書は `trust/rp-access` のテストビルダで本物の DER を作り、
 * leaf の秘密鍵で Status List Token に署名する。モック検証器は使わない（チェーン・SAN・署名の
 * どれかを素通りさせると、テストだけが緑のまま fail-open が残る）。
 *
 * HAIP の MUST NOT に沿い、**`x5c` は Trust Anchor を含めない**（`[leaf]` または `[leaf, 中間 CA]`）。
 * 含めた場合の拒否は個別のテストが `x5c` を組み替えて確かめる。
 */

import type { KeyObject } from 'node:crypto';
import { base64, base64urlnopad } from '@scure/base';
import { signCompactJws } from '../../../credential/vc/compact-jws.js';
import { decodeCompactJws } from '../../../credential/vc/jws.js';
import { type CredentialSigner, createPrivateKeySigner } from '../../../credential/vc/signer.js';
import type { QtspServiceCertificate } from '../../../trust/etsi-tsl/index.js';
import {
  makeRpCertificate,
  type RpCertFixture,
} from '../../../trust/rp-access/__tests__/fixtures.js';
import { StatusListManager } from '../../token-status-list.js';
import { ZERO_RANDOM } from '../fixed-random.js';

/** 参照元 VC の `iss`（leaf 証明書の URI SAN と揃う）。 */
export const ISSUER = 'https://issuer.example.eu';
/** Status List の URI（Token の `sub`）。 */
export const URI = 'https://issuer.example.eu/status/1';
/** 検証基準時刻（Unix 秒）。証明書の既定の有効期間（±1 日）の内側。実時計に依らず注入する。 */
export const NOW = Math.floor(Date.now() / 1000);

/** 生成した Trust Anchor・中間 CA・leaf・`x5c` 一式。 */
export interface StatusChainFixture {
  readonly ca: RpCertFixture;
  readonly leaf: RpCertFixture;
  /** `issuerTrustAnchors` に渡す Trust Anchor（CA の自己署名証明書）。 */
  readonly anchors: readonly QtspServiceCertificate[];
  /** `x5c`（標準 base64。Trust Anchor を含まない）。 */
  readonly x5c: readonly string[];
  /** leaf の秘密鍵で署名する ES256 署名器。 */
  readonly signer: CredentialSigner<'ES256'>;
}

/** {@link makeStatusChain} の入力。 */
export interface StatusChainOptions {
  /** CA と leaf の間に中間 CA を挟む（`x5c` は `[leaf, 中間]`）。 */
  readonly intermediate?: boolean;
  /** leaf の URI SAN。既定は {@link ISSUER}。`null` なら SAN を載せない。 */
  readonly san?: string | null;
  /** leaf の dNSName SAN。 */
  readonly dnsNames?: readonly string[];
  /** leaf の鍵種別。既定 `'ec'`（P-256）。`'rsa'` は鍵が P-256 でない場合の検証用。 */
  readonly leafKind?: 'ec' | 'rsa';
  readonly leafNotBefore?: Date;
  readonly leafNotAfter?: Date;
}

/** Node の EC 秘密鍵から生の 32 バイトスカラーを取り出す（SDK の署名器へ渡す形）。 */
export function rawPrivateKey(key: KeyObject): Uint8Array {
  const jwk = key.export({ format: 'jwk' }) as { d?: string };
  return base64urlnopad.decode(jwk.d as string);
}

/** 秘密鍵から ES256 署名器を作る。 */
export function es256SignerOf(key: KeyObject): CredentialSigner<'ES256'> {
  return createPrivateKeySigner(rawPrivateKey(key), 'ES256');
}

/** CA（Trust Anchor）→ [中間 CA →] leaf のチェーンを作る。 */
export function makeStatusChain(opts: StatusChainOptions = {}): StatusChainFixture {
  const ca = makeRpCertificate({ subject: { organizationName: 'Status CA' }, kind: 'ec' });
  const middle = opts.intermediate
    ? makeRpCertificate({
        subject: { organizationName: 'Status Intermediate CA' },
        kind: 'ec',
        ca: true,
        serial: 20,
        issuer: { name: ca.subjectName, privateKey: ca.privateKey, kind: 'ec' },
      })
    : undefined;
  const parent = middle ?? ca;
  const leaf = makeRpCertificate({
    subject: { organizationName: 'Status Issuer' },
    kind: opts.leafKind ?? 'ec',
    serial: 21,
    ...(opts.san === null ? {} : { origin: opts.san ?? ISSUER }),
    ...(opts.dnsNames === undefined ? {} : { dnsNames: opts.dnsNames }),
    ...(opts.leafNotBefore === undefined ? {} : { notBefore: opts.leafNotBefore }),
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

/** Status List（16 エントリ・1 ビット）。idx 1 だけ失効させる。 */
export const MANAGER = new StatusListManager({
  uri: URI,
  issuer: ISSUER,
  size: 16,
  bits: 1,
  randomBytes: ZERO_RANDOM,
});
// ZERO_RANDOM は未割当スロットの先頭を返すので、idx 0・1 を順に割り当てる（revoke は割当済み idx のみ）。
MANAGER.allocate();
MANAGER.allocate();
MANAGER.revoke(1);

/** 有効な参照（idx 0）と失効済みの参照（idx 1）。 */
export const VALID_REF = MANAGER.reference(0);
export const REVOKED_REF = MANAGER.reference(1);

/** {@link signStatusToken} の入力。 */
export interface SignStatusTokenOptions {
  /** `x5c` ヘッダ。`undefined` なら載せない（既定は `fx.x5c`）。 */
  readonly x5c?: readonly string[] | undefined;
  /** 署名器（既定は `fx.signer`）。 */
  readonly signer?: CredentialSigner<'ES256'>;
  /** 追加・上書きする JOSE ヘッダ。 */
  readonly header?: Record<string, unknown>;
}

/** `x5c` つきの Status List Token（`typ: statuslist+jwt`）に署名する。 */
export async function signStatusToken(
  fx: StatusChainFixture,
  opts: SignStatusTokenOptions = {},
): Promise<string> {
  const genuine = await MANAGER.issueToken(fx.signer, { iatSeconds: NOW });
  const { payload } = decodeCompactJws(genuine);
  const x5c = 'x5c' in opts ? opts.x5c : fx.x5c;
  return signCompactJws(
    { alg: 'ES256', typ: 'statuslist+jwt', ...(x5c === undefined ? {} : { x5c }), ...opts.header },
    payload,
    opts.signer ?? fx.signer,
  );
}
