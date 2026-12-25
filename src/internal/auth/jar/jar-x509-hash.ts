/**
 * `x509_hash` Client Identifier Prefix の JAR 署名者束縛（OID4VP 1.0 Final §5.9.3 / HAIP 1.0 §5）。
 *
 * `client_id` は `x509_hash:<base64url(SHA-256(DER(x5c[0])))>`。この形式の `client_id` には origin も
 * 名前も無いので、URL 型の束縛（`jar-identity-binding.ts` の `iss == client_id` と SAN origin ==
 * `client_id` origin == `response_uri` origin）は**課さない**。代わりに次の束縛が Verifier を決める。
 *
 * 1. `client_id` の hash が形式（base64url・パディングなし・SHA-256 の 32 バイト = 43 文字）を満たし、
 *    x5c リーフ証明書 DER の SHA-256 と一致する（本モジュール）
 * 2. リーフ証明書の秘密鍵による JWS 署名（`jar-signature.ts`）
 * 3. リーフから Trust Anchor までのチェーン（`jar-trust-evaluation.ts`）
 *
 * 加えて HAIP の MUST を Wallet 側で強制する。
 * - 署名に使うリーフが**自己署名**なら、Wallet の Trust Anchor 一覧に登録済みでも拒否する
 *   （`chain.ts` は登録済みの自己署名リーフを Trust Anchor 自身として到達とみなすが、この経路では通さない）。
 * - `x5c` に Trust Anchor 自身（Wallet の一覧にある証明書）が含まれていれば拒否する。
 * 判定は後続の署名付きメタデータ・Status List Token と共通の `trust/x509/self-signed.ts`。
 *
 * `iss` は存在しても無視する（OID4VP §5）。`response_uri` は既定では origin 一致を課さないが、公開 https の
 * 宛先であることは要求する（`parseVerifiedJarRequest` の `assertResponseUriIsSafe` と同じ検査を署名検証の
 * 段で先に行う）。OID4VP 1.0 §5.9.3 と HAIP は `x509_hash` に origin 一致を求めておらず、既定で締めると
 * `response_uri` を別ホストに置く正当な Verifier を壊すため、呼び出し側が
 * `bindX509HashResponseUriToSanOrigin: true`（`JarTrustOptions`）を渡したときだけ、`response_uri` の origin を
 * リーフ証明書の SubjectAltName（URI）の origin に縛る（SAN URI が無ければ拒否する）。
 * `client_id` / `response_uri` / このオプションは own 限定で読む。
 *
 * セキュリティ上の注意: 失敗は固定の `reason` の 8030 に正規化し、証明書本文・DN・hash の値を載せない。
 */

import { sha256 } from '@noble/hashes/sha2.js';
import { base64urlnopad } from '@scure/base';
import { isPublicHttpsUrl } from '../../http/public-https-url.js';
import { comparableOrigin } from '../../https-url.js';
import { isNonBlankString } from '../../prototype-safety/non-empty-string.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import type { QtspServiceCertificate } from '../../trust/etsi-tsl/index.js';
import { parseRpAccessCertificate } from '../../trust/rp-access/index.js';
import {
  classifyTrustAnchorHygiene,
  isListedTrustAnchor,
  type TrustAnchorHygieneViolation,
  type X5cChain,
} from '../../trust/x509/index.js';
import { type VerifierIdentification, X509_HASH_PREFIX } from '../request-common.js';
import { jarFailure } from './jar-failure.js';
import { subjectAltNameOrigin } from './jar-identity-binding.js';

/** SHA-256 の 32 バイトを base64url（パディングなし）で表した文字列。 */
const X509_HASH_PATTERN = /^[A-Za-z0-9_-]{43}$/;

/** Request Object の `client_id` が `x509_hash:` で始まるか（形式の正否はここでは見ない）。 */
export function isX509HashClientId(clientId: unknown): clientId is string {
  return typeof clientId === 'string' && clientId.startsWith(X509_HASH_PREFIX);
}

/**
 * `x509_hash` の束縛のうち、Trust Anchor 評価・署名検証より前に確かめられるものを検査する。
 *
 * @param clientId `x509_hash:` で始まることが確認済みの Request Object の `client_id`。
 * @returns `client_id` の hash（`x509_hash:` 以降。検証済み）。
 * @throws 形式不正 / hash 不一致 / deep link の `client_id` 不一致 / 自己署名リーフ / `x5c` への
 *         Trust Anchor 混入 / `response_uri` が公開 https でない場合（8030）。`bindX509HashResponseUriToSanOrigin`
 *         が `true` のとき、リーフに SAN URI が無い / `response_uri` の origin が SAN URI の origin と違う場合も 8030。
 */
export async function requireX509HashBinding(
  clientId: string,
  payload: object,
  chain: X5cChain,
  anchors: readonly QtspServiceCertificate[],
  options: object,
): Promise<string> {
  const hash = requireX509HashMatch(clientId, chain.leafDer);
  const expectedClientId = ownProperty<unknown>(options, 'expectedClientId');
  if (isNonBlankString(expectedClientId) && expectedClientId !== clientId) {
    // deep link の相手と署名した相手が違う。
    throw jarFailure('jar_client_id_mismatch');
  }
  const responseUri = ownProperty<unknown>(payload, 'response_uri');
  if (!isNonBlankString(responseUri) || !isPublicHttpsUrl(responseUri)) {
    throw jarFailure('jar_response_uri_not_public');
  }
  if (ownProperty<unknown>(options, 'bindX509HashResponseUriToSanOrigin') === true) {
    requireResponseUriOriginMatchesSan(responseUri, chain.leafDer);
  }
  await requireNoTrustAnchorHygieneViolation(chain, anchors);
  return hash;
}

/**
 * `client_id` の hash が形式を満たし、x5c リーフ証明書 DER の SHA-256 と一致することを確かめる。
 *
 * @param clientId `x509_hash:` で始まることが確認済みの `client_id`。
 * @returns `client_id` の hash（`x509_hash:` 以降）。
 * @throws 形式不正 / 不一致の場合（8030）。
 */
export function requireX509HashMatch(clientId: string, leafDer: Uint8Array): string {
  const hash = clientId.slice(X509_HASH_PREFIX.length);
  if (!X509_HASH_PATTERN.test(hash)) {
    throw jarFailure('jar_x509_hash_malformed');
  }
  // base64url は大文字小文字を区別する。文字列の完全一致で比べる。
  if (hash !== base64urlnopad.encode(sha256(leafDer))) {
    throw jarFailure('jar_x509_hash_mismatch');
  }
  return hash;
}

/** `response_uri` の origin（scheme・host・port）がリーフの SAN URI の origin と一致することを確かめる。 */
function requireResponseUriOriginMatchesSan(responseUri: string, leafDer: Uint8Array): void {
  const sanOrigin = subjectAltNameOrigin(leafDer);
  if (sanOrigin === undefined) {
    throw jarFailure('jar_x509_hash_san_origin_missing');
  }
  if (comparableOrigin(responseUri) !== sanOrigin) {
    throw jarFailure('jar_x509_hash_response_uri_origin_mismatch');
  }
}

/**
 * リーフの自己署名・`x5c` への Trust Anchor 混入を拒否する（HAIP 1.0 §5）。
 *
 * 混入の比較先は `trustAnchors` の**全件**で、`granted` でないサービス証明書も含む（信頼の判定ではなく
 * 「`x5c` に載せてはならない証明書」の列挙なので、広く取るほど拒否側＝安全側に倒れる）。比較先は
 * `trustAnchors` だけで、`federationTrustAnchor` / `arfTrustAnchor` のみの構成（`trustAnchors` が空）では
 * 混入を検査できない（自己署名リーフの拒否は影響を受けない）。
 */
export async function requireNoTrustAnchorHygieneViolation(
  chain: X5cChain,
  anchors: readonly QtspServiceCertificate[],
): Promise<void> {
  const anchorsDer = anchors.flatMap((anchor) => {
    const certDer = ownProperty<Uint8Array>(anchor, 'certDer');
    return certDer instanceof Uint8Array ? [certDer] : [];
  });
  let violation: TrustAnchorHygieneViolation | undefined;
  try {
    violation = await classifyTrustAnchorHygiene(chain.leafDer, anchorsDer);
  } catch {
    // リーフが DER として解釈できない。自己署名かどうかを確かめられない証明書を通さない。
    throw jarFailure('invalid_x5c');
  }
  if (violation === 'self_signed') {
    throw jarFailure('jar_x509_hash_self_signed_leaf');
  }
  if (
    violation === 'trust_anchor' ||
    chain.intermediatesDer.some((der) => isListedTrustAnchor(der, anchorsDer))
  ) {
    throw jarFailure('jar_x509_hash_trust_anchor_in_x5c');
  }
}

/**
 * 署名検証を通った `x509_hash` 要求の Verifier 識別情報（identity と hash）を作る。
 *
 * identity は法人名・法人識別子のどちらかが証明書から取れたときだけ載せる。取れなければ hash のみ。
 */
export function x509HashVerifierIdentification(
  hash: string,
  leafDer: Uint8Array,
): VerifierIdentification {
  try {
    const { identity } = parseRpAccessCertificate(leafDer);
    if (identity.legalName !== '' || identity.legalId !== '') {
      return { clientIdPrefix: 'x509_hash', x509Hash: hash, identity };
    }
  } catch {
    // 署名検証を通ったリーフはパースできるはずだが、識別情報が取れないことは拒否の理由にしない。
  }
  return { clientIdPrefix: 'x509_hash', x509Hash: hash };
}
