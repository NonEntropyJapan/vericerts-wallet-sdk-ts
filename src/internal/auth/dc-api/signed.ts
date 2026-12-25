/**
 * DC API の署名付き要求の検証（Appendix A.3.2）。
 *
 * - signed: `data.request` のコンパクト JWS。
 * - multisigned: `data` 自体が JWS JSON Serialization（`{ payload, signatures: [{ protected, signature }] }`）。
 *   `client_id` は各署名の protected header にだけ置く。署名は、検証できる最初の 1 本を採用する。
 *
 * Client Identifier Prefix は `x509_hash` のみ受け付ける（HAIP 1.0 §5）。`origin:` は §5.9.3 により、
 * どの署名に現れても要求全体を拒否する。束縛は redirect 系の `x509_hash` と同じ（hash 一致・リーフの
 * 自己署名と `x5c` への Trust Anchor 混入の拒否・Trust Anchor 到達・リーフ鍵署名）で、`response_uri` に
 * 代わる束縛は `expected_origins` と呼び出し元 Origin の一致である。`iss` は無視する（§5）。
 *
 * `typ` は `oauth-authz-req+jwt` を必須にする（§5）。`exp` は OID4VP が要求しないため必須にせず、
 * 時刻クレームがあるときだけ検証する（再利用は `expected_origins` と `nonce` で呼び出し元に縛られる）。
 */

import { assertTimeClaims, CLOCK_SKEW_PROFILE } from '../../credential/time-claims.js';
import { decodeCompactJwsOrThrow } from '../../credential/vc/jws.js';
import { ErrorCodes, VericertsError } from '../../errors.js';
import { base64urlDecode, parseJson } from '../../identity/jwt/jwt-codec.js';
import { isNonBlankString } from '../../prototype-safety/non-empty-string.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import type { QtspServiceCertificate } from '../../trust/etsi-tsl/index.js';
import type { RpAuthorizedScope } from '../../trust/rp-access/index.js';
import { extractX5cChain } from '../../trust/x509/index.js';
import { jarFailure } from '../jar/jar-failure.js';
import { requireJarTrustAnchors } from '../jar/jar-signature.js';
import { requireFiniteNow, requireTrustedSignature } from '../jar/jar-trusted-signature.js';
import { requireSupportedAlg } from '../jar/jar-x5c.js';
import {
  isX509HashClientId,
  requireNoTrustAnchorHygieneViolation,
  requireX509HashMatch,
  x509HashVerifierIdentification,
} from '../jar/jar-x509-hash.js';
import type { VerifierIdentification } from '../request-common.js';
import { type DcApiRequestOptions, dcApiFailure } from './types.js';

/** `typ` の必須値（OID4VP 1.0 §5）。 */
const REQUEST_OBJECT_TYP = 'oauth-authz-req+jwt';

/** §5.9.3 が要求への使用を禁じる予約 Client Identifier Prefix。 */
export const ORIGIN_PREFIX = 'origin:';

/** multisigned の署名数の上限（署名ごとに証明書チェーンを検証するため、要求 1 件の仕事量を抑える）。 */
export const MAX_DC_API_SIGNATURES = 8;

/** 署名検証を通った要求。 */
export interface VerifiedDcApiRequestObject {
  readonly claims: Record<string, unknown>;
  readonly clientId: string;
  readonly verifier: VerifierIdentification;
  readonly rpAuthorizedScope?: RpAuthorizedScope;
}

/** 署名 1 本分の検証材料。 */
interface Signature {
  readonly header: Record<string, unknown>;
  readonly clientId: unknown;
  readonly signature: Uint8Array;
  readonly signingInput: Uint8Array;
}

/** `client_id` が `origin:` の要求を拒否する（§5.9.3）。 */
export function rejectOriginClientId(clientId: unknown): void {
  if (typeof clientId === 'string' && clientId.startsWith(ORIGIN_PREFIX)) {
    throw dcApiFailure('origin_client_id_prefix');
  }
}

/** 署名 1 本を検証し、その署名者を Verifier とする要求を返す。 */
async function verifySignatureEntry(
  entry: Signature,
  claims: Record<string, unknown>,
  anchors: readonly QtspServiceCertificate[],
  options: DcApiRequestOptions,
): Promise<VerifiedDcApiRequestObject> {
  // SDK は拡張ヘッダを 1 つも解釈しないので、`crit` を持つ署名は使えない（RFC 7515 §4.1.11）。
  if (Object.hasOwn(entry.header, 'crit')) {
    throw dcApiFailure('unsupported_critical_header');
  }
  if (ownProperty<unknown>(entry.header, 'typ') !== REQUEST_OBJECT_TYP) {
    throw jarFailure('jar_typ_mismatch');
  }
  const { clientId } = entry;
  if (!isNonBlankString(clientId)) {
    throw dcApiFailure('missing_client_id');
  }
  if (!isX509HashClientId(clientId)) {
    throw dcApiFailure('unsupported_client_id_prefix');
  }
  const certAlg = requireSupportedAlg(entry.header, options);
  const chain = extractX5cChain(entry.header);
  if (chain === undefined) {
    throw jarFailure('missing_x5c');
  }
  const x509Hash = requireX509HashMatch(clientId, chain.leafDer);
  await requireNoTrustAnchorHygieneViolation(chain, anchors);
  const rpAuthorizedScope = await requireTrustedSignature(entry, chain, certAlg, anchors, options);
  return {
    claims,
    clientId,
    verifier: x509HashVerifierIdentification(x509Hash, chain.leafDer),
    ...(rpAuthorizedScope !== undefined ? { rpAuthorizedScope } : {}),
  };
}

/** 署名に依らない payload の検査（時刻・`request` の入れ子・`expected_origins`）。 */
function requireClaimsForOrigin(
  claims: Record<string, unknown>,
  origin: string,
  options: DcApiRequestOptions,
): void {
  if (ownProperty<unknown>(claims, 'request') !== undefined) {
    throw dcApiFailure('nested_request_object');
  }
  const now = ownProperty<number>(options, 'now') ?? Math.floor(Date.now() / 1000);
  try {
    assertTimeClaims(claims, now, CLOCK_SKEW_PROFILE.vp);
  } catch {
    throw jarFailure('jar_request_expired');
  }
  const expected = ownProperty<unknown>(claims, 'expected_origins');
  if (!Array.isArray(expected) || expected.length === 0 || !expected.every(isNonBlankString)) {
    throw dcApiFailure('invalid_expected_origins');
  }
  if (!expected.includes(origin)) {
    throw dcApiFailure('origin_not_expected');
  }
}

/**
 * `openid4vp-v1-signed` の要求（`data.request`）を検証する。
 *
 * @throws 形式・署名・信頼・`client_id`・`expected_origins` の不備（VericertsError、code `8030`）。
 */
export async function verifySignedDcApiRequest(
  data: Record<string, unknown>,
  origin: string,
  options: DcApiRequestOptions,
): Promise<VerifiedDcApiRequestObject> {
  const anchors = requireJarTrustAnchors(options);
  requireFiniteNow(options);
  const jws = ownProperty<unknown>(data, 'request');
  if (!isNonBlankString(jws)) {
    throw dcApiFailure('missing_request_object');
  }
  const decoded = decodeCompactJwsOrThrow(jws, ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
  const clientId = ownProperty<unknown>(decoded.payload, 'client_id');
  rejectOriginClientId(clientId);
  const verified = await verifySignatureEntry(
    {
      header: decoded.header,
      clientId,
      signature: decoded.signature,
      signingInput: decoded.signingInput,
    },
    decoded.payload,
    anchors,
    options,
  );
  requireClaimsForOrigin(verified.claims, origin, options);
  return verified;
}

/** JWS JSON Serialization の `signatures[]` の 1 要素をデコードする。 */
function decodeSignature(value: unknown, payloadSegment: string): Signature {
  if (typeof value !== 'object' || value === null) {
    throw dcApiFailure('invalid_jws_json');
  }
  const protectedSegment = ownProperty<unknown>(value, 'protected');
  const signatureSegment = ownProperty<unknown>(value, 'signature');
  if (!isNonBlankString(protectedSegment) || !isNonBlankString(signatureSegment)) {
    throw dcApiFailure('invalid_jws_json');
  }
  const unprotected = ownProperty<unknown>(value, 'header');
  if (
    typeof unprotected === 'object' &&
    unprotected !== null &&
    (Object.hasOwn(unprotected, 'client_id') || Object.hasOwn(unprotected, 'verifier_info'))
  ) {
    throw dcApiFailure('parameter_outside_protected_header');
  }
  let header: Record<string, unknown>;
  let signature: Uint8Array;
  try {
    header = parseJson(base64urlDecode(protectedSegment));
    signature = base64urlDecode(signatureSegment);
  } catch {
    throw dcApiFailure('invalid_jws_json');
  }
  return {
    header,
    clientId: ownProperty<unknown>(header, 'client_id'),
    signature,
    signingInput: new TextEncoder().encode(`${protectedSegment}.${payloadSegment}`),
  };
}

/**
 * `openid4vp-v1-multisigned` の要求（JWS JSON Serialization）を検証する。
 *
 * 複数の署名は Verifier が別々の trust framework 向けに付けるもので、Wallet は信頼できる署名を 1 本
 * 使えばよい。検証できない署名は読み飛ばし、どれも通らなければ最後の失敗理由で拒否する。
 *
 * @throws 形式不備、または検証できる署名が無い場合（VericertsError、code `8030`）。
 */
export async function verifyMultiSignedDcApiRequest(
  data: Record<string, unknown>,
  origin: string,
  options: DcApiRequestOptions,
): Promise<VerifiedDcApiRequestObject> {
  const anchors = requireJarTrustAnchors(options);
  requireFiniteNow(options);
  const payloadSegment = ownProperty<unknown>(data, 'payload');
  const signatures = ownProperty<unknown>(data, 'signatures');
  if (
    !isNonBlankString(payloadSegment) ||
    !Array.isArray(signatures) ||
    signatures.length === 0 ||
    signatures.length > MAX_DC_API_SIGNATURES
  ) {
    throw dcApiFailure('invalid_jws_json');
  }
  let claims: Record<string, unknown>;
  try {
    claims = parseJson(base64urlDecode(payloadSegment));
  } catch {
    throw dcApiFailure('invalid_jws_json');
  }
  if (Object.hasOwn(claims, 'client_id') || Object.hasOwn(claims, 'verifier_info')) {
    throw dcApiFailure('parameter_outside_protected_header');
  }
  const entries = signatures.map((value) => decodeSignature(value, payloadSegment));
  for (const entry of entries) {
    rejectOriginClientId(entry.clientId);
  }

  let failure: VericertsError = dcApiFailure('unsupported_client_id_prefix');
  for (const entry of entries) {
    if (!isX509HashClientId(entry.clientId)) {
      continue;
    }
    let verified: VerifiedDcApiRequestObject;
    try {
      verified = await verifySignatureEntry(entry, claims, anchors, options);
    } catch (error) {
      if (!(error instanceof VericertsError)) {
        throw error;
      }
      failure = error;
      continue;
    }
    requireClaimsForOrigin(claims, origin, options);
    return verified;
  }
  throw failure;
}
