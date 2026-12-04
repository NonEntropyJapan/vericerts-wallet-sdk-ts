/**
 * `x509_hash` Client Identifier Prefix の JAR テストフィクスチャ。
 *
 * `client_id` は `x509_hash:` + base64url(SHA-256(DER(x5c[0])))（OID4VP 1.0 §5.9.3）。証明書と鍵の
 * 組み立ては `jar-fixtures.ts` / `trust/rp-access/__tests__/fixtures.ts` を再利用する（作り方を
 * 2 通りに分けない）。
 */

import { expect } from 'bun:test';
import { sha256 } from '@noble/hashes/sha2.js';
import { base64urlnopad } from '@scure/base';
import { ErrorCodes, type VericertsError } from '../../../../errors.js';
import {
  makeRpCertificate,
  type RpCertFixture,
} from '../../../../trust/rp-access/__tests__/fixtures.js';
import { type JarSigner, jarClaims, makeJarSigner, signJar, toX5cEntry } from '../jar-fixtures.js';

/** 検証基準時刻（Unix 秒）。実時計を使わず、証明書の有効期間（±1 日）の内側に固定する。 */
export const NOW = Math.floor(Date.now() / 1000);

/** `x509_hash` の `response_uri`（`client_id` には origin が無いので任意の公開 https で良い）。 */
export const HASH_RESPONSE_URI = 'https://verifier.example.com/callback';

/** `x509_hash:` 以降の値（リーフ DER の SHA-256 の base64url・パディングなし）。 */
export function x509HashOf(der: Uint8Array): string {
  return base64urlnopad.encode(sha256(der));
}

/** `x509_hash:<hash>` 形式の `client_id`。 */
export function x509HashClientId(der: Uint8Array): string {
  return `x509_hash:${x509HashOf(der)}`;
}

/**
 * `x509_hash` の JAR ペイロード。`iss` は既定で載せない（OID4VP §5 は載っていても無視する）。
 * `overrides` の値が `undefined` のキーはクレームごと外す。
 */
export function x509HashClaims(
  leafDer: Uint8Array,
  overrides?: Record<string, unknown>,
): Record<string, unknown> {
  const { iss: _iss, ...base } = jarClaims();
  const claims: Record<string, unknown> = {
    ...base,
    client_id: x509HashClientId(leafDer),
    response_uri: HASH_RESPONSE_URI,
    exp: NOW + 300,
    ...overrides,
  };
  return Object.fromEntries(Object.entries(claims).filter(([, value]) => value !== undefined));
}

/** `x509_hash` の署名済み JAR（`x5c` は既定でリーフのみ）。 */
export function signX509HashJar(
  signer: JarSigner,
  opts?: {
    readonly claims?: Record<string, unknown>;
    readonly header?: Record<string, unknown>;
    readonly omitX5c?: boolean;
  },
): string {
  return signJar(signer, {
    claims: opts?.claims ?? x509HashClaims(signer.rp.der),
    ...(opts?.header !== undefined ? { header: opts.header } : {}),
    ...(opts?.omitX5c === true ? { omitX5c: true } : {}),
  });
}

/** ルート CA → 中間 CA → リーフの 3 段チェーン（x5c は `[リーフ, 中間]`）。Trust Anchor はルート。 */
export function makeIntermediateSigner(): JarSigner & { readonly intermediate: RpCertFixture } {
  const base = makeJarSigner();
  const intermediate = makeRpCertificate({
    subject: { organizationName: 'Test Intermediate CA', country: 'DE' },
    kind: 'ec',
    ca: true,
    serial: 200,
    issuer: { name: base.ca.subjectName, privateKey: base.ca.privateKey, kind: 'ec' },
  });
  const leaf = makeRpCertificate({
    subject: { organizationName: 'Intermediate Verifier', country: 'DE' },
    kind: 'ec',
    serial: 201,
    issuer: { name: intermediate.subjectName, privateKey: intermediate.privateKey, kind: 'ec' },
  });
  return { ...base, rp: leaf, intermediate };
}

/** `x5c` ヘッダ（標準 base64）を組む。 */
export function x5cOf(...ders: readonly Uint8Array[]): { x5c: string[] } {
  return { x5c: ders.map(toX5cEntry) };
}

/** `8030` かつ固定 `reason` で拒否され、証明書本文・DN を `context` に載せていないことを確かめる。 */
export async function expectReason(promise: Promise<unknown>, reason: string): Promise<void> {
  try {
    await promise;
  } catch (err) {
    const error = err as VericertsError;
    expect(error.code).toBe(ErrorCodes.OID4VP_REQUEST_PARSE_FAILED);
    expect(error.context).toMatchObject({ reason });
    // 証明書本文・DN を載せない（reason だけ）。
    expect(JSON.stringify(error.context)).not.toContain('Example Verifier');
    return;
  }
  throw new Error('should have thrown');
}
