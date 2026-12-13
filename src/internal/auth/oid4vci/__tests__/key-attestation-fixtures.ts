/**
 * Key Attestation（`key-attestation+jwt`）のテスト用フィクスチャ。
 *
 * SDK は署名を検証しない（Issuer の責務）ので、署名セグメントは固定の文字列でよい。一方 `x5c` は**本物の
 * X.509 DER** を使う: 末尾が自己署名かどうかの判定（`isSelfSignedCertificateSync`）を素通りさせると、テストだけが
 * 緑のまま fail-open が残るため。
 */

import { base64, base64urlnopad } from '@scure/base';
import type { PublicKeyJwk } from '../../../identity/did.js';
import { makeRpCertificate } from '../../../trust/rp-access/__tests__/fixtures.js';

const ca = makeRpCertificate({ subject: { organizationName: 'Wallet Provider CA' }, kind: 'ec' });
const leaf = makeRpCertificate({
  subject: { organizationName: 'Wallet Provider' },
  kind: 'ec',
  issuer: { name: ca.subjectName, privateKey: ca.privateKey, kind: 'ec' },
});

/** 自己署名でない証明書だけの `x5c`（leaf は CA が署名した証明書。Trust Anchor を含まない）。 */
export const VALID_X5C: readonly string[] = [base64.encode(leaf.der)];

/** 末尾が自己署名（= Trust Anchor を含む）`x5c`。 */
export const SELF_SIGNED_LAST_X5C: readonly string[] = [
  base64.encode(leaf.der),
  base64.encode(ca.der),
];

/** 末尾が自己署名の単独証明書の `x5c`。 */
export const SELF_SIGNED_ONLY_X5C: readonly string[] = [base64.encode(ca.der)];

function segment(value: unknown): string {
  return base64urlnopad.encode(new TextEncoder().encode(JSON.stringify(value)));
}

/** Key Attestation の部品。`null` を指したメンバは JSON から省く。 */
export interface KeyAttestationParts {
  readonly header?: Readonly<Record<string, unknown>>;
  readonly payload?: Readonly<Record<string, unknown>>;
}

function applyOverrides(
  base: Record<string, unknown>,
  overrides: Readonly<Record<string, unknown>> | undefined,
): Record<string, unknown> {
  const merged = { ...base, ...overrides };
  for (const [key, value] of Object.entries(merged)) {
    if (value === null) {
      delete merged[key];
    }
  }
  return merged;
}

/**
 * 構造として妥当な Key Attestation JWT を組み立てる（`header` / `payload` の `null` はそのメンバを省く）。
 *
 * @param key `attested_keys` に載せる公開鍵（proof を署名する Holder 鍵）。
 * @param nonce payload の `nonce`（省略すれば載せない）。
 * @param parts 既定からの差し替え。
 */
export function buildKeyAttestation(
  key: PublicKeyJwk,
  nonce: string | undefined,
  parts: KeyAttestationParts = {},
): string {
  const header = applyOverrides(
    { typ: 'key-attestation+jwt', alg: 'ES256', x5c: VALID_X5C },
    parts.header,
  );
  const payload = applyOverrides(
    {
      iss: 'https://wallet-provider.example',
      iat: 1_767_000_000,
      exp: 1_767_003_600,
      attested_keys: [key],
      ...(nonce === undefined ? {} : { nonce }),
    },
    parts.payload,
  );
  return `${segment(header)}.${segment(payload)}.${base64urlnopad.encode(new Uint8Array(64).fill(1))}`;
}

/** Client Attestation（`oauth-client-attestation+jwt`）の `client_id`（`sub`）の既定値。 */
export const CLIENT_ATTESTATION_SUB = 'https://wallet-provider.example/clients/wallet';

/**
 * 構造として妥当な Client Attestation JWT を組み立てる（`header` / `payload` の `null` はそのメンバを省く）。
 *
 * @param cnfJwk `cnf.jwk`（PoP を署名する Wallet の鍵）。
 * @param parts 既定からの差し替え。`exp` の既定は現在から 1 時間後。
 */
export function buildClientAttestationJwt(
  cnfJwk: PublicKeyJwk,
  parts: KeyAttestationParts = {},
): string {
  const header = applyOverrides(
    { typ: 'oauth-client-attestation+jwt', alg: 'ES256', x5c: VALID_X5C },
    parts.header,
  );
  const payload = applyOverrides(
    {
      iss: 'https://wallet-provider.example',
      sub: CLIENT_ATTESTATION_SUB,
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 3600,
      cnf: { jwk: cnfJwk },
    },
    parts.payload,
  );
  return `${segment(header)}.${segment(payload)}.${base64urlnopad.encode(new Uint8Array(64).fill(1))}`;
}
