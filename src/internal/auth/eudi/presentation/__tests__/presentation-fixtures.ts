/**
 * eudi/presentation テスト用フィクスチャ。
 *
 * 実鍵素材のみを使う（モック署名器は使わない）。提示対象の SD-JWT VC は Disclosure・digest・
 * Issuer 署名まで実際に計算して組み立てる。`createSdJwt` を使わないのは、PID の属性名
 * （`family_name` 等）が発行経路の GDPR Art.9 ガードで `10607` に落ちるためで、受領済み PID を
 * 提示するというテスト状況を作るには Issuer 側の組み立てを再現する必要がある。
 *
 * VP Token の送信は**グローバル `fetch` を差し替えず** `fetchImpl`（`SubmitFetchLike`）で注入し、
 * 送信 body を記録する。
 */

import { base64urlnopad } from '@scure/base';
import { encodeDisclosure } from '../../../../credential/sdjwt/disclosure.js';
import { type CredentialSigner, createPrivateKeySigner } from '../../../../credential/vc/signer.js';
import type { EAACredential, PIDClaims, PIDCredential } from '../../../../eudi/pid/index.js';
import { PID_VCT } from '../../../../eudi/pid/index.js';
import { makeWuaJwt, toP256Jwk } from '../../../../eudi/wua/__tests__/wua-fixtures.js';
import {
  buildClientAttestation,
  buildWuaProofOfPossession,
  parseWalletUnitAttestation,
} from '../../../../eudi/wua/index.js';
import type { SubmitFetchLike } from '../../../oid4vp/oid4vp-post-form.js';
import type { PresentDeps } from '../types.js';

/** Issuer（PID Provider 相当）の決定論的な P-256 秘密鍵。 */
const ISSUER_PRIVATE_KEY = new Uint8Array(32).fill(7);

/** Holder（Wallet）の決定論的な P-256 秘密鍵。 */
const HOLDER_PRIVATE_KEY = new Uint8Array(32).fill(9);

/** Holder の検証鍵 ID（`did#fragment`）。VP の `holder` はこの DID 部分になる。 */
export const HOLDER_KEY_ID = 'did:key:zHolder#key-1';

/** Holder DID。 */
export const HOLDER_DID = 'did:key:zHolder';

/** Verifier の識別子（`client_id`）。 */
export const VERIFIER_CLIENT_ID = 'https://verifier.example.eu';

/** VP Token の送信先（`response_uri`。`client_id` と同一オリジンである必要がある）。 */
export const RESPONSE_URI = `${VERIFIER_CLIENT_ID}/response`;

/** (Q)EAA の VC Type URI。 */
export const EAA_VCT = 'urn:eudi:eaa:diploma:1';

/** ARF PID Rulebook を満たす PID クレーム。 */
export const PID_CLAIMS: Readonly<Record<string, unknown>> = {
  family_name: 'Bianchi',
  given_name: 'Mario',
  birth_date: '1980-05-17',
  issuance_date: '2026-01-10',
  expiry_date: '2031-01-10',
  issuing_authority: 'Ministero dell Interno',
  issuing_country: 'IT',
  // 年齢閾値超過属性。最小開示（生年月日を出さずに成人性だけ示す）に使う。
  age_over_18: true,
};

/** UTF-8 文字列を base64url（パディングなし）エンコードする。 */
function b64url(text: string): string {
  return base64urlnopad.encode(new TextEncoder().encode(text));
}

/**
 * Issuer 署名済みの SD-JWT VC を組み立てる（全クレームを選択的開示にする）。
 *
 * @param vct VC Type URI。
 * @param claims 開示可能なクレーム。
 * @param headerExtras Issuer-signed JWT の JWS ヘッダへ足すメンバ（`x5c` など）。
 * @returns SD-JWT VC のコンパクト表現（`<issuerJwt>~<d1>~...~`）。
 */
export function buildSdJwtVc(
  vct: string,
  claims: Readonly<Record<string, unknown>>,
  headerExtras: Readonly<Record<string, unknown>> = {},
): string {
  const signer = createPrivateKeySigner(ISSUER_PRIVATE_KEY, 'ES256');
  const disclosures = Object.entries(claims).map(([name, value], index) =>
    encodeDisclosure(name, value, `salt-${index}`),
  );
  const payload = {
    iss: 'https://issuer.example.eu',
    vct,
    iat: 1_767_000_000,
    _sd_alg: 'sha-256',
    _sd: disclosures.map((disclosure) => disclosure.digest),
  };
  const signingInput = `${b64url(JSON.stringify({ alg: 'ES256', typ: 'dc+sd-jwt', ...headerExtras }))}.${b64url(
    JSON.stringify(payload),
  )}`;
  const signature = signer.sign(new TextEncoder().encode(signingInput));
  const issuerJwt = `${signingInput}.${base64urlnopad.encode(signature)}`;
  return `${issuerJwt}~${disclosures.map((disclosure) => disclosure.encoded).join('~')}~`;
}

/** 受領済み PID Credential（`raw` に生 SD-JWT を保持する）。 */
export function pidCredential(): PIDCredential {
  return {
    vct: PID_VCT,
    claims: PID_CLAIMS as PIDClaims,
    raw: buildSdJwtVc(PID_VCT, PID_CLAIMS),
  };
}

/** 受領済み (Q)EAA Credential。 */
export function eaaCredential(vct: string = EAA_VCT): EAACredential {
  const claims = { degree: 'Laurea Magistrale', institution: 'UniRoma' };
  return { vct, claims, raw: buildSdJwtVc(vct, claims) };
}

/** OID4VP Authorization Request URI（`direct_post`）を組み立てる。 */
export function buildRequestURI(): string {
  const params = new URLSearchParams({
    response_type: 'vp_token',
    client_id: VERIFIER_CLIENT_ID,
    response_mode: 'direct_post',
    response_uri: RESPONSE_URI,
    nonce: 'n-0S6_WzA2Mj-0123456789',
    state: 'state-123',
  });
  return `openid4vp://?${params.toString()}`;
}

/** 1 回の送信の記録。 */
export interface SubmitCall {
  /** 送信先 URL。 */
  readonly url: string;
  /** 送信された form body。 */
  readonly body: string;
}

/** VP Token 送信を記録するスタブ。 */
export interface SubmitStub {
  /** `fetchImpl` として注入する実装。 */
  readonly fetchImpl: SubmitFetchLike;
  /** 送信の記録（送信順）。 */
  readonly calls: SubmitCall[];
}

/** 送信を 200 で受理し、URL と body を記録するスタブを作る。 */
export function createSubmitStub(): SubmitStub {
  const calls: SubmitCall[] = [];
  const fetchImpl: SubmitFetchLike = (url, init) => {
    calls.push({ url, body: init.body });
    return Promise.resolve(new Response('', { status: 200 }));
  };
  return { fetchImpl, calls };
}

/** 送信の記録のうち、VP Token（`vp_token`）を載せたもの（エラー応答は含まない）。 */
export function submittedVpTokenCalls(calls: readonly SubmitCall[]): SubmitCall[] {
  return calls.filter((call) => new URLSearchParams(call.body).has('vp_token'));
}

/** 送信の記録のうち、OID4VP §8.5 のエラー応答の `error` 値（送信順）。 */
export function submittedErrors(calls: readonly SubmitCall[]): string[] {
  return calls.flatMap((call) => new URLSearchParams(call.body).getAll('error'));
}

/** Holder 署名鍵（ES256、`kid` 付きの実鍵）。 */
export function holderSigner(): CredentialSigner {
  return { ...createPrivateKeySigner(HOLDER_PRIVATE_KEY, 'ES256'), kid: HOLDER_KEY_ID };
}

/** Wallet Provider（WUA 署名者）の決定論的な P-256 秘密鍵。 */
const WALLET_PROVIDER_KEY = new Uint8Array(32).fill(3);

/** WUA-PoP の `aud` / `nonce` を記録しながら WUA と WUA-PoP を組み立てる関数。 */
export interface RecordingAttestationBuilder {
  /** `PresentDeps.buildWalletAttestation` として渡す実装。 */
  readonly build: PresentDeps['buildWalletAttestation'];
  /** 呼び出し時の引数（呼び出し順）。 */
  readonly calls: { readonly aud: string; readonly nonce: string }[];
}

/**
 * Holder 鍵（`cnf.jwk`）にバインドした WUA から `<WUA>~<WUA-PoP>` を組み立てる関数（実鍵・実署名）。
 *
 * @param signer WUA-PoP の署名鍵（既定は Holder 鍵。`cnf.jwk` と不一致の鍵を渡すと `10104` を再現できる）。
 */
export function recordingAttestationBuilder(
  signer: CredentialSigner = holderSigner(),
): RecordingAttestationBuilder {
  const now = Math.floor(Date.now() / 1000);
  const wua = parseWalletUnitAttestation(
    makeWuaJwt(
      WALLET_PROVIDER_KEY,
      { iat: now - 60, exp: now + 3_600 },
      { cnfJwk: toP256Jwk(HOLDER_PRIVATE_KEY) },
    ),
  );
  const calls: { aud: string; nonce: string }[] = [];
  return {
    calls,
    build: (aud, nonce) => {
      calls.push({ aud, nonce });
      return buildClientAttestation(
        wua,
        buildWuaProofOfPossession(wua, { aud, nonce }, signer, now),
      );
    },
  };
}

/** 既定の WUA 組み立て関数（Holder 鍵にバインド済みの WUA）。 */
export function walletAttestationBuilder(): PresentDeps['buildWalletAttestation'] {
  return recordingAttestationBuilder().build;
}

/** 提示フローの既定の依存。 */
export function presentDeps(
  fetchImpl: SubmitFetchLike,
  consentedTransactionData?: readonly string[],
): PresentDeps {
  // `transaction_data` を含む要求は同意済みの値との照合が必須。照合なしで署名すると、
  // Verifier が `request_uri` の 2 回目の GET で取引内容を差し替えられる。
  // 同意済みの値を渡すときは同意の記録先も必要（無ければ `10403`）。記録の検証は `present.consent-log.test.ts`。
  return {
    signer: holderSigner(),
    buildWalletAttestation: walletAttestationBuilder(),
    fetchImpl,
    ...(consentedTransactionData !== undefined
      ? { consentedTransactionData, recordTransactionDataConsent: async () => {} }
      : {}),
  };
}

/** 送信された body の `vp_token` パラメータ（文字列のまま）。 */
export function submittedVpTokenParam(call: SubmitCall | undefined): string {
  return new URLSearchParams(call?.body ?? '').get('vp_token') ?? '';
}

/**
 * 送信された body から、提示 1 件の `vp_token` を取り出す。
 *
 * `dcql_query` に答える提示は DCQL 形（Credential Query の `id` をキーとする JSON オブジェクト）なので、
 * 提示がちょうど 1 件のときはその文字列を返す。2 件以上なら例外（`submittedVpTokenObject` を使う）。
 */
export function submittedVpToken(call: SubmitCall | undefined): string {
  const param = submittedVpTokenParam(call);
  if (!param.startsWith('{')) {
    return param;
  }
  const presentations = Object.values(
    JSON.parse(param) as Record<string, string | string[]>,
  ).flat();
  if (presentations.length !== 1) {
    throw new Error(`提示が ${presentations.length} 件ある（1 件を期待）`);
  }
  return presentations[0] as string;
}

/** 送信された body の DCQL 形 `vp_token`（Credential Query の `id` → 提示 / 提示の配列）。 */
export function submittedVpTokenObject(
  call: SubmitCall | undefined,
): Record<string, string | string[]> {
  return JSON.parse(submittedVpTokenParam(call)) as Record<string, string | string[]>;
}
