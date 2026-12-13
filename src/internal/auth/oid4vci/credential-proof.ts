/**
 * Credential Request の proof の組み立て方の決定と生成（Key Attestation の載せ方。HAIP 1.0 §4.5.1）。
 *
 * `receiveCredential`（facade）/ `receiveCredentialViaAuthorizationCode` / EUDI `receivePID` / `receiveEAA` の
 * 3 経路が同じ規則を使う（経路ごとに書き写すと、片方だけ Key Attestation を要求する Issuer から受領できなくなる）。
 *
 * **2 段で使う。** {@link planCredentialProof} は通信を伴わない判定で、Token Request より**前**に呼ぶ
 * （pre-authorized_code は 1 回限りなので、後から拒否すると使い捨ての code を無駄にする）。
 * {@link buildCredentialProof} は Nonce 解決後に proof（と Key Attestation）を作る。
 *
 * どの形で送るかは Issuer Metadata の `credential_configurations_supported[id].proof_types_supported` で決める:
 *
 * | 告知 | 送る proof |
 * | --- | --- |
 * | `jwt` と `attestation` の両方 | `jwt` proof（+ provider があれば `key_attestation` ヘッダ。Q14） |
 * | `attestation` のみ | `attestation` proof（`proofs.attestation`。OID4VCI 1.0 形だけ。Q15。旧 Draft 形なら `8020`。D2） |
 * | `jwt` のみ（`key_attestations_required` あり） | `jwt` proof + `key_attestation`（provider 無しは `8020` `key_attestation_required`） |
 * | `jwt` のみ（required なし） | `jwt` proof（provider があれば `key_attestation` を付ける） |
 * | 未告知 | 従来どおり（`jwt` proof、Key Attestation は付けない） |
 *
 * 例外は `8020`（`CREDENTIAL_REQUEST_FAILED`）で、`context.reason` は固定識別子のみ:
 * `key_attestation_required` / `key_attestation_unavailable`（provider の失敗）/ `key_attestation_invalid`（構造不正）/
 * `attestation_proof_requires_1_0`（`attestation` のみ告知で旧 Draft 形）。
 */

import type { CredentialSigner } from '../../credential/vc/signer.js';
import { ErrorCodes, VericertsError } from '../../errors.js';
import { isNonBlankString } from '../../prototype-safety/non-empty-string.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import type { IssuerEndpoints } from '../eudi/issuance/metadata.js';
import type {
  CredentialProofTypes,
  ProofTypeSupport,
} from '../eudi/issuance/metadata-configurations.js';
import { assertKeyAttestationStructure, type KeyAttestationProvider } from './key-attestation.js';
import type { CredentialOffer } from './offer/oid4vci-offer.js';
import { generateProofJWT } from './oid4vci.js';

/** 通信前に決める proof の作り方。 */
export type CredentialProofPlan =
  | {
      readonly kind: 'jwt';
      /** `key_attestation` ヘッダへ載せる Key Attestation の供給元（載せないなら `undefined`）。 */
      readonly provider: KeyAttestationProvider | undefined;
      /** `jwt` の `proof_signing_alg_values_supported`（告知なしなら `undefined`）。 */
      readonly algs: readonly string[] | undefined;
    }
  | {
      readonly kind: 'attestation';
      readonly provider: KeyAttestationProvider;
      /** `attestation` の `proof_signing_alg_values_supported`（告知なしなら `undefined`）。 */
      readonly algs: readonly string[] | undefined;
    };

/** 生成した proof。`jwt` proof は `proofJwt`、`attestation` proof は `attestationProof`（どちらか一方）。 */
export type CredentialProofMaterial =
  | { readonly proofJwt: string }
  | { readonly attestationProof: string };

function requestFailure(reason: string): VericertsError {
  return new VericertsError(ErrorCodes.CREDENTIAL_REQUEST_FAILED, { context: { reason } });
}

/**
 * 要求する credential configuration（Offer の `credential_configuration_ids[0]`）の `proof_types_supported`。
 * 告知が無ければ `undefined`。
 */
export function proofTypesOf(
  issuer: IssuerEndpoints,
  offer: CredentialOffer,
): CredentialProofTypes | undefined {
  const configurationId = offer.credential_configuration_ids[0];
  return isNonBlankString(configurationId)
    ? issuer.credentialProofTypes?.get(configurationId)
    : undefined;
}

/**
 * proof の作り方を決める（通信しない。Token Request の前に呼ぶ）。
 *
 * @param proofTypes 要求する configuration の `proof_types_supported`（未告知なら `undefined`）。
 * @param provider 呼び出し側が注入した Key Attestation の供給元（無ければ `undefined`）。
 * @param finalCredentialRequest Credential Request が OID4VCI 1.0 形か（`attestation` proof は 1.0 形だけ）。
 * @throws `jwt` で `key_attestations_required` なのに provider が無い / `attestation` のみ告知で provider が無い
 *         （code `8020`、`key_attestation_required`）。`attestation` のみ告知で旧 Draft 形（`attestation_proof_requires_1_0`）。
 */
export function planCredentialProof(
  proofTypes: CredentialProofTypes | undefined,
  provider: KeyAttestationProvider | undefined,
  finalCredentialRequest: boolean,
): CredentialProofPlan {
  // `proofTypes` は Metadata 由来だが、直接呼び出しで渡る値は `JSON.parse` を通らないので own 限定で読む。
  const jwt =
    proofTypes === undefined ? undefined : ownProperty<ProofTypeSupport>(proofTypes, 'jwt');
  const attestation =
    proofTypes === undefined ? undefined : ownProperty<ProofTypeSupport>(proofTypes, 'attestation');
  if (jwt !== undefined) {
    if (ownProperty<boolean>(jwt, 'keyAttestationsRequired') === true && provider === undefined) {
      throw requestFailure('key_attestation_required');
    }
    return { kind: 'jwt', provider, algs: ownProperty<readonly string[]>(jwt, 'algs') };
  }
  if (attestation === undefined) {
    // 未告知（または SDK が扱わない proof type だけの告知）。従来どおり、Key Attestation は付けない。
    return { kind: 'jwt', provider: undefined, algs: undefined };
  }
  if (!finalCredentialRequest) {
    throw requestFailure('attestation_proof_requires_1_0');
  }
  if (provider === undefined) {
    throw requestFailure('key_attestation_required');
  }
  return {
    kind: 'attestation',
    provider,
    algs: ownProperty<readonly string[]>(attestation, 'algs'),
  };
}

/** {@link buildCredentialProof} の入力。 */
export interface BuildCredentialProofInput {
  /** Issuer の `c_nonce`（`jwt` proof の `nonce`、Key Attestation の `nonce` の期待値）。Issuer が要求しなければ `undefined`。 */
  readonly nonce: string | undefined;
  /** Credential Issuer Identifier（`jwt` proof の `aud`、`KeyAttestationContext.audience`）。 */
  readonly audience: string;
  /** Holder DID（`jwt` proof の `iss`。`KeyAttestationContext` には渡さない）。 */
  readonly holderDid: string;
  /** 検証鍵 ID（`jwt` proof の `kid`）。 */
  readonly keyId: string;
  /** proof の署名鍵。`attested_keys` に含まれるべき公開鍵はこの `publicKeyJwk`。 */
  readonly signer: CredentialSigner;
}

/** provider を呼び、返った JWT の構造を検査する。provider の失敗・非文字列は `key_attestation_unavailable`。 */
async function obtainKeyAttestation(
  plan: CredentialProofPlan & { readonly provider: KeyAttestationProvider },
  input: BuildCredentialProofInput,
): Promise<string> {
  const attestedKey = input.signer.publicKeyJwk;
  let jwt: unknown;
  try {
    // `ctx` は 3 つの値だけ。Holder DID・WUA・ペルソナ ID など利用者固有の値は載せない（HAIP §11.1）。
    jwt = await plan.provider({
      audience: input.audience,
      nonce: input.nonce,
      attestedKeys: [attestedKey],
    });
  } catch {
    throw requestFailure('key_attestation_unavailable');
  }
  if (!isNonBlankString(jwt)) {
    throw requestFailure('key_attestation_unavailable');
  }
  assertKeyAttestationStructure(jwt, {
    algs: plan.algs,
    attestedKey,
    nonce: input.nonce,
    requireExp: plan.kind === 'jwt',
  });
  return jwt;
}

/**
 * {@link planCredentialProof} の結果に従って proof を作る。
 *
 * - `jwt`: JWT Proof を署名する。provider があれば Key Attestation を取得・検査してヘッダ `key_attestation` に載せる。
 * - `attestation`: Key Attestation を取得・検査して返す（JWT Proof は作らない）。
 *
 * @throws provider の失敗（`key_attestation_unavailable`）・構造不正（`key_attestation_invalid`）（code `8020`）。
 *         JWT Proof の入力不正は `generateProofJWT` の `3081`。
 */
export async function buildCredentialProof(
  plan: CredentialProofPlan,
  input: BuildCredentialProofInput,
): Promise<CredentialProofMaterial> {
  if (plan.kind === 'attestation') {
    return { attestationProof: await obtainKeyAttestation(plan, input) };
  }
  const keyAttestation =
    plan.provider === undefined
      ? undefined
      : await obtainKeyAttestation({ ...plan, provider: plan.provider }, input);
  return {
    proofJwt: generateProofJWT(
      {
        nonce: input.nonce,
        audience: input.audience,
        issuer: input.holderDid,
        keyId: input.keyId,
        ...(keyAttestation === undefined ? {} : { keyAttestation }),
      },
      input.signer,
    ),
  };
}
