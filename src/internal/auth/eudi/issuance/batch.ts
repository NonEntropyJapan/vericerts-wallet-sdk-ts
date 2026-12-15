/**
 * EUDI Batch Issuance の受領フロー（OID4VCI Pre-Authorized Code Flow、1 回の Credential Request で N 個の VC）。
 *
 * 単一受領（`receive.ts`）と前半（Offer 解析・Metadata・Token・Nonce。`openIssuanceSession`）と送信規則
 * （`credential-wire/send.ts`）を共有し、違いは次の 3 点だけである。
 *
 * 1. **proof を N 個作る。** 鍵ごと（短命鍵 1 本につき 1 つ）に `buildCredentialProof` を呼ぶ。`nonce` は同じ
 *    `c_nonce`、`iss` / `kid` はその短命鍵の did:key（ペルソナの DID を載せない）。
 * 2. **Token Request の前に Batch 対応を確かめる。** Issuer Metadata が `batch_credential_issuance.batch_size` を
 *    告知していない・N が上限を超える・`attestation` proof のみの告知は、1 回限りの pre-authorized_code を
 *    使う前に `8020` で拒否する。**単一発行へ黙って縮退しない**。
 * 3. **応答の件数を確かめる。** 応答の VC 数が proof の数と一致しなければ拒否する。VC と鍵の対応付け
 *    （`cnf.jwk`）は呼び出し側が `alignCredentialsToKeys` で検証する（並びに依存しない）。
 *
 * 本モジュールは通信と件数の検査まで。Issuer 署名・PID Rulebook・Catalogue の検査と、プールへの保存・
 * 失敗時の鍵の破棄（全か無か）は Wallet 層（`wallet/eudi/batch-facade.ts`）が担う。
 *
 * 例外の `context` は固定識別子のみ（URL・JWT・VC を載せない）。
 */

import type { CredentialSigner } from '../../../credential/vc/signer.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { buildBatchCredentialRequest } from '../../../eudi/batch/index.js';
import { nonObjectPrototypeProperty, ownProperty } from '../../../prototype-safety/own-property.js';
import { buildCredentialProof, type CredentialProofPlan } from '../../oid4vci/credential-proof.js';
import { requestBatchCredentials } from '../../oid4vci/credential-wire/request-batch.js';
import type { CredentialOffer } from '../../oid4vci/offer/oid4vci-offer.js';
import { resolveReceiveDeps } from './deps.js';
import { fetchIssuerMetadata, type IssuerEndpoints } from './metadata.js';
import { credentialTransportOf, openIssuanceSession } from './receive.js';
import type { IssuerMetadataFetcher } from './signed-metadata.js';
import type { ReceiveDeps } from './types.js';

/** Batch 受領の結果。VC は応答の並びのまま（鍵との対応は未検証）。 */
export interface ReceivedBatch {
  /** 要求した vct。 */
  readonly vct: string;
  /** 受領した SD-JWT VC のコンパクト表現（応答の並び。件数は proof の数と一致済み）。 */
  readonly credentials: readonly string[];
}

/** Batch 受領の失敗（8020、再試行不可）。理由は固定識別子のみ。 */
function batchFailure(reason: string): VericertsError {
  return new VericertsError(ErrorCodes.CREDENTIAL_REQUEST_FAILED, { context: { reason } });
}

/**
 * 短命鍵の検証鍵 ID（`kid`、`did:key:…#…`）を読む。
 *
 * @throws `kid` が文字列でない場合（code `8020`、`reason: 'invalid_batch_key'`）。
 */
function kidOf(signer: CredentialSigner): string {
  // class の prototype アクセサとして実装された signer も正当なので、`Object.prototype` 由来だけを除く（`present.ts` と同じ）。
  const kid = nonObjectPrototypeProperty<unknown>(signer, 'kid');
  if (typeof kid !== 'string') {
    throw batchFailure('invalid_batch_key');
  }
  const hash = kid.indexOf('#');
  if (hash <= 0 || hash === kid.length - 1) {
    throw batchFailure('invalid_batch_key');
  }
  return kid;
}

/**
 * Token Request の前に、この Offer / Issuer / 呼び出しで Batch を送れるかを確かめる。
 *
 * `batchSize` は own 限定で読む（`metadata.ts` が常にキーを載せる対の多層防御）。
 */
function assertBatchSupported(
  count: number,
  endpoints: IssuerEndpoints,
  plan: CredentialProofPlan,
): void {
  if (plan.kind !== 'jwt') {
    // `attestation` proof は鍵 1 本の Key Attestation を `proofs.attestation` に載せる形で、鍵ごとの JWT Proof を束ねられない。
    throw batchFailure('batch_attestation_proof_unsupported');
  }
  const limit = ownProperty<number>(endpoints, 'batchSize');
  if (limit === undefined) {
    throw batchFailure('batch_not_supported');
  }
  if (count > limit) {
    throw batchFailure('batch_size_exceeded');
  }
}

/**
 * 1.0 Final 形 `{ credential_configuration_id, proofs: { jwt: [...] } }`、旧 Draft 形
 * `{ vct, proofs: { jwt: [...] } }`（`buildBatchCredentialRequest`）の Batch 本文を組み立てる。
 */
function buildBatchBody(
  finalForm: boolean,
  offer: CredentialOffer,
  vct: string,
  jwts: readonly string[],
): string {
  if (finalForm) {
    return JSON.stringify({
      credential_configuration_id: offer.credential_configuration_ids[0],
      proofs: { jwt: jwts },
    });
  }
  return JSON.stringify(
    buildBatchCredentialRequest(
      vct,
      jwts.map((jwt) => ({ proofType: 'jwt' as const, jwt })),
    ),
  );
}

/**
 * Offer URI から、短命鍵の数だけの SD-JWT VC を 1 回の Credential Request で受領する。
 *
 * @param offerURI Credential Offer URI。
 * @param deps 受領フローの依存（`signer` / `holderDid` / `keyId` は Token Request の認証にだけ使い、
 *        proof には使わない）。
 * @param signers 短命鍵の署名鍵。2 本以上、各 `kid` は did:key の検証メソッド id。VC はこの順の鍵ごとに束縛される。
 * @param selectVct 要求する vct を Offer から決める関数。
 * @param fetchMetadata Issuer Metadata の取得方法。
 * @returns 要求した vct と受領した VC 群（件数は `signers.length` と一致済み）。
 * @throws grant 不正（code `3003`）、Metadata 取得失敗・通信失敗（`3004`）、Token Request 失敗（`8010`）、
 *         Batch 非対応・上限超過・鍵の不備・遅延発行・応答の件数不一致（`8020`）の場合（VericertsError）。
 */
export async function receiveRawBatchCredentials(
  offerURI: string,
  deps: ReceiveDeps,
  signers: readonly CredentialSigner[],
  selectVct: (offer: CredentialOffer) => string,
  fetchMetadata: IssuerMetadataFetcher = fetchIssuerMetadata,
): Promise<ReceivedBatch> {
  const resolved = resolveReceiveDeps(deps);
  if (signers.length < 2) {
    throw batchFailure('invalid_batch_size');
  }
  const kids = signers.map(kidOf);
  // proof の `iss` は `kid`（`did#fragment`）の DID 部分。`kidOf` が `#` の位置を確認済み。
  const holderDids = kids.map((kid) => kid.slice(0, kid.indexOf('#')));
  const session = await openIssuanceSession(
    offerURI,
    resolved,
    selectVct,
    fetchMetadata,
    (_offer, endpoints, plan) => assertBatchSupported(signers.length, endpoints, plan),
  );
  const jwts: string[] = [];
  for (const [index, signer] of signers.entries()) {
    const proof = await buildCredentialProof(session.proofPlan, {
      nonce: session.nonce,
      audience: session.offer.credential_issuer,
      holderDid: holderDids[index] as string,
      keyId: kids[index] as string,
      signer,
    });
    if (!('proofJwt' in proof)) {
      throw batchFailure('batch_attestation_proof_unsupported');
    }
    jwts.push(proof.proofJwt);
  }
  const body = buildBatchBody(resolved.finalCredentialRequest, session.offer, session.vct, jwts);
  const response = await requestBatchCredentials(credentialTransportOf(session, resolved), body);
  if (response.credentials.length !== signers.length) {
    throw batchFailure('batch_count_mismatch');
  }
  return { vct: session.vct, credentials: response.credentials };
}
