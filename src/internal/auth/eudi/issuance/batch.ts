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
 * 失敗時の鍵の破棄（全か無か）は Wallet 層（`wallet/eudi/batch-manager.ts`）が担う。
 *
 * 例外の `context` は固定識別子のみ（URL・JWT・VC を載せない）。
 */

import type { CredentialSigner } from '../../../credential/vc/signer.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { BATCH_DEFAULTS, buildBatchCredentialRequest } from '../../../eudi/batch/index.js';
import { isNonBlankString } from '../../../prototype-safety/non-empty-string.js';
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
  /** Issuer Metadata が告知した `vct`。告知が無ければ `undefined`。 */
  readonly announcedVct: string | undefined;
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
 *
 * @returns 発行する個数（`count` 省略時は既定と Issuer の上限の小さい方）。
 */
function assertBatchSupported(
  count: number | undefined,
  endpoints: IssuerEndpoints,
  plan: CredentialProofPlan,
): number {
  if (plan.kind !== 'jwt') {
    // `attestation` proof は鍵 1 本の Key Attestation を `proofs.attestation` に載せる形で、鍵ごとの JWT Proof を束ねられない。
    throw batchFailure('batch_attestation_proof_unsupported');
  }
  const limit = ownProperty<number>(endpoints, 'batchSize');
  if (limit === undefined) {
    throw batchFailure('batch_not_supported');
  }
  if (count === undefined) {
    return Math.min(BATCH_DEFAULTS.batchSize, limit);
  }
  if (count > limit) {
    throw batchFailure('batch_size_exceeded');
  }
  return count;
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
    const configurationId = offer.credential_configuration_ids[0];
    if (!isNonBlankString(configurationId)) {
      throw batchFailure('invalid_credential_configuration_id');
    }
    return JSON.stringify({ credential_configuration_id: configurationId, proofs: { jwt: jwts } });
  }
  return JSON.stringify(
    buildBatchCredentialRequest(
      vct,
      jwts.map((jwt) => ({ proofType: 'jwt' as const, jwt })),
    ),
  );
}

/**
 * Offer URI から、`count` 個の SD-JWT VC を 1 回の Credential Request で受領する。
 *
 * **短命鍵は Batch を送れると分かってから作る**（`provideSigners`。Token Request の前）。非対応・上限超過・
 * `attestation` のみの告知は鍵を 1 本も作らず、鍵の連番も進めずに拒否する。`count` を省略すると
 * `min(BATCH_DEFAULTS.batchSize, Issuer の batch_size)`（Issuer の上限が既定を下回っても、省略しただけでは拒否しない）。
 *
 * @param offerURI Credential Offer URI。
 * @param deps 受領フローの依存（`signer` / `holderDid` / `keyId` は Token Request の認証にだけ使い、
 *        proof には使わない）。
 * @param count 発行個数（2 以上の整数）。省略時は上記の既定。
 * @param provideSigners 短命鍵の署名鍵を `n` 本作る。`n` 本ちょうどを返すこと。各 `kid` は did:key の検証メソッド id。
 *        VC は返した順の鍵ごとに束縛される。
 * @param selectVct 要求する vct を Offer から決める関数。
 * @param fetchMetadata Issuer Metadata の取得方法。
 * @returns 要求した vct・Issuer が告知した vct（あれば）・受領した VC 群（件数は鍵の数と一致済み）・proof に使った鍵の数。
 * @throws grant 不正（code `3003`）、Metadata 取得失敗・通信失敗（`3004`）、Token Request 失敗（`8010`）、
 *         Batch 非対応・上限超過・`count` / 鍵の不備・遅延発行・応答の件数不一致（`8020`）の場合（VericertsError）。
 */
export async function receiveRawBatchCredentials(
  offerURI: string,
  deps: ReceiveDeps,
  count: number | undefined,
  provideSigners: (count: number) => Promise<readonly CredentialSigner[]>,
  selectVct: (offer: CredentialOffer) => string,
  fetchMetadata: IssuerMetadataFetcher = fetchIssuerMetadata,
): Promise<ReceivedBatch> {
  const resolved = resolveReceiveDeps(deps);
  if (count !== undefined && (!Number.isSafeInteger(count) || count < 2)) {
    throw batchFailure('invalid_batch_size');
  }
  let signers: readonly CredentialSigner[] = [];
  let kids: string[] = [];
  const session = await openIssuanceSession(
    offerURI,
    resolved,
    selectVct,
    fetchMetadata,
    async (_offer, endpoints, plan) => {
      const requested = assertBatchSupported(count, endpoints, plan);
      signers = await provideSigners(requested);
      // 鍵の不備は 1 回限りの pre-authorized_code を使う前に拒否する。
      if (signers.length !== requested) {
        throw batchFailure('invalid_batch_key');
      }
      kids = signers.map(kidOf);
    },
  );
  // proof の `iss` は `kid`（`did#fragment`）の DID 部分。`kidOf` が `#` の位置を確認済み。
  const jwts: string[] = [];
  for (const [index, signer] of signers.entries()) {
    const kid = kids[index] as string;
    const proof = await buildCredentialProof(session.proofPlan, {
      nonce: session.nonce,
      audience: session.offer.credential_issuer,
      holderDid: kid.slice(0, kid.indexOf('#')),
      keyId: kid,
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
  return {
    vct: session.vct,
    announcedVct: session.announcedVct,
    credentials: response.credentials,
  };
}
