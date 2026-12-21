/**
 * `Wallet.presentPID` / `Wallet.presentEAA` の末尾の引数に渡すオプション。メソッドと同じく試験提供中
 * （`@experimental`）。`PresentOptions` / `PresentEAAOptions` は `@vericerts/vericerts-wallet-sdk` と
 * `@vericerts/vericerts-wallet-sdk/eudi` のどちらからも `import type` できる。`OnVerifierRedirect` は
 * `onVerifierRedirect`（Verifier が応答で返した `redirect_uri` を受け取る通知）の型。
 *
 * `BatchCredentialManager` は Batch Issuance の受領・消費（`Wallet.requestBatchIssuance` /
 * `consumeBatchCredential` / `getBatchPoolStatus` / `purgeExpiredBatchCredentials` と同じ動作）を
 * `createWallet` なしで使うための部品で、`Wallet`・`cbor-x`・Node の `Buffer` に依存しない。
 */

export type {
  ReceiveCallOptions,
  ReceiveDeps,
} from '../internal/auth/eudi/issuance/index.js';
export type {
  OnVerifierRedirect,
  PresentEAAOptions,
  PresentOptions,
} from '../internal/auth/eudi/presentation/index.js';
export type {
  BatchCredentialPool,
  BatchCredentialRequest,
  BatchPoolItem,
  BatchProof,
  ConsumeResult,
  CreateBatchCredentialPoolOptions,
  PurgeResult,
  RefillConfig,
  RefillDecision,
  RefillInput,
} from '../internal/eudi/batch/index.js';
export {
  BATCH_DEFAULTS,
  BatchCredentialPoolStore,
  buildBatchCredentialRequest,
  consumeCredential,
  countAvailable,
  evaluateRefill,
  purgeExpired,
} from '../internal/eudi/batch/index.js';
export type {
  AttestationCatalogueEntry,
  AttestationCatalogueSource,
  EAACredential,
  EAAReceiveOptions,
  PIDAttributeName,
  PIDClaims,
  PIDCredential,
  PIDEnumeratedOptionalAttributeName,
  PIDMandatoryAttributeName,
  PIDReceiveOptions,
  SchemaError,
  SchemaValidationResult,
  VerifyReceivedAttestation,
} from '../internal/eudi/pid/index.js';
export {
  createRecordCatalogueSource,
  PID_MANDATORY_ATTRIBUTES,
  PID_OPTIONAL_ATTRIBUTES,
  PID_VCT,
  resolveAttestationCatalogue,
  validatePIDClaims,
  validatePIDSchema,
} from '../internal/eudi/pid/index.js';
export type {
  PresentPseudonymOptions,
  PseudonymAttestation,
  PseudonymAttestationClaims,
  PseudonymAttestationOptions,
  PseudonymConfirmation,
  PseudonymIdToken,
  PseudonymKey,
  SiopRequest,
} from '../internal/eudi/pseudonym/index.js';
export {
  canonicalizeRpIdentifier,
  computePseudonymSubject,
  derivePseudonym,
  issuePseudonymAttestation,
  PSEUDONYM_HKDF_INFO,
  PSEUDONYM_SUBJECT_PREFIX,
  PSEUDONYM_VCT,
  presentPseudonym,
} from '../internal/eudi/pseudonym/index.js';
export type {
  TransactionDataConsentInput,
  TransactionDataConsentPayload,
  TransactionDataEntry,
  TransactionDataKeyBindingOptions,
  VerifyTransactionDataHashesOptions,
} from '../internal/eudi/transaction-data/index.js';
export {
  addKeyBindingWithTransactionData,
  buildTransactionDataConsentPayload,
  computeTransactionDataHashes,
  computeTransactionDataHashesWithAlg,
  extractTransactionData,
  recordTransactionDataConsent,
  TRANSACTION_DATA_CONSENT_LOG_TYPE,
  TRANSACTION_DATA_HASH_ALG,
  verifyTransactionDataHashes,
} from '../internal/eudi/transaction-data/index.js';
export type { FetchLike } from '../internal/fetch-di.js';
export type { DidResolverLike } from '../internal/identity/bounded-resolver.js';
export type { QtspServiceCertificate } from '../internal/trust/etsi-tsl/index.js';
export {
  BatchCredentialManager,
  type BatchCredentialManagerOptions,
} from '../wallet/eudi/batch-manager.js';
export type {
  BatchIssuanceOptions,
  BatchIssuanceResult,
  BatchKey,
  BatchKeyProvider,
  BatchPoolEntry,
  BatchPoolStatus,
  BatchPoolStatusOptions,
  BatchPoolStore,
  BatchPurgeResult,
  ConsumeBatchOptions,
  ConsumedBatchCredential,
  ExpiredBatchCredential,
} from '../wallet/eudi/batch-ports.js';
export {
  buildReceivedIssuerTrust,
  type ReceivedIssuerTrust,
} from '../wallet/issuer-trust/index.js';
