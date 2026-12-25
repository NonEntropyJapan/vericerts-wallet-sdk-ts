export {
  type AddWalletKeyToDidPlcPersonaInput,
  addWalletKeyToDidPlcPersona,
  buildDidCoreDocument,
  buildDidWebDocument,
  type CreatePlcPersonaApprovalRequest,
  type CreatePlcPersonaInput,
  type CreatePlcPersonaResult,
  createExternalKeySigner,
  createPlcPersona,
  type DelegatedKeyAgreementInput,
  type DelegatedKeyAgreementMatch,
  type DelegatedKeyInput,
  type DelegatedKeyMatch,
  type DelegatedSigner,
  type DelegationControl,
  type DelegationControlBasis,
  type DereferenceBudget,
  importPersonaFromDid,
  inlineExternalMethods,
  type PrivateKeyJwk,
  personaKid,
  resolveDelegatedSigner,
  resolvePersonaSigner,
  type SigningRelationship,
  samePublicKeyJwk,
  serializeDidDocument,
  signMessageJws,
  verifyDelegatedKey,
  verifyDelegatedKeyAgreement,
  verifyDelegationControl,
  verifyHeldKeyAgainstDid,
  verifyMessageJws,
} from '../internal/credential/did-signing/index.js';
export type { DidResolverLike } from '../internal/identity/bounded-resolver.js';
// Content-addressed DID のハッシュの計算・解析・検証と、その入出力に使う型。
export type {
  ContentHashAlgorithm,
  ContentSource,
  ParsedContentHash,
} from '../internal/identity/content-hash/index.js';
export {
  computeContentHash,
  extractDidContentHash,
  parseContentHash,
  verifyContentHash,
  verifyDidContentHash,
  verifyVcContentHashClaim,
} from '../internal/identity/content-hash/index.js';
export type {
  CreateOptions,
  DIDDocument,
  DIDMethod,
  DidDocumentPatch,
  DidKeyType,
  PublicKeyJwk,
  Service,
  UpdateOptions,
  VerificationMethod,
} from '../internal/identity/did.js';
export type { RelationshipKey } from '../internal/identity/did-document-read.js';
export type { ParsedDidEthr } from '../internal/identity/ethr/did-url.js';
export { parseDidEthr } from '../internal/identity/ethr/did-url.js';
export type {
  AttributeChangeEvent,
  Erc1056Events,
  OwnerChangeEvent,
} from '../internal/identity/ethr/events.js';
export type { MethodEthrOptions } from '../internal/identity/ethr/method-ethr.js';
export { MethodEthr, resolveDidEthr } from '../internal/identity/ethr/method-ethr.js';
export type { Erc1056EventSource } from '../internal/identity/ethr/registry.js';
export type { IpidIdKind, ParsedIpid } from '../internal/identity/ipid/did-ipid.js';
export { parseDidIpid } from '../internal/identity/ipid/did-ipid.js';
export type { IpidGatewayConfig } from '../internal/identity/ipid/gateway.js';
export { MethodIpid } from '../internal/identity/ipid/method-ipid.js';
export { createDidJwk, MethodJwk, resolveDidJwk } from '../internal/identity/jwk/method-jwk.js';
export type { CreateDidJwtOptions, JwtAlg } from '../internal/identity/jwt/generate.js';
export { createDidJwt } from '../internal/identity/jwt/generate.js';
export { MethodJwt, resolveDidJwt } from '../internal/identity/jwt/method-jwt.js';
export { createDidKey, MethodKey, resolveDidKey } from '../internal/identity/method-key.js';
export {
  createDidPeer0,
  createDidPeer2,
  createDidPeer4,
  MethodPeer,
  resolveDidPeer,
} from '../internal/identity/peer/method-peer.js';
export type { DidPkhAccount } from '../internal/identity/pkh/method-pkh.js';
export {
  createDidPkh,
  MethodPkh,
  resolveDidPkh,
} from '../internal/identity/pkh/method-pkh.js';
// did:plc に wallet 認証鍵（`<did>#vericerts`、P-256）を足す。書き込みの署名は呼び出し側（`PlcSigner` または署名済み operation）。
export type {
  AddWalletKeyToDidPlcOptions,
  AddWalletKeyToDidPlcResult,
  PlcOperationRequest,
  PlcOperationSource,
  PlcWalletKeyApprovalRequest,
} from '../internal/identity/plc/add-wallet-key.js';
export { addWalletKeyToDidPlc } from '../internal/identity/plc/add-wallet-key.js';
export type { PlcSigner } from '../internal/identity/plc/lifecycle.js';
export type { PlcWalletKey } from '../internal/identity/plc/wallet-key.js';
export type { ResolutionWorkBudget } from '../internal/identity/resolution-budget.js';
export {
  createDidResolutionResources,
  type DidResolutionResources,
} from '../internal/identity/resolution-resources/resources.js';
export { Resolver } from '../internal/identity/resolver.js';
export {
  createDidWebCache,
  DID_WEB_CACHE_MAX_TTL_SECONDS,
  type DidWebCacheEvent,
  type ResolveDidWebDeps,
} from '../internal/identity/web/did-web-cache.js';
export { didWebToUrl, MethodWeb, resolveDidWeb } from '../internal/identity/web/method-web.js';
export type {
  WebVhLogEntry,
  WebVhParameters,
  WebVhProof,
  WebVhWitnessParameter,
} from '../internal/identity/webvh/codec.js';
export type {
  WebVhCreateDocument,
  WebVhCreateOptions,
  WebVhCreateResult,
} from '../internal/identity/webvh/lifecycle/lifecycle.js';
export type { WebVhUpdateOptions } from '../internal/identity/webvh/lifecycle/lifecycle-update.js';
export {
  assertWebVhCandidateVerifies,
  collectWebVhWitnessProofs,
  createDidWebVh,
  createParallelDidWeb,
  createWebVhWitnessProof,
  dereferenceDidWebVh,
  MethodWebVh,
  type ParsedWebVhDidUrl,
  parseDidWebVhUrl,
  resolveDidWebVh,
  resolveDidWebVhFromWatcher,
  resolveDidWebVhWithMetadata,
  signDidWebVhLogEntry,
  stringifyDidWebVhLog,
  updateDidWebVh,
  updateKeyHash,
  type WebVhCollectWitnessProofsOptions,
  type WebVhDereferenceOptions,
  type WebVhDereferenceResult,
  type WebVhDidMetadata,
  type WebVhDidUrlQuery,
  type WebVhLogSigner,
  type WebVhParallelDidWeb,
  type WebVhParallelDidWebOptions,
  type WebVhResolution,
  type WebVhResolveOptions,
  type WebVhResolveWithMetadataOptions,
  type WebVhSignFn,
  type WebVhSignLogEntryOptions,
  type WebVhWitnessApprover,
  type WebVhWitnessFileItem,
  type WebVhWitnessMetadata,
  type WebVhWitnessProofSigner,
  type WebVhWitnessRequest,
} from '../internal/identity/webvh/method-webvh.js';
export type { DidNodeUrls } from '../wallet/did/did-node-urls.js';
export { createDidResolver, type DidResolverOptions } from '../wallet/did/did-resolver.js';
export { MAX_LINKED_DIDS } from '../wallet/did/linked-dids-limit.js';
