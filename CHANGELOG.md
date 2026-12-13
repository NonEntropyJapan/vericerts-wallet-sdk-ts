# Changelog

## Unreleased

### Added

- DCQL: `trusted_authorities` (type `aki`), `claim_sets` and integer and `null` elements in claims paths are now parsed and evaluated, as are `credential_sets` and `multiple: true`, for OID4VP / EUDI presentations. SIOP login (`processSIOPv2Request`) still rejects `credential_sets` and `multiple: true`, and also rejects `trusted_authorities`, with `8030` (`context.reason: unsupported_dcql_member`). Invalid shapes are rejected with the existing `8030` (`context.reason`: `invalid_trusted_authorities`, `invalid_claim_sets`, `invalid_claim_id`, `invalid_claim_path`, `invalid_credential_sets`, `invalid_credential_query_id`; other `trusted_authorities` types stay `unsupported_dcql_member`). No new error codes.
- `planDcqlPresentation(query, credentials, budget?)` returns the candidates per Credential Query, the satisfiable `credential_sets` options and the optional sets. `resolveDcqlSelection(plan, choice?)` validates a selection and fills in the defaults. `Wallet.presentPID` / `Wallet.presentEAA` accept `opts.selection`; an out-of-range selection is `8035` and nothing is signed or sent. The optional third argument `budget` (`createDcqlWorkBudget()` from `./oid4vp`) is a work budget to share across several evaluations; omitted, a new one is used.
- `submitPresentation` returns `{ redirectUri? }`, the verified `redirect_uri` of the Verifier's `direct_post` response (HAIP section 5.1 same-device flow). `Wallet.presentPID` / `Wallet.presentEAA` accept `opts.onVerifierRedirect` to follow it. A `redirect_uri` that is not a public https URL without userinfo is `8035` (`reason: redirect_uri_unsafe`, after the presentation was sent).
- `VericertsErrorOptions` (public, from `./errors` and the common entry) gains an optional `retriable?: boolean` that overrides the registry value for that instance; a non-boolean value is ignored. It is used for `8035` `redirect_uri_unsafe` (`retriable: false`).
- `QueryableCredential.authorityKeyIds` and an optional `raw` argument on `toQueryableFromVc` supply the `aki` values from the `x5c` header of the held credential.
- `claim_sets`: the SDK picks the first satisfiable set automatically and reports it as `claimSetIndex` on the candidate (`DcqlCandidate.claimSetIndex`, and `CredentialMatch.claimSetIndex` / `matchedClaimPaths` from `evaluateDcql`). Claims the chosen set does not take are dropped from the disclosure even if they are inside the caller's `disclosedClaims`. The granularity is the top-level key: when the chosen path is `['address', 'street']`, an unchosen `['address', 'city']` stays disclosed as long as `address` is in `disclosedClaims`.
- Defaults when `opts.selection` is omitted: the first satisfiable option of each required Credential Set, the first candidate of each Credential Query, and no optional sets. The credential matching behind `Wallet.matchCredentials` and `Wallet.createPresentation` (internal `matchCredentialsAgainstRequest` / `matchCredentials`, which are not exported from any entry) returns no match for a Credential Query with `trusted_authorities` (there is no raw credential to read `x5c` from), and for a query with `credential_sets` it returns only the candidates a satisfiable option can use (empty if a required set is unsatisfiable).
- `redirectUri` is read only from a 2xx `application/json` response body of at most 8 KiB; any other response yields `{}`.
- New public type names: `SubmitPresentationResult`, `OnVerifierRedirect`, `PresentEAAOptions`, `DcqlVpToken`, `VpToken`, `DcqlSelection`, `DcqlPresentationPlan`, `DcqlQueryPlan`, `DcqlOptionPlan`, `DcqlSetPlan`, `DcqlSetSelection`, `DcqlPresentationChoice` and `DcqlResolvedSelection`.
- Public entries now export names that public signatures already used but that could not be imported by name: `Logger`, `LogAttributes`, `LogValue`, `Metrics`, `Counter`, `Gauge`, `Histogram`, `Labels`, `Tracer`, `Span`, `SpanOptions`, `Attributes`, `AttributeValue`, `DidApi` and `ImportMnemonicOptions` (main entry, via `exports/wallet.ts`); `createDereferenceBudget` and `DereferenceBudget` (main entry, via `exports/did-signing.ts`); `updateKeyHash` (main entry and `./identity`); and the type `MatchCredentialsOptions` (`./experimental`).
- Types that public signatures already referenced are now importable by name (found by scanning the emitted `dist/**/*.d.ts`): `EvmSendRequest`, `EvmTxParams`, `EvmTxEstimate` (`./asset` and main entry); `SubmitPresentationOptions` (main entry); `LimitDisclosure`, `TypeMetadataSchemaSource` (`./credential` and main entry); `UnpackMessageOptions` (main entry); `DashboardLogTailAnchor` (`./gdpr` and main entry); `RandomBytes` (main entry); `NamingConstraints`, `StatementConstraints`, `CaConstraints`, `NameConstraints`, `AltNames`, `Subtrees` (`./trust` and main entry); `RelationshipKey`, `Erc1056Events`, `OwnerChangeEvent`, `AttributeChangeEvent`, `MethodEthrOptions`, `IpidGatewayConfig`, `IpidIdKind`, `DidPkhAccount`, `WebVhCreateOptions`, `WebVhCreateResult`, `WebVhCreateDocument`, `WebVhUpdateOptions`, `WebVhLogEntry`, `WebVhParameters`, `WebVhWitnessParameter`, `WebVhProof` (`./identity` and main entry); and the experimental types `DpopProofFactory`, `DpopProofContext`, `JarFederationTrustAnchorOption` (`./experimental`, the last also in `./experimental/eudi`).
- `verificationTime` option on `verifyCredentialStrict` / `verifyCredential` (`VerifyCredentialFacadeOptions`) and `verifySdJwt` (`VerifySdJwtFacadeOptions`): an ISO 8601 time with a `Z` or `±hh:mm` offset. For did:ebsi issuers the issuer key is resolved from the DID Document valid at that time (`MethodEbsi.resolveAt`, cached per time). Only the time the caller passes is trusted; the pre-signature `iat` / `nbf` / `validFrom` are never used as a DID resolution time. Without it, resolution is unchanged (current time). A malformed value is rejected with `2001` (`context.reason: "invalid_verification_time"`) before any resolution, for every DID method. Time claims such as `exp` are still evaluated at `nowSeconds`. `Resolver.resolveAt` and the optional `DidResolverLike.resolveAt` carry the capability; resolvers and methods without it fall back to `resolve`. DID methods referenced from the issuer's verification relationships are still resolved at the current time.
- `bindX509HashResponseUriToSanOrigin?: boolean` on `JarTrustOptions` (so on `verifyJarSignature`, `fetchJAR` and `parsePresentationRequest`; `PresentDeps.jarTrust` forwards it). Default `false`: OID4VP 1.0 section 5.9.3 and HAIP do not require `response_uri` to share an origin with anything for `x509_hash`, so the default keeps accepting a Verifier that hosts `response_uri` on another host. When `true`, a `client_id=x509_hash:…` request is rejected with `8030` unless the `response_uri` origin (scheme, host, port) equals the origin of the leaf certificate's SubjectAltName URI: `context.reason` is `jar_x509_hash_san_origin_missing` (no SAN URI, or one that is not an origin) or `jar_x509_hash_response_uri_origin_mismatch`. The check runs after the existing `jar_response_uri_not_public` check; the rejection carries no certificate, URI or hash value. URL-type `client_id` binding is unchanged.
- `verifyDelegatedKeyAgreement(resolver, { delegatedDid, controllerDid }, heldPublicKeyJwk)` checks that a held P-256 key is listed in the `keyAgreement` of a delegated DID (embedded, or referenced by DID URL) and returns its `kid`. It resolves the delegated DID on every call (no cache) and applies the same controller rule as `verifyDelegatedKey`. A key listed only in `authentication` / `assertionMethod` fails with `2017` (`context.reason`: `relationship_not_granted`; `no_matching_verification_method` when it is listed nowhere). A delegated DID that does not list the controller, or is deactivated, fails with `2006`; a held key that is not P-256 fails with `1030`; resolution failures and an invalid or mismatched document fail with the resolution codes / `2010`. `SigningRelationship` is unchanged, so a `keyAgreement` key is never chosen to sign.
- `inlineExternalMethods` accepts an optional `onFailure(error)` callback. When it is set, a reference to another DID's verification method that cannot be followed (resolution failure, deactivated, mismatched, over the reference budget) is dropped from the returned document and reported to the callback instead of throwing; the key selected from the result still comes only from references that were followed. Without it, the first failure throws as before.

### Fixed

- `evaluateDcql` and `findMatchingCredentialIndexes` read the requirement array own-only; a hole in a sparse array is rejected with `8030` instead of evaluating a value from `Array.prototype`.

### Breaking

- BREAKING CHANGE: the `vp_token` that answers a `dcql_query` is now the DCQL form only: an object keyed by the Credential Query `id` (an array of presentations for `multiple: true`). The old forms (a string, or an array of strings) are no longer sent for `dcql_query`. SIOP login and Presentation Exchange responses are unchanged.
- BREAKING CHANGE: `submitPresentation` resolves to `{ redirectUri?: string }` instead of `void`; the return type of `buildVPToken` is the union `VpToken` (`string | string[] | DcqlVpToken`), and for a request with `dcql_query` the value is a `DcqlVpToken` at runtime.
- BREAKING CHANGE: `Wallet.presentPID` / `Wallet.presentEAA` (and `presentPIDCredential` / `presentEAACredential`) now plan the held credentials against `dcql_query` before signing. A request that cannot be satisfied is `8035` (`context.reason: no_matching_credential`) before anything is sent. The default is one candidate per Credential Query, so `multiple: true` presents only the first (Q)EAA unless `opts.selection` is passed; before, every (Q)EAA matching `vctFilter` was sent as an array. Migration: pass `opts.selection` built from `planDcqlPresentation` / `resolveDcqlSelection`.
- BREAKING CHANGE: the type of `DcqlClaim.path` is now `readonly DcqlClaimPathElement[]` (`string | number | null`) instead of `readonly string[]`. Migration: narrow each element with `typeof`.
- BREAKING CHANGE: `buildVPToken` for a request with `dcql_query` throws `8035` with `context.reason` `credential_query_unresolved` (several Credential Queries and no `credentialQueryId` on the input), `credential_query_unknown` or `multiple_not_allowed`. Set `credentialQueryId` on each input. The return type is now the union `VpToken` (`string | string[] | DcqlVpToken`).
- BREAKING CHANGE: `submitPresentation` throws `8035` (`context.reason: redirect_uri_unsafe`, `context.presentation: 'submitted'`, `retriable: false`) when a 2xx JSON response carries an unsafe `redirect_uri` (not a public https URL, with userinfo, containing a raw backslash, whitespace or control character, or not a string). The returned `redirectUri` is the normalized URL `href`. The presentation has already been sent; do not resend it.
- BREAKING CHANGE: the `8030` `context.reason` `duplicate_credential_id` is renamed `invalid_credential_query_id`.
- These are breaking changes for 0.x, so the next release raises the minor version.

### Changed

- References from a verification relationship to another DID's verification method now return a `kid` based on the referenced DID even when that DID's document writes the method `id` as a relative `#fragment` (before, `verifyDelegatedKey` / `resolveDelegatedSigner` could return a `kid` under the delegated DID).
- EOA transfers on Filecoin (chainId `314`) may now use a `gasLimit` up to 100M (`buildTransferTx` / `signAndSendTransaction`). All other chains keep the 10M limit, as does any non-integer `chainId`. The `gasPrice` limit, the total-fee limit and the UserOperation `callGasLimit` limit are unchanged.
- `ethers` is now an optional peer dependency (`^6.17.0`). Install it yourself to use the ESM entry points `.`, `./identity` and `./asset`; without it they fail with `ERR_MODULE_NOT_FOUND` naming `ethers`. The CommonJS build bundles `ethers` and is unaffected. This is a breaking change for 0.x, so the next release raises the minor version.
- `viem`, `permissionless`, `@scure/base`, `@scure/bip32`, `@scure/bip39`, `jsonpath-plus` and `@zxcvbn-ts/*` are no longer runtime `dependencies`. They were already bundled into `dist`, so nothing reads them at run time. They stay in `NOTICE` and the SBOM.
- `dependencies` is now `cbor-x` (read by the CommonJS bundle), `@noble/curves` (referenced by the public type declarations) and `@noble/hashes`.
- A package that only needs `./credential` and `./bitstring-status-list` now installs about 27 MB (8 packages) instead of about 167 MB.
- The CommonJS `./aa` entry is now its own bundle (like `./bitstring-status-list`) instead of a picker into the shared bundle, so `require('@vericerts/vericerts-wallet-sdk/aa')` no longer loads the bundled `ethers`, `viem` and `permissionless`. `VericertsError` is still the same class as the main entry's.
- The development dependency `viem` is now `~2.58.10` (was `^2.54.2`). `viem` is bundled into `dist` at build time, so the bundled copy is now 2.58.10; it is not a runtime dependency of the published package. The type check, build, smoke tests and test suite pass unchanged. `viem` 2.58.10 adds an optional peer dependency `mppx` (`>=0.17.0`) that this repository does not use.
- This repository's `package.json` now sets `overrides` so `ws` resolves to `^8.23.0` (GHSA-37g9-w4hg-h9qr, a memory exhaustion DoS through unbounded automatic pong responses in `ws` `>=8.0.0 <8.23.0`). `bun.lock` now resolves a single `ws` 8.23.1 and `bun audit` reports no High or Critical advisories. A regression test (`scripts/__tests__/ci-ws-override.test.ts`) checks the override and every `ws` entry in `bun.lock`.

### Notice for consumers

- The `overrides` above apply only to installs of this package's own repository. They are not part of the published package and do not affect your install. `ethers` 6.17.0 pins `ws` to exactly 8.21.0, which is affected by GHSA-37g9-w4hg-h9qr. If you use `ethers`, force `ws` to `>=8.23.0` in your own project until `ethers` publishes a release that does it.
  - npm and bun: add to your `package.json`:
    ```json
    {
      "overrides": {
        "ws": "^8.23.0"
      }
    }
    ```
  - yarn: add `"resolutions": { "ws": "^8.23.0" }` to your `package.json`.
  - pnpm: add `"pnpm": { "overrides": { "ws": "^8.23.0" } }` to your `package.json`.
  - Then reinstall (`npm install`, `bun install`, `yarn install` or `pnpm install`) and check with `npm ls ws` (or `bun pm ls --all`, `yarn why ws`, `pnpm why ws`) that every `ws` is `>=8.23.0`.

## 0.1.2 - 2026-12-04

- First release built and published by this repository's CI. The SDK source is the same as 0.1.1; the package was rebuilt here, so its packed files differ.

## 0.1.1 - 2026-12-02

- Published before this repository's CI took over releases. No changelog entry was kept.

## 0.1.0 - 2026-11-26

- First stable release. No changelog entry was kept.
