# Changelog

## Unreleased

### Added

- Public entries now export names that public signatures already used but that could not be imported by name: `Logger`, `LogAttributes`, `LogValue`, `Metrics`, `Counter`, `Gauge`, `Histogram`, `Labels`, `Tracer`, `Span`, `SpanOptions`, `Attributes`, `AttributeValue`, `DidApi` and `ImportMnemonicOptions` (main entry, via `exports/wallet.ts`); `createDereferenceBudget` and `DereferenceBudget` (main entry, via `exports/did-signing.ts`); `updateKeyHash` (main entry and `./identity`); and the type `MatchCredentialsOptions` (`./experimental`).
- `verificationTime` option on `verifyCredentialStrict` / `verifyCredential` (`VerifyCredentialFacadeOptions`) and `verifySdJwt` (`VerifySdJwtFacadeOptions`): an ISO 8601 time with a `Z` or `±hh:mm` offset. For did:ebsi issuers the issuer key is resolved from the DID Document valid at that time (`MethodEbsi.resolveAt`, cached per time). Only the time the caller passes is trusted; the pre-signature `iat` / `nbf` / `validFrom` are never used as a DID resolution time. Without it, resolution is unchanged (current time). A malformed value is rejected with `2001` (`context.reason: "invalid_verification_time"`) before any resolution, for every DID method. Time claims such as `exp` are still evaluated at `nowSeconds`. `Resolver.resolveAt` and the optional `DidResolverLike.resolveAt` carry the capability; resolvers and methods without it fall back to `resolve`. DID methods referenced from the issuer's verification relationships are still resolved at the current time.

### Changed

- `ethers` is now an optional peer dependency (`^6.17.0`). Install it yourself to use the ESM entry points `.`, `./identity` and `./asset`; without it they fail with `ERR_MODULE_NOT_FOUND` naming `ethers`. The CommonJS build bundles `ethers` and is unaffected. This is a breaking change for 0.x, so the next release raises the minor version.
- `viem`, `permissionless`, `@scure/base`, `@scure/bip32`, `@scure/bip39`, `jsonpath-plus` and `@zxcvbn-ts/*` are no longer runtime `dependencies`. They were already bundled into `dist`, so nothing reads them at run time. They stay in `NOTICE` and the SBOM.
- `dependencies` is now `cbor-x` (read by the CommonJS bundle), `@noble/curves` (referenced by the public type declarations) and `@noble/hashes`.
- A package that only needs `./credential` and `./bitstring-status-list` now installs about 27 MB (8 packages) instead of about 167 MB.
- The CommonJS `./aa` entry is now its own bundle (like `./bitstring-status-list`) instead of a picker into the shared bundle, so `require('@vericerts/vericerts-wallet-sdk/aa')` no longer loads the bundled `ethers`, `viem` and `permissionless`. `VericertsError` is still the same class as the main entry's.
