# Changelog

## Unreleased

### Added

- Public entries now export names that public signatures already used but that could not be imported by name: `Logger`, `LogAttributes`, `LogValue`, `Metrics`, `Counter`, `Gauge`, `Histogram`, `Labels`, `Tracer`, `Span`, `SpanOptions`, `Attributes`, `AttributeValue`, `DidApi` and `ImportMnemonicOptions` (main entry, via `exports/wallet.ts`); `createDereferenceBudget` and `DereferenceBudget` (main entry, via `exports/did-signing.ts`); `updateKeyHash` (main entry and `./identity`); and the type `MatchCredentialsOptions` (`./experimental`).
- Types that public signatures already referenced are now importable by name (found by scanning the emitted `dist/**/*.d.ts`): `EvmSendRequest`, `EvmTxParams`, `EvmTxEstimate` (`./asset` and main entry); `SubmitPresentationOptions` (main entry); `LimitDisclosure`, `TypeMetadataSchemaSource` (`./credential` and main entry); `UnpackMessageOptions` (main entry); `DashboardLogTailAnchor` (`./gdpr` and main entry); `RandomBytes` (main entry); `NamingConstraints`, `StatementConstraints`, `CaConstraints`, `NameConstraints`, `AltNames`, `Subtrees` (`./trust` and main entry); `RelationshipKey`, `Erc1056Events`, `OwnerChangeEvent`, `AttributeChangeEvent`, `MethodEthrOptions`, `IpidGatewayConfig`, `IpidIdKind`, `DidPkhAccount`, `WebVhCreateOptions`, `WebVhCreateResult`, `WebVhCreateDocument`, `WebVhUpdateOptions`, `WebVhLogEntry`, `WebVhParameters`, `WebVhWitnessParameter`, `WebVhProof` (`./identity` and main entry); and the experimental types `DpopProofFactory`, `DpopProofContext`, `JarFederationTrustAnchorOption` (`./experimental`, the last also in `./experimental/eudi`).
- `verificationTime` option on `verifyCredentialStrict` / `verifyCredential` (`VerifyCredentialFacadeOptions`) and `verifySdJwt` (`VerifySdJwtFacadeOptions`): an ISO 8601 time with a `Z` or `±hh:mm` offset. For did:ebsi issuers the issuer key is resolved from the DID Document valid at that time (`MethodEbsi.resolveAt`, cached per time). Only the time the caller passes is trusted; the pre-signature `iat` / `nbf` / `validFrom` are never used as a DID resolution time. Without it, resolution is unchanged (current time). A malformed value is rejected with `2001` (`context.reason: "invalid_verification_time"`) before any resolution, for every DID method. Time claims such as `exp` are still evaluated at `nowSeconds`. `Resolver.resolveAt` and the optional `DidResolverLike.resolveAt` carry the capability; resolvers and methods without it fall back to `resolve`. DID methods referenced from the issuer's verification relationships are still resolved at the current time.
- `verifyDelegatedKeyAgreement(resolver, { delegatedDid, controllerDid }, heldPublicKeyJwk)` checks that a held P-256 key is listed in the `keyAgreement` of a delegated DID (embedded, or referenced by DID URL) and returns its `kid`. It resolves the delegated DID on every call (no cache) and applies the same controller rule as `verifyDelegatedKey`. A key listed only in `authentication` / `assertionMethod` fails with `2017` (`context.reason`: `relationship_not_granted`; `no_matching_verification_method` when it is listed nowhere). A delegated DID that does not list the controller, or is deactivated, fails with `2006`; a held key that is not P-256 fails with `1030`; resolution failures and an invalid or mismatched document fail with the resolution codes / `2010`. `SigningRelationship` is unchanged, so a `keyAgreement` key is never chosen to sign.
- `inlineExternalMethods` accepts an optional `onFailure(error)` callback. When it is set, a reference to another DID's verification method that cannot be followed (resolution failure, deactivated, mismatched, over the reference budget) is dropped from the returned document and reported to the callback instead of throwing; the key selected from the result still comes only from references that were followed. Without it, the first failure throws as before.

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
