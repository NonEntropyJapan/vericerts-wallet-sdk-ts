# Changelog

## Unreleased

### Added

- DCQL: `trusted_authorities` (type `aki`), `claim_sets`, integer and `null` elements in claims paths, `credential_sets` and `multiple: true` are now parsed and evaluated. Invalid shapes are rejected with the existing `8030` (`context.reason`: `invalid_trusted_authorities`, `invalid_claim_sets`, `invalid_claim_id`, `invalid_claim_path`, `invalid_credential_sets`, `invalid_credential_query_id`; other `trusted_authorities` types stay `unsupported_dcql_member`). No new error codes.
- `planDcqlPresentation(query, credentials)` returns the candidates per Credential Query, the satisfiable `credential_sets` options and the optional sets. `resolveDcqlSelection(plan, choice?)` validates a selection and fills in the defaults. `Wallet.presentPID` / `Wallet.presentEAA` accept `opts.selection`; an out-of-range selection is `8035` and nothing is signed or sent.
- `submitPresentation` returns `{ redirectUri? }`, the verified `redirect_uri` of the Verifier's `direct_post` response (HAIP section 5.1 same-device flow). `Wallet.presentPID` / `Wallet.presentEAA` accept `opts.onVerifierRedirect` to follow it. A `redirect_uri` that is not a public https URL without userinfo is `8035` (`reason: redirect_uri_unsafe`, after the presentation was sent).
- `QueryableCredential.authorityKeyIds` and an optional `raw` argument on `toQueryableFromVc` supply the `aki` values from the `x5c` header of the held credential.

### Fixed

- `evaluateDcql` and `findMatchingCredentialIndexes` read the requirement array own-only; a hole in a sparse array is rejected with `8030` instead of evaluating a value from `Array.prototype`.

### Breaking

- BREAKING CHANGE: the `vp_token` that answers a `dcql_query` is now the DCQL form only: an object keyed by the Credential Query `id` (an array of presentations for `multiple: true`). The old forms (a string, or an array of strings) are no longer sent for `dcql_query`. SIOP login and Presentation Exchange responses are unchanged.
- BREAKING CHANGE: `submitPresentation` resolves to `{ redirectUri?: string }` instead of `void`; `buildVPToken` returns `DcqlVpToken` for a request with `dcql_query`.

### Changed

- `ethers` is now an optional peer dependency (`^6.17.0`). Install it yourself to use the ESM entry points `.`, `./identity` and `./asset`; without it they fail with `ERR_MODULE_NOT_FOUND` naming `ethers`. The CommonJS build bundles `ethers` and is unaffected. This is a breaking change for 0.x, so the next release raises the minor version.
- `viem`, `permissionless`, `@scure/base`, `@scure/bip32`, `@scure/bip39`, `jsonpath-plus` and `@zxcvbn-ts/*` are no longer runtime `dependencies`. They were already bundled into `dist`, so nothing reads them at run time. They stay in `NOTICE` and the SBOM.
- `dependencies` is now `cbor-x` (read by the CommonJS bundle), `@noble/curves` (referenced by the public type declarations) and `@noble/hashes`.
- A package that only needs `./credential` and `./bitstring-status-list` now installs about 27 MB (8 packages) instead of about 167 MB.
- The CommonJS `./aa` entry is now its own bundle (like `./bitstring-status-list`) instead of a picker into the shared bundle, so `require('@vericerts/vericerts-wallet-sdk/aa')` no longer loads the bundled `ethers`, `viem` and `permissionless`. `VericertsError` is still the same class as the main entry's.
