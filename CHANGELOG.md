# Changelog

## Unreleased

### Added

- `verifyDelegatedKeyAgreement(resolver, { delegatedDid, controllerDid }, heldPublicKeyJwk)` checks that a held P-256 key is listed in the `keyAgreement` of a delegated DID (embedded, or referenced by DID URL) and returns its `kid`. It resolves the delegated DID on every call (no cache) and applies the same controller rule as `verifyDelegatedKey`. A key listed only in `authentication` / `assertionMethod` fails with `2017`. `SigningRelationship` is unchanged, so a `keyAgreement` key is never chosen to sign.

### Changed

- References from a verification relationship to another DID's verification method now return a `kid` based on the referenced DID even when that DID's document writes the method `id` as a relative `#fragment` (before, `verifyDelegatedKey` / `resolveDelegatedSigner` could return a `kid` under the delegated DID).
- EOA transfers on Filecoin (chainId `314`) may now use a `gasLimit` up to 100M (`buildTransferTx` / `signAndSendTransaction`). All other chains keep the 10M limit, as does any non-integer `chainId`. The `gasPrice` limit, the total-fee limit and the UserOperation `callGasLimit` limit are unchanged.
- `ethers` is now an optional peer dependency (`^6.17.0`). Install it yourself to use the ESM entry points `.`, `./identity` and `./asset`; without it they fail with `ERR_MODULE_NOT_FOUND` naming `ethers`. The CommonJS build bundles `ethers` and is unaffected. This is a breaking change for 0.x, so the next release raises the minor version.
- `viem`, `permissionless`, `@scure/base`, `@scure/bip32`, `@scure/bip39`, `jsonpath-plus` and `@zxcvbn-ts/*` are no longer runtime `dependencies`. They were already bundled into `dist`, so nothing reads them at run time. They stay in `NOTICE` and the SBOM.
- `dependencies` is now `cbor-x` (read by the CommonJS bundle), `@noble/curves` (referenced by the public type declarations) and `@noble/hashes`.
- A package that only needs `./credential` and `./bitstring-status-list` now installs about 27 MB (8 packages) instead of about 167 MB.
- The CommonJS `./aa` entry is now its own bundle (like `./bitstring-status-list`) instead of a picker into the shared bundle, so `require('@vericerts/vericerts-wallet-sdk/aa')` no longer loads the bundled `ethers`, `viem` and `permissionless`. `VericertsError` is still the same class as the main entry's.
