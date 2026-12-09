# Changelog

## Unreleased

### Changed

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
