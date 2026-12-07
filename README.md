# VeriCerts Wallet SDK

TypeScript SDK for decentralized identifiers, verifiable credentials, and OpenID credential issuance and presentation.

## Install

The SDK requires Node.js 20.19.0 or later.

```sh
npm install @vericerts/vericerts-wallet-sdk
```

The package exposes typed entry points for common utilities, identity, credentials, issuance, and presentation. Import from an entry point listed in `package.json` under `exports`.

```ts
import { ErrorCodes } from '@vericerts/vericerts-wallet-sdk/common';
```

### `ethers` (optional peer dependency)

`ethers` is an optional peer dependency. Install it alongside the SDK when you import the ESM entry points that load it: `.` (the main entry), `./identity` and `./asset`.

```sh
npm install @vericerts/vericerts-wallet-sdk ethers@^6.17.0
```

Without `ethers`, importing those ESM entry points fails with `ERR_MODULE_NOT_FOUND` naming `ethers`. These entry points do not need it:

- `./aa`
- `./bitstring-status-list`
- `./common`
- `./credential`
- `./eudi`
- `./gdpr`
- `./keymanager`
- `./oid4vci`
- `./oid4vp`
- `./persona`
- `./trust`
- `./experimental`, `./experimental/eudi`, `./experimental/oid4vci`
- `./otel` (needs the OpenTelemetry peers instead)

The CommonJS build bundles `ethers`, so `require` of every entry point except `./otel` works without it.

npm does not install optional peer dependencies on its own, so a plain `npm install @vericerts/vericerts-wallet-sdk` leaves `ethers` out. To verify credential signatures and read Bitstring Status Lists, import only `./credential` and `./bitstring-status-list`. That install takes about 27 MB in `node_modules` (8 packages), instead of about 167 MB before `ethers` became a peer.

## Develop

Use Node.js 24 and the Bun version pinned in `.bun-version`.

```sh
bun install --frozen-lockfile
bun run check
bun run typecheck
bun run build
bun test src test/regression
```

## Release publisher

VeriCerts株式会社 publishes the VeriCerts Wallet SDK.
Git release tags in this repository use the package version with a `v` prefix.
For example, the tag for package version `0.1.0` is `v0.1.0`.

## License

[Apache License 2.0](LICENSE).
