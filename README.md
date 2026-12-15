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
- `./anchor`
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

## Connect to vericerts-anchor

`@vericerts/vericerts-wallet-sdk/anchor` (`@experimental`) wraps the anchor-specific checks around two existing flows: receiving the operator credential (OID4VCI, `Wallet.receiveCredential`) and the Anchor login (SIOPv2 `vp_token id_token` with `direct_post`, `processSIOPv2Request`). Signature, envelope and expiry checks stay in those flows and are not relaxed. A complete, type-checked sample is in [`examples/anchor-connect/`](examples/anchor-connect/index.ts).

Two values from the anchor operator configure a connection:

| Value | Meaning |
| --- | --- |
| `anchorDid` | The anchor's issuer DID: the `issuer` of the operator credential. It is not the Credential Issuer URL. |
| `anchorOrigin` | The anchor's https origin, such as `https://anchor.example.com`: the origin of the login request's response URI and `client_id`. No path, no trailing `/`, no userinfo. |

```ts
import { createWallet, MemoryStorage } from '@vericerts/vericerts-wallet-sdk';
import { createAnchorConnection } from '@vericerts/vericerts-wallet-sdk/anchor';
import { processSIOPv2Request } from '@vericerts/vericerts-wallet-sdk/oid4vp';

const anchor = createAnchorConnection({ anchorDid, anchorOrigin });

// 1. Receive the operator credential (the offer targets the active persona's DID).
const wallet = await createWallet({ storage: new MemoryStorage() });
// ... importMnemonic, createPersona, setActivePersona
const received = await anchor.receiveOperatorCredential(wallet, offerUri);

// 2. Answer a login request: check it is addressed to this anchor, then present the credential.
anchor.assertAnchorLoginRequest(authorizationRequest);
const response = await processSIOPv2Request(authorizationRequest, personaDid, signer, {
  nowSeconds: Math.floor(Date.now() / 1000),
  credential: received.raw,
});
// POST response.idToken, response.vpToken and response.state to response.redirectUri.
```

`receiveOperatorCredential` fails unless the credential is a `jwt_vc_json` credential of type `VeriCertsOperatorCredential`, issued by `anchorDid`, with `credentialSubject.id` equal to the active holder DID. When the login request carries a `dcql_query`, `processSIOPv2Request` puts the credential into the `vp+jwt` as an Enveloped VC; if no credential is passed or it does not match the query, it fails with `3080` and never returns a presentation without the credential. A request without `dcql_query` is answered as before.

Common pitfalls:

- **Wrong issuer DID.** `anchorDid` must be the DID the anchor signs operator credentials with. A credential from any other issuer is rejected (`3080`, `reason: issuer_not_anchor`), even if its signature is valid.
- **Response origin.** `assertAnchorLoginRequest` rejects a request whose `redirect_uri`, `response_uri` or `client_id` origin differs from `anchorOrigin` (`4001`). Compare scheme, host and port: `https://anchor.example.com:8443` is a different origin. Call it before `processSIOPv2Request`.
- **Credentials without envelope claims.** The JWT must carry `iss`, `sub`, `nbf` and `exp` that match the credential body. A credential missing them (or with a different `exp`) is rejected by the receive flow (`3002`). The receive flow does not persist the credential, and the helper returns it only after every check above passes; store `received.raw` yourself.
- **One subject.** `receiveOperatorCredential` expects a single `credentialSubject` object; a credential with an array of subjects is rejected (`3012`).
- **Unsupported query formats.** If the login request's `dcql_query` asks for a format the SDK cannot evaluate (for example `mso_mdoc`) and a credential is passed, `processSIOPv2Request` fails with `8050`; with no credential it fails with `3080`.
- **Unsupported DCQL members.** In a SIOP login `dcql_query`, `credential_sets`, `multiple: true` and `trusted_authorities` are rejected with `8030` (`context.reason: unsupported_dcql_member`); they are only evaluated for OID4VP / EUDI presentations.
- **Not your credential.** A credential whose `credentialSubject.id` is not the active persona's DID is rejected (`3012`). Receive it with the persona that the anchor issued it to.

## Develop

Use Node.js 24 and the Bun version pinned in `.bun-version`.

```sh
bun install --frozen-lockfile
bun run check
bun run typecheck
bun run build
bun test src test/regression
```

## Releases

VeriCerts株式会社 publishes the VeriCerts Wallet SDK to npm as `@vericerts/vericerts-wallet-sdk`. This repository is public, and releases are published from GitHub Actions through npm Trusted Publishing (OIDC, no npm token), which attaches npm provenance.

### Branches and what they publish

| Event | npm version | dist-tag |
| --- | --- | --- |
| Merge into `develop` | `n.m.(o+1)-next.k` (prerelease, `k` counts up) | `next` |
| Merge into `main` | `n.m.(o+1)` (patch bump) | `latest` |
| Push of a `vN.M.O` tag on `main` | exactly `N.M.O` | `latest` |

`n.m.o` is the current `latest`. The next merge into `main` after a tag continues from the tagged version with a patch bump. Skipped patch numbers are acceptable. A merge that does not change the distribution (the packed SDK is identical to the previous release) publishes nothing.

`npm install @vericerts/vericerts-wallet-sdk` installs `latest`; `npm install @vericerts/vericerts-wallet-sdk@next` installs the newest prerelease.

### Raising the minor or major version

A merge never raises minor or major. To release one:

1. In one commit on `main`, set the new version in `package.json`, `SDK_VERSION` in `src/index.ts` and `generatedFrom` in `schemas/conformance-vectors.json`. Until 1.0, a BREAKING change raises the minor version (`0.2.x` → `0.3.0`), not the major version. While those three files name a version above `latest`, merges into `main` publish nothing (`manual-release-pending`).
2. After CI passes on that exact `main` commit, push the tag `vN.M.O` (for example `v0.3.0`) on it. The tag must equal the `package.json` version and be the next minor or major above `latest`.

The tag run publishes that version under `latest`.

### Gates: nothing is published until an administrator turns it on

Automatic publishing is off. Without the repository variables below, the continuous publishing jobs of `.github/workflows/ci.yml` (`continuous-plan`, `continuous-artifact`, `continuous-readback`, `continuous-publish`) are skipped and the rest of CI is unchanged. A pull request, a fork or an unprotected ref never publishes.

| Repository variable (Actions variables) | Effect when `true` / set |
| --- | --- |
| `SDK_CONTINUOUS_RELEASE_CHECKPOINT` | Required. The reviewed JSON checkpoint that anchors the release history (see `scripts/ci/README.md`, "Continuous SDK evidence"). |
| `SDK_CONTINUOUS_PUBLISH_ENABLED` | Master gate. Alone it enables `develop` → `next`. |
| `SDK_CONTINUOUS_PUBLISH_MAIN_ENABLED` | Also enables `main` → patch under `latest`. |
| `SDK_CONTINUOUS_PUBLISH_TAG_ENABLED` | Also enables `vN.M.O` tags under `latest`. |

Turn them on only after `0.2.0` has been released. Before that, an administrator also sets up (outside this repository's code):

- the `develop` branch (see below) and a protection rule for it, `main` and the `v*` tags, because the jobs require a protected ref;
- the GitHub environment `sdk-continuous-publish`, with deployment branches and tags limited to `main`, `develop` and `v*`;
- the npm Trusted Publisher entry for this repository, workflow `ci.yml`, environment `sdk-continuous-publish`.

Create `develop` once, from `main`:

```sh
git fetch origin
git push origin origin/main:refs/heads/develop
```

### Manual release

`.github/workflows/sdk-release.yml` ("SDK Release") releases any version by hand from `main`, after environment approval; run it with `dry_run: true` first. See `scripts/ci/README.md`, "Publishing a release". It is independent of the gates above.

Git release tags use the package version with a `v` prefix. For example, the tag for package version `0.1.0` is `v0.1.0`.

## License

[Apache License 2.0](LICENSE).
