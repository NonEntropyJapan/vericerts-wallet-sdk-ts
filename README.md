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
- **Unsupported DCQL members.** In a SIOP login `dcql_query`, `credential_sets` and `multiple: true` are rejected with `8030` (`context.reason: unsupported_dcql_member`); they are only evaluated for OID4VP / EUDI presentations. `trusted_authorities` (type `aki`) is supported: the credential passed to `processSIOPv2Request` matches only if an Authority Key Identifier in its `x5c` header equals one of the listed values, otherwise the login fails with `3080` (`reason: credential_not_matching`).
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

## Release publisher

VeriCerts株式会社 publishes the VeriCerts Wallet SDK.
Git release tags in this repository use the package version with a `v` prefix.
For example, the tag for package version `0.1.0` is `v0.1.0`.

## License

[Apache License 2.0](LICENSE).
