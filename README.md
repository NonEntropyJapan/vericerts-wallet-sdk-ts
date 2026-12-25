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
- `./status-list`
- `./trust`
- `./experimental`, `./experimental/eudi`, `./experimental/oid4vci`
- `./otel` (needs the OpenTelemetry peers instead)

The CommonJS build bundles `ethers`, so `require` of every entry point except `./otel` works without it.

npm does not install optional peer dependencies on its own, so a plain `npm install @vericerts/vericerts-wallet-sdk` leaves `ethers` out. To verify credential signatures and read Bitstring Status Lists or Token Status Lists, import only `./credential`, `./bitstring-status-list` and `./status-list`. That install takes about 27 MB in `node_modules` (8 packages), instead of about 167 MB before `ethers` became a peer.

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

## Interactive Authorization (experimental)

`requestTokenViaInteractiveAuthorization` from `./experimental/oid4vci` is an `@experimental` proof of concept of OpenID4VCI 1.1 Interactive Authorization. It follows [Working Group Draft -01](https://openid.github.io/OpenID4VCI/openid-4-verifiable-credential-issuance-1_1-wg-draft.html), which has **not reached Implementers Draft**: names and behaviour will change without a compatibility guarantee. It is off unless you call it; the OID4VCI 1.0 flows do not use it.

```ts
import { requestTokenViaInteractiveAuthorization } from '@vericerts/vericerts-wallet-sdk/experimental/oid4vci';

const token = await requestTokenViaInteractiveAuthorization(
  { authorizationServer: 'https://as.example.com', clientId, authorizationDetails },
  {
    // Ask the user for consent, then return the SD-JWT VCs to present. Throw to decline.
    present: async ({ authorizationServer, dcqlQuery }) => [
      { format: 'dc+sd-jwt', sdJwt, disclosedClaims: ['nickname'], signer: holderSigner },
    ],
  },
);
// Request the credential with `token.accessToken` through `requestCredential`.
```

Supported: unsigned `urn:openid:dcp:ia:openid4vp_presentation` requests for SD-JWT VC with `response_mode=ia_post` and a `nonce` of at least 22 characters. The Key Binding JWT `aud` is `ia:` followed by the derived origin of the Authorization Challenge Endpoint (Appendix A.3.5).

Not supported (the call fails): signed presentation requests, `ia_post.jwt`, other credential formats, client authentication at the challenge endpoint, DPoP, and `urn:openid:dcp:ia:auth_via_web`. For `auth_via_web` only the type boundary exists (`InteractiveAuthorizationWebHandler`); the SDK does not advertise it and has no browser or app UI for it.

`iss`: draft -01 does not define it for these responses, so by default a response without `iss` is accepted and a different `iss` is rejected. Pass `verifyIssuer` to change the rule, for example to require it.

## Issue a VCDM 2.0 VC-JWT

`issueCredential` / `issueCredentialAsync` produce the JWT-VC 1.1 shape: `typ: JWT`, the credential wrapped in a `vc` claim, dates named `issuanceDate` / `expirationDate`. For a W3C VCDM 2.0 VC-JWT (VC-JOSE-COSE) use `issueCredentialV2` / `issueCredentialV2Async` from `@vericerts/vericerts-wallet-sdk/credential`:

- the JWS header is `typ: vc+jwt`;
- there is no `vc` claim: the payload is the credential itself;
- dates are `validFrom` (required) and `validUntil` (optional);
- every other member you pass (`credentialStatus`, `credentialSchema`, `evidence`, `termsOfUse`, `refreshService`, `name`, `description`, ...) stays in the payload;
- the JWT claims equal the body: `iss` = `issuer`, `sub` = `credentialSubject.id`, `jti` = `id`, `nbf` = floor(`validFrom`), `exp` = floor(`validUntil`); `iat` is the issue time (`opts.nowSeconds`).

```ts
import { createPrivateKeySigner, issueCredentialV2, verifyCredential } from '@vericerts/vericerts-wallet-sdk/credential';

const signer = createPrivateKeySigner(privateKey, 'ES256');
const jwt = issueCredentialV2(
  {
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    type: ['VerifiableCredential', 'ExampleCredential'],
    id: 'urn:uuid:3978344f-8596-4c3a-a978-8fcaba3903c5',
    issuer: 'did:web:issuer.example',
    validFrom: '2026-01-01T00:00:00Z',
    validUntil: '2027-01-01T00:00:00Z',
    credentialSubject: { id: 'did:key:z6Mk...', name: 'Alice' },
    credentialStatus: {
      type: 'BitstringStatusListEntry',
      statusPurpose: 'revocation',
      statusListIndex: '94567',
      statusListCredential: 'https://issuer.example/status/1',
    },
  },
  signer,
);
verifyCredential(jwt, { key: { publicKeyJwk } });
```

A body that is not in the 2.0 shape is rejected with `3002` before the signer is called: the first `@context` entry is not `https://www.w3.org/ns/credentials/v2`, the body has `issuanceDate`, `expirationDate` or `vc`, or it has `iss` / `sub` / `jti` / `nbf` / `exp` / `iat` with a value that differs from the one the SDK derives. The Art. 9 guard (`10607`) applies as it does for `issueCredential`.

`Wallet.issueCredential(vc, keyID, { vcdm2: true })` and `IssuerModule.issueVC(holderDID, claims, { vcdm2: true, validFrom?, validUntil?, ... })` select the same shape; without `vcdm2` their output does not change. `signBitstringStatusListCredential` signs the list credential through the same function.

## Verify at a given time (`verificationTime`)

`verifyCredentialStrict` / `verifyCredential`, `verifySdJwt`, `verifyPresentation` and `verifyPresentationEnvelopeStrict` accept `verificationTime`: an ISO 8601 time with a `Z` or `±hh:mm` offset. Use it to resolve a did:ebsi issuer key from the DID Document that was valid at that time, for example when the issuer key has been rotated or revoked since.

```ts
const result = await wallet.verifyPresentation(vpJwt, {
  expectedAudience: 'https://verifier.example',
  expectedNonce: nonce,
  verificationTime: '2026-03-01T00:00:00Z',
});
```

For a VC (`verifyCredentialStrict` / `verifyCredential`) or an SD-JWT VC (`verifySdJwt`) it is the time at which the issuer key is resolved. For a VP:

- **Embedded VCs only.** In `verifyPresentation` it is used only to resolve the issuer key of the embedded VCs (JWT-VC and SD-JWT VC). `verifyPresentationEnvelopeStrict` does not verify embedded VCs, so there it only checks the format of the value.
- **The holder key is always resolved now.** The key that signed the VP is resolved at the current time, whatever `verificationTime` says.
- **Time claims are not affected.** Time claims (`iat`, `nbf`, `exp`, `validFrom` and so on) are never evaluated at `verificationTime`; `iat` / `nbf` / `exp` use `nowSeconds` (default: the current time). To verify a past presentation on both axes, pass `nowSeconds` as well. The `iat` / `nbf` / `validFrom` read from the unsigned token are never used as the resolution time.
- **did:ebsi issuers.** Today only did:ebsi resolves at a given time (the DID Document valid at that time). For other DID methods the value is validated but the key is resolved at the current time. A DID method referenced from the issuer's verification relationships is also resolved at the current time. Without `verificationTime`, resolution is unchanged.
- **A malformed value is `2001`** (`context.reason: "invalid_verification_time"`), rejected before any DID is resolved, for every DID method. `verifyPresentationEnvelopeStrict`, `verifyCredentialStrict` and `verifySdJwt` throw it; `verifyPresentation` and `verifyCredential` return `{ valid: false, errors }` with `code: 2001` (and `presentationValid: false` for a VP).

## Add a wallet key to a did:plc

`addWalletKeyToDidPlc` and `addWalletKeyToDidPlcPersona` (from `@vericerts/vericerts-wallet-sdk/identity` and the main entry) add a P-256 wallet authentication key to an existing did:plc as the verification method `<did>#vericerts` (`verificationMethods.vericerts` in the PLC state). Use that key to sign and verify VCs, VPs and messages as the did:plc.

- The key is referenced from both `authentication` and `assertionMethod`. `createDidResolver` / `createWallet` grant these two relationships to `vericerts` only: the `#atproto` signing key is on no verification relationship, and a did:plc that has only an `#atproto` key is still rejected (`2017`) when imported.
- The key must not be one of the DID's `rotationKeys` (`2001`, `context.reason: plc_wallet_key_is_rotation_key`). A PLC operation is never signed with the wallet key. The wallet key must be P-256 (`1030` otherwise).
- Calling again with the same key is idempotent: nothing is written, the result is `status: 'unchanged'`, and the DID is re-resolved to confirm the key. A different key already under `vericerts` is rejected (`2001`, `context.reason: plc_wallet_key_conflict`).

### `addWalletKeyToDidPlc`

```ts
import { addWalletKeyToDidPlc } from '@vericerts/vericerts-wallet-sdk/identity';

const result = await addWalletKeyToDidPlc({
  did, // did:plc:...
  walletPublicKeyJwk, // P-256 public key JWK
  approve: async (request) => askUser(request), // must return exactly `true`
  sign: { signer, signerKey }, // or { signOperation }, see below
  // directoryUrl: 'https://plc.directory' (default; https only), fetchFn
});
// result: { did, kid: `${did}#vericerts`, status: 'added' | 'unchanged', operation? }
```

The write happens last, after every check has passed:

1. The audit log is verified and `prev` and the current state are taken from its tip. The unverified `/data` is never used.
2. The wallet key is checked against `rotationKeys` and any existing `vericerts` entry (above).
3. `approve(request)` is called with the before / after state, the key's `did:key` and fingerprint, the relationships, and `recoveryWindowMs` (72 hours: until then a higher-priority rotation key can still undo the update; signatures made with the new key are valid in the meantime). Anything other than `true` fails with `2006` (`context.reason: plc_approval_denied`), and nothing is signed or sent. `approve` is not called when the result is `unchanged`.
4. The operation is signed (below), submitted to the directory, and the DID is re-resolved. The call succeeds only if `<did>#vericerts` carries the key and is referenced from both `authentication` and `assertionMethod`; otherwise it fails with `2010` (`context.reason: plc_wallet_key_not_published`).

If the re-resolution check throws after submitting, it is not known whether the operation was published. Call again with the same input: if it was published, the call returns `unchanged` after the check.

Rotation keys are never taken or stored by the SDK. The update is signed by a rotation key of the tip, supplied in one of two ways (exactly one of them; anything else is `2001`, `context.reason: plc_operation_invalid`):

- `sign: { signer, signerKey }`: `signer` is a `PlcSigner`, `(unsigned: Uint8Array) => Promise<Uint8Array>`. It receives the DAG-CBOR bytes of the operation without `sig` and returns the 64-byte `r || s` signature; the SDK normalizes it to low-S and verifies it (an invalid signature is `2010`, `context.reason: plc_signature_invalid`). `signerKey` is one of the tip's `rotationKeys` (`did:key`); otherwise the call fails with `2006` (`context.reason: plc_not_rotation_key`) before `approve` is called.
- `sign: { signOperation }`: `signOperation({ did, prev, data })` returns a signed operation (for example a PDS `signPlcOperation`). The SDK compares it with the expected operation on every field (an operation that adds or removes anything else is `2001`, `context.reason: plc_operation_invalid`) and accepts it only if the signature verifies with one of the tip's `rotationKeys` (`2010`, `context.reason: plc_signature_invalid`).

### `addWalletKeyToDidPlcPersona`

Adds the key and stores the DID as a persona. The persona is stored only after the operation was submitted and the re-resolution check succeeded; if either fails, nothing is stored. Before saving, the DID is resolved once more and the held key must be listed in `authentication`.

```ts
import { addWalletKeyToDidPlcPersona, createDidResolver } from '@vericerts/vericerts-wallet-sdk/identity';

const { persona, plc } = await addWalletKeyToDidPlcPersona(
  { personas, keymanager, resolver: createDidResolver() },
  {
    did,
    key: { external: privateKeyJwk }, // or { seed: { keyType: 'P-256', index } }
    label: 'My did:plc', // optional, local only
    approve: async (request) => askUser(request),
    sign: { signer, signerKey },
  },
);
// persona.kid === `${did}#vericerts`; persona.relationships: ['authentication', 'assertionMethod']
```

`input` is the `addWalletKeyToDidPlc` options without `walletPublicKeyJwk` (it comes from `key`), plus `key`, `label` and `index`. `key.external` is a P-256 private key JWK that the SDK does not store; `key.seed` derives it from the wallet's seed. If a persona for the same DID already exists, the call fails with `2008` before anything is written to the PLC directory. Subsequent signatures with the persona resolve the DID again and check the held key against the verification relationship.

`directoryUrl` and `fetchFn` apply to the PLC write and its re-resolution only. The check before saving goes through `deps.resolver`, and `createDidResolver()` always reads the default directory. With a custom `directoryUrl`, `deps.resolver` must resolve the same did:plc from that directory and grant `authentication` and `assertionMethod` to `vericerts`; otherwise the DID is published but the persona is not saved.

If the write succeeded but saving the persona failed (for example a storage error), call `addWalletKeyToDidPlcPersona` again with the same input: the key is already there (`plc.status` is `'unchanged'`), so only the persona is saved.

### `importPlcWalletPersona`

`importPlcWalletPersona(deps, { did, kid, key, label?, index? })` is the step that stores the persona once `<did>#vericerts` is confirmed on both relationships; `addWalletKeyToDidPlcPersona` calls it, and it checks the held key against the resolved DID Document. It is internal: it is not exported from any entry point, so call `addWalletKeyToDidPlcPersona` instead (see above for retrying after a failed save).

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
2. After CI passes on that exact `main` commit, push the tag `vN.M.O` (for example `v0.3.0`) on it. The tag must equal the `package.json` version and be the next minor or major above `latest`, and `main` must still be that commit: if another merge lands first, the tag run is rejected (`manual-provenance-mismatch` or `stale-release-ref`).

The tag run publishes that version under `latest`. Merges into `develop` are not held while a minor or major is pending: they still publish `next` prereleases of the next patch (for example `0.2.4-next.1`), not of the declared version.

### Gates: nothing is published until an administrator turns it on

Automatic publishing is off. Without the repository variables below, the continuous publishing jobs of `.github/workflows/ci.yml` (`continuous-plan`, `continuous-artifact`, `continuous-readback`, `continuous-publish`) are skipped and the rest of CI is unchanged. A pull request, a fork or an unprotected ref never publishes.

| Repository variable (Actions variables) | Effect when `true` / set |
| --- | --- |
| `SDK_CONTINUOUS_RELEASE_CHECKPOINT` | Required. The reviewed JSON checkpoint that anchors the release history (see `scripts/ci/README.md`, "Continuous SDK evidence"). |
| `SDK_CONTINUOUS_PUBLISH_ENABLED` | Master gate. Alone it enables `develop` → `next`. |
| `SDK_CONTINUOUS_PUBLISH_MAIN_ENABLED` | Also enables `main` → patch under `latest`. |
| `SDK_CONTINUOUS_PUBLISH_TAG_ENABLED` | Also enables `vN.M.O` tags under `latest`. |

Turn them on only after `0.2.0` has been released. The continuous history is anchored at `0.1.2`, and a version that npm has but the continuous path did not publish is not in its ledger: planning then stops with `manual-review` (`unreconciled-registry-change`) and the planning job fails on every push. So release `0.2.0` through the continuous path (set `SDK_CONTINUOUS_RELEASE_CHECKPOINT`, `SDK_CONTINUOUS_PUBLISH_ENABLED` and `SDK_CONTINUOUS_PUBLISH_TAG_ENABLED`, then push `v0.2.0`). A `0.2.0` released by hand with `sdk-release.yml` leaves the continuous path holding until the checkpoint is extended to cover it.

Before turning them on, an administrator also sets up (outside this repository's code):

- the `develop` branch (below) and a protection rule for it, `main` and the `v*` tags, because the jobs require a protected ref;
- the GitHub environment `sdk-continuous-publish`, with deployment branches and tags limited to `main`, `develop` and `v*`. If its policy cannot be read or lacks the ref, the jobs end as a quiet no-op and publish nothing;
- the npm Trusted Publisher entry for this repository, workflow `ci.yml`, environment `sdk-continuous-publish`;
- the checkpoint. Write the candidate JSON (fields in `scripts/ci/README.md`, "Continuous SDK evidence"), check it on a checkout of the current protected `main` with `GH_TOKEN=<token> node scripts/ci/review-continuous-checkpoint.mjs <file>`, and store the reviewed JSON in `SDK_CONTINUOUS_RELEASE_CHECKPOINT`. It records a digest of `ci.yml`, `scripts/` and the `package.json` scripts, and the history check requires every `ci.yml` run since the anchor, pull request runs included, to carry the same digest. So after a merge or a pull request run that changes `scripts/` or `ci.yml`, the continuous jobs fail on every push until a new checkpoint is anchored after it. The checkpoint cannot be made before that merge, because the review requires the checkout to be the current protected `main`. Pull request runs from forks can break the check the same way (they are not in the checkout).

Create `develop` if it does not exist, from `main`:

```sh
git fetch origin
git push origin origin/main:refs/heads/develop
```

If `develop` already exists, it must be brought level with `main` before the gates go on (a fast-forward when `develop` is an ancestor of `main`, as `git push origin origin/main:refs/heads/develop` does), because planning compares a `develop` merge with the current `main` history.

### Manual release

`.github/workflows/sdk-release.yml` ("SDK Release") releases any version by hand from `main`, after environment approval; run it with `dry_run: true` first. See `scripts/ci/README.md`, "Publishing a release". It does not use the gates above, but it releases a version outside the continuous ledger: see the note on `0.2.0` under Gates.

Git release tags use the package version with a `v` prefix. For example, the tag for package version `0.1.0` is `v0.1.0`.

## License

[Apache License 2.0](LICENSE).
