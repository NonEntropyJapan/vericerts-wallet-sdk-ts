# SDK validation tools

Run commands from the SDK root with Node 20.19.0 or later and the Bun version in
`.bun-version`. Install this checkout's exact development dependencies first:

```sh
bun install --frozen-lockfile
bun run ci:profile --profile=static
bun run ci:profile --profile=unit
bun run ci:profile --profile=conformance
```

`static` checks formatting, types, all three generated schemas, source module
boundaries and Critical dependency advisories. Lower severity advisories remain
visible in the audit output. A failed audit or malformed report fails validation.

The release production audit (`scripts/ci/production-audit.mjs`) covers three
target kinds:

- `dependencies` with their locked closure;
- packages bundled into `dist`, taken from the build metafiles rather than a
  handwritten list (a missing ESM, CJS or OTel metafile fails the audit);
- every `peerDependency`, optional ones included, with their locked closure.

The CommonJS build bundles ethers by design (see CHANGELOG), so ethers is
audited both as bundled and as a peer. The lock closure follows
`optionalDependencies`; optional peers of those packages are not followed. A
bundled, peer or dependency name that is absent from `bun.lock` makes the audit
fail rather than hold the candidate.

The audit installs the locked development dependencies, builds, then audits the
whole lock and keeps a finding when any locked version of a target package has
it. It prints four stderr lines,
`SDK production audit targets (dependencies|bundled|peerDependencies|audited): ...`,
and records the same lists as `subject.targets` (`dependencies`, `bundled`,
`peerDependencies`, `audited`). The result is bound to the lock, dependency
graph, toolchain and target list; the targets are recomputed from the metafiles
after the audit, and a change to any of these before the check ends fails it.
High or Critical findings hold the candidate, as before.

`unit` runs the explicit tracked source-test manifest, requires every file to
produce cases, rejects skip/todo/failure/zero results, then checks source coverage:
80% overall and 95% for `src/internal/keymanager/`. With `--base=<exact SDK SHA>`,
added source lines must reach 90%. Unloaded tracked executable source still counts
as uncovered. Test and packaged Interop results cannot improve source coverage.

`conformance` executes and checks all five VC, PE, HAIP, OID4VCI and OID4VP suites.
`node` checks source types, builds, and runs ESM/CJS distribution smoke tests.

The four `scripts/check-*.mjs` gates and their shared closure belong to this SDK.
They support JS/TS and Bun JUnit only. Their parsers load exact tooling from this
checkout's own `node_modules`; another checkout or `NODE_PATH` cannot provide it.
JUnit is validated as a complete XML document with the development dependency
`fast-xml-parser`. The accepted Bun protocol requires a `testsuites` root with a
numeric `tests` count, suites and named/file-bound cases. Comments/CDATA are inert;
DTD and document-defined entities are rejected. This is deliberately narrower
than a general JUnit implementation.

The module-boundary check resolves static imports, type imports, import-equals,
reference paths and literal module loads. It follows standard Node createRequire
factory/namespace/loader aliases with TypeScript binding information, checks the
factory anchor, and rejects unresolved loads and escaping loader capabilities. Its explicit distribution probes are the ESM
and CJS smoke scripts, the package runtime and contained TypeScript loaders,
Node consumer hooks, optional-peer checks, the synthetic browser boundary-control
resolver, the NOTICE metadata resolver and the two verified public fixture tools.
Each exception is a specific file/expression; other loads in that file still pass
normal validation. NOTICE input, package, resolver-result and license realpaths
must remain within the SDK (package files within its own node_modules). Their
runtime containment is checked separately; this scan is not a general file-system
sandbox.

The same check validates TypeScript config paths, including inherited settings
and project references, and checks the real paths of files in the TypeScript
program before reading them. Specify `extends` as an explicit file inside the
SDK. Type and package resolution use the SDK's own installed dependencies.

## Registry dependency policy

The exact development dependency `semver` parses semver ranges. The surrounding
policy accepts a deliberately narrow registry-only grammar without Git/URL
resolution or fetching. Accepted values are registry versions,
constrained semver ranges, dist-tags and npm aliases with an explicit constrained
registry range or tag. Empty/unbounded wildcard alternatives and aliases with an
omitted or wildcard range are rejected. Arbitrary URI schemes and local, Git,
workspace, catalog or tarball sources cannot fall through as unknown syntax.

The policy checks dependencies, devDependencies, peerDependencies,
optionalDependencies, nested overrides/resolutions, pnpm.overrides and dependency
fields injected by pnpm.packageExtensions. Package names must use canonical lowercase ASCII npm names. Tags use ASCII
letters/digits/dot/underscore/hyphen, start with a letter and cannot be archive
filenames. Replacement selectors must be package-name/version selectors; unsupported manager-specific selectors fail.
Override `$name` references select a validated direct declaration, never another
replacement, so dangling references or reference cycles cannot resolve. Workspace,
catalog and bundling metadata are outside this standalone checkout's scheme.

## Isolated source validation

`node scripts/ci/run-isolated.mjs --profile=unit` requires a clean checkout. It
creates a temporary SDK-only Git repository with an arbitrary directory name,
without source history, remotes, ancestor configuration or credentials. A base
commit is projected to its SDK tree; source-tree diffs and projected diffs must
match. Child processes receive normalized working-directory variables and a small
allowlist of environment variables. The source must not change while validating.

The temporary projection mapping stays outside the SDK source. It is local QA
material. Its synthetic revision and receipts have `private-validation` context
and `publicRevision: null`; they do not establish public release provenance.

`execution-manifest.json` lists every tracked SDK test file. Source tests and
`test/interop/` package tests form disjoint suites. The CI unit profile produces
`source-suite-result.json`. The same job then downloads the build job's tarball
and receipt by artifact ID and runs `scripts/ci/package-interop.mjs` against that
artifact in an independent consumer. The package runner executes the six Interop
groups and the internal loop, validates case identity, and produces
`package-interop-result.json` and `suite-union-result.json`.

The proof upload includes the manifest, result fragments and raw Interop reports
under `coverage/interop/`, including Bun JUnit and Node TAP and JSONL. Candidate
aggregation installs the pinned SDK proof tooling, re-reads the raw reports,
and verifies the full file union, case identities, projected source, tarball
SHA-256 and SRI, and receipt hash.

## Local source and package tests

Use Node 24 or 26 and the Bun version from `.bun-version` for the complete suite:

```sh
bun run test
bun run test:coverage
node scripts/ci/test.mjs --input=committed
```

`bun run test` and `bun run test:coverage` copy the current SDK inputs, including
tracked edits and non-ignored files, into a temporary development snapshot.
`--input=committed` requires a clean SDK subtree and validates a projection of
the current commit. Both inputs use one local tarball for the packaged Interop
suite and check for source changes before completing. The coverage command
applies SDK source thresholds to the source run. Local evidence is saved under
`coverage/sdk-suite-*/` with `local-suite` validation. For interactive work,
`bun run test:watch` runs the source test list. Restart it after adding or deleting
a test file.

## Workflow template

`.github/workflows/ci.yml` is the portable SDK-root CI template. It uses hosted
runners. The workflow default is read-only (`contents: read`); the planning and
readback jobs add `actions: read`, and only `continuous-publish` adds
`id-token: write` (see Publishing a release). Its six SDK jobs feed a candidate aggregate;
other repositories' build jobs are not prerequisites. After the projected SDK
install, `node scripts/ci/prepared.mjs browser` installs Chromium using the SDK's
locked browser fixture and records `PLAYWRIGHT_BROWSERS_PATH` for the CI producer.
The producer checks one tarball sequentially with Node 24, Bun, both browser peer
modes, Node 20.19.0 and Node 22, then runs the guarded npm publish dry-run. Dedicated
Node jobs additionally preserve the source type/build/dist contracts. The
`SDK (Node 24.7.0 Package Interop)` job repeats the source suite and the package
Interop on that exact Node (an older 24.x inside the `engines` range that reports
no `classname` for Node test results) and is part of the candidate gate.

The candidate's schema v2 receipt requires `committed-projection` origin and
records `publicRevision: null`. Workflow uploads retain validation artifacts in
Actions. Package validation and publish dry-run leave the registry unchanged;
only `continuous-publish` here, or `sdk-release.yml`, can change it.
See [packed consumer](../packed-consumer/README.md) for artifact and receipt commands.

## Publishing a release

There are two publishing paths. No workflow publishes without an explicit
administrator gate, and none runs for pull requests, forks or unprotected refs.

Continuous publish is the `continuous-publish` job of `ci.yml`, driven by pushes
(see the repository README and Continuous SDK evidence):

- a merge into `develop` publishes a `next` prerelease of the next patch;
- a merge into `main` publishes the next patch under `latest`, and nothing while
  `manual-release-pending` holds (a minor or major is declared but not tagged);
- a `vN.M.O` tag on the `main` commit publishes exactly that minor or major
  version under `latest`.

It runs only when its repository variables are set
(`SDK_CONTINUOUS_PUBLISH_ENABLED` and the others in the README); with them unset,
a push to `develop`, `main` or a tag publishes nothing. Its checkpoint must cover
every version already on npm and the current `ci.yml` and `scripts/` policy
digest (see Continuous SDK evidence); after a version is released another way or
after those files change, push-driven publishing stays blocked until a new
reviewed checkpoint is stored.

`.github/workflows/sdk-release.yml` ("SDK Release") publishes a version by hand,
independent of those variables. Run it from the Actions tab (or `gh workflow run
sdk-release.yml --ref main -f version=<version> -f dry_run=true`). Inputs:
`version` (equal to `package.json`, not yet tagged or on npm) and `dry_run`
(default `true`). It targets the current main HEAD and fails from any other ref.
Always dispatch a `dry_run: true` first.

`Release checks` runs `scripts/ci/sdk-release.mjs` and fails, publishing
nothing, when any of these fails:

- the workflow was not dispatched on `main`, or main moved since the dispatch;
- `package.json` version differs from the input;
- tag `v<version>` already exists, or npm already has that version;
- CHANGELOG.md has no non-empty `## <version>` section;
- the newest `ci.yml` push run for the SHA is not a success, or its artifact fails
  the SDK Artifact Check verification and the packed-tarball inspection (allowed
  files, exports, LICENSE, NOTICE, SBOM);
- the production audit (dependencies, bundled packages and peers) finds High or
  Critical advisories;
- `npm publish --dry-run` of that CI tarball fails.

With `dry_run: true` the run ends there: no tag, npm publish or GitHub Release is
made, and the `publish` job is skipped.

With `dry_run: false` the `publish` job waits for the `sdk-release` environment's
required reviewers. After approval it re-runs the checks, then: creates the
annotated tag `v<version>` on the SHA; runs `npm publish` of the CI-tested tarball
with `--tag latest` (`--tag next` when the version contains `-`) through npm
Trusted Publishing (the same method as the 0.1.2 release); reads back the version,
integrity and dist-tag with `npm view`; and creates the GitHub Release from the
CHANGELOG section (a pre-release for `next`). The job summary lists the tag, SHA
and npm URL. The npm CLI version and the OIDC context are checked before the tag
is created. If the upload step errors, the registry read-back decides whether the
release continues.

The real publish passes `--provenance`, so npm attaches a provenance attestation
signed through the same OIDC token (no npm token secret). The repository is public,
which npm requires for the attestation. 0.1.2 was published while the repository
was private and has no attestation. The `dry_run: true` path does not pass
`--provenance` (it has no `id-token`).

`dry_run: true` does not exercise npm Trusted Publishing: the checking job has no
`id-token`, so a wrong npm publisher setting (repository, workflow file name or
environment name) is first detected by the real run, after the tag exists.

The tag is never moved or deleted by the workflow, and a new dispatch stops while
the tag or the npm version exists. Recovery is manual, by an administrator:

- tag created but npm did not receive the version: delete the tag
  (`git push origin :refs/tags/v<version>`), fix the cause, dispatch again;
- npm has the version but the Release is missing: create it from the CHANGELOG
  section with `gh release create v<version> --notes-file <file>` (add
  `--prerelease` for a `next` version).

### Administrator setup (once, before the first real run)

Nothing here is configured by the workflow or by this repository's code. The
continuous publish needs its own setup (see the repository README).

1. GitHub environment `sdk-release`: add required reviewers; restrict deployment
   branches to `main`. The workflow needs no secrets or variables.
2. npm package `@vericerts/vericerts-wallet-sdk` → Settings → Trusted Publisher:
   add a GitHub Actions publisher for this repository (owner
   `NonEntropyJapan`, repository `vericerts-wallet-sdk-ts`), workflow filename
   `sdk-release.yml`, environment name `sdk-release`. The publisher for
   `ci.yml` (environment `sdk-continuous-publish`) is for the continuous
   publish; the `sdk-publish.yml` workflow was removed, so its entry is unused.
3. Keep Actions able to run workflows with `id-token: write` and `contents: write`
   on the `publish` job (the other job is read-only); the repository's default
   `GITHUB_TOKEN` permission can stay read-only.

The publish job uses the GitHub-hosted runner's npm; Trusted Publishing needs
npm CLI 11.5.1 or later and the script stops when it is older.

## Continuous SDK evidence

The planning, artifact and readback jobs are read-only. An unset
`SDK_CONTINUOUS_RELEASE_CHECKPOINT` skips continuous planning and readback.
The standard verify job can start independently of continuous planning.
If planning fails or produces no complete plan, the ordinary checks use the
unprojected source and the continuous receipt, artifact and readback are skipped.
The continuous audit and archive live in a separate job. Their failure is
retained on the workflow and does not change the ordinary candidate job.
For a failed branch run, SDK Artifact Check requires all eight ordinary
jobs and the ordinary aggregate/receipt/upload steps to have succeeded in
the same completed attempt. It reports the actual failed release jobs, and
matches the ordinary archive to that upload and to the tarball receipt.
This result provides no release authority. The publisher's canonical
reader still requires a successful whole workflow.
Protected main/develop pushes or an exact protected semantic Git tag can
produce a plan. An explicitly tagged minor or major needs a prior successful
main run for the exact same commit, the live main/tag and ancestry evidence.

The first read-only operating window begins at already-published `0.1.2`.
Use the official npm package, the pinned 0.1.2 integrity and producer proof,
and a retained completed run of the reviewed no-send CI as the anchor.
The historical outcome of the fixed initial publishing job is independent
of the package that the registry serves. Configuration carries `runId`,
`number`, epoch-millisecond `createdAt`, `baseline` from
`hostedReleaseBootstrap`, the verified `registry` inventory (`versions`,
`distTags`) and `tags` mapping of existing semantic refs to peeled SHAs. A
checkpoint can be replaced by a newly reviewed one anchored at a later run, for
example after a release made with `sdk-release.yml`.
Use `approvedPolicyDigest` for the reviewed workflow and script tree and
package commands at the anchor. Incomplete history or a changed policy
halts the check. A registry change beyond that anchor requires independently
verified send records before any expanded operating window.

`run-continuous-release.mjs plan` only supplies a plan bound to the event and
attempt. The normal CI steps build and verify the projected tarball, including
the existing consumer/suite aggregate. `save` adds the production dependency
audit (dependencies, bundled packages and peers, as above) to the same tarball,
and `readback` requires `subject.targets` (`audited`, `bundled`, `dependencies`
and `peerDependencies` as string lists; `audited` and `bundled` non-empty and
`audited` covering the other three) and checks the actual Actions job and step timings, artifact ID,
digests and current registry/ref. All jobs share the package-wide concurrency
group for pushes. An unresolved npm result permits only bounded GET
observations. A missing semantic tag run requires review of that exact tag and
SHA.

High or Critical findings hold the candidate. The next-patch ws record is
available only after SHA, version, attempt, artifact and the exact advisory
are confirmed. It is a review record with no effect on the gate. A successful
readback produces `eligible-for-review` metadata. The `continuous-publish` job
then sends the verified tarball through npm Trusted Publishing
(`id-token: write`, environment `sdk-continuous-publish`), to `next` for
`develop` and `latest` for `main` and tags. It is skipped unless
`SDK_CONTINUOUS_PUBLISH_ENABLED` is `true`, `SDK_CONTINUOUS_RELEASE_CHECKPOINT` is
set, and, for main and tags, `SDK_CONTINUOUS_PUBLISH_MAIN_ENABLED` or
`SDK_CONTINUOUS_PUBLISH_TAG_ENABLED` is `true`. The checkpoint pins the 0.1.2
baseline and the policy digest of `ci.yml` and `scripts/` at the anchor run, and
`push` runs after it on `main`, `develop` and stable release tags must carry the
same digest (pull request and fork runs are counted but not checked, and never
block a release). A version that npm has but this
workflow did not publish (for example one released with `sdk-release.yml` after
the anchor) is not in the ledger: planning stops with `manual-review`
(`unreconciled-registry-change`), publishes nothing and fails the planning job.
Without a readable `sdk-continuous-publish` environment policy for the ref, plan
and readback end as a no-op (`release-environment-denied-or-unavailable`).

## Versions

`package.json`, `SDK_VERSION` in `src/index.ts` and `generatedFrom` in
`schemas/conformance-vectors.json` hold the version last set by hand: the
base of the current release line (currently `0.2.0`). A continuous release
projects them to the planned version in a temporary workspace and does not
write the result back, so they stay at the base after a continuous patch or
`next` release. A continuous release that would publish stops when the three
disagree, and an explicit tag must be `v` plus the `package.json` version.
For a minor or major release, raise all
three in the commit the tag points at. When main receives a breaking change,
raise them to the next minor before or in that commit. Main then holds with
`manual-release-pending` until the tag, instead of publishing a patch.

The ledger seed stays at `0.1.1` (`baseline` in `scripts/release-plan.mjs` and
`ledgerSeed` in `release-bootstrap.mjs`; the version, SHA and integrity there must change together).
It is the verified state before this repository's first release, and `0.1.2`
is the first record after it. Raising the seed to `0.1.2` would make that
record fail the history check. The one-time first-release path (the
`sdk-publish.yml` workflow and its scripts) was removed; publish with
`continuous-publish` or `sdk-release.yml` (see Publishing a release).
