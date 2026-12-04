import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { candidateSubject, verifyEnvelope } from './ci/candidate.mjs';
import { git } from './lib/repo-files.mjs';
import { digest, inspectArtifact } from './packed-consumer/archive.mjs';
import { packageName, planRelease, releaseTagAtOrAfter } from './release-plan.mjs';
import { runReleaseWithReaders } from './release-with-readers.mjs';

export const firstVersion = '0.1.2';
const baselineVersion = '0.1.1';
const canonicalMain = 'refs/heads/main';
const shaPattern = /^[a-f0-9]{40}$/;

function requireApprovedSha(sha, approved) {
  if (!shaPattern.test(approved) || sha !== approved)
    throw new Error('SDK source SHA is not approved');
}

export function prepareFirstReleaseSource({ approvedSha, input, manifest, indexSource, vectors }) {
  requireApprovedSha(input?.source?.sha, approvedSha);
  const plan = planRelease(input);
  if (
    input.event?.kind !== 'main' ||
    plan.action !== 'plan' ||
    plan.version !== firstVersion ||
    plan.channel !== 'latest' ||
    manifest?.name !== packageName ||
    manifest.version !== baselineVersion ||
    vectors?.generatedFrom !== `${packageName}@${baselineVersion}`
  ) {
    throw new Error('SDK first release planning did not select 0.1.2');
  }
  const versionLine = "export const SDK_VERSION = '0.1.1' as const;";
  if (indexSource.split('\n').filter((line) => line === versionLine).length !== 1) {
    throw new Error('SDK version source and baseline manifest differ');
  }
  return {
    plan,
    manifest: { ...manifest, version: plan.version },
    vectors: { ...vectors, generatedFrom: `${packageName}@${plan.version}` },
    indexSource: indexSource.replace(
      versionLine,
      `export const SDK_VERSION = '${plan.version}' as const;`,
    ),
  };
}

// Verify an already aggregated artifact against the trusted producer and its
// actual projected checkout. This never repacks the candidate being checked.
export async function verifyFirstReleaseCandidate({
  directory,
  suiteDirectory,
  workspace,
  sourceWorkspace = workspace,
  producer,
  approvedSha,
}) {
  requireApprovedSha(producer?.headSha, approvedSha);
  if (producer.workflowPath !== '.github/workflows/ci.yml') {
    throw new Error('Unexpected first-release producer workflow');
  }
  const envelope = JSON.parse(readFileSync(join(directory, 'validation.json'), 'utf8'));
  verifyEnvelope(directory, envelope, producer);
  const { receipt, subject, tarball } = candidateSubject(directory);
  const projected = receipt.source.privateRevision;
  const parents = git(workspace, ['rev-list', '--parents', '-n1', projected.sha]).trim().split(' ');
  const parent = parents[1];
  const sourceTree = git(sourceWorkspace, ['rev-parse', `${approvedSha}^{tree}`]).trim();
  if (
    git(workspace, ['rev-parse', 'HEAD']).trim() !== projected.sha ||
    git(workspace, ['rev-parse', 'HEAD^{tree}']).trim() !== projected.tree ||
    parents.length !== 2 ||
    git(workspace, ['rev-parse', `${parent}^{tree}`]).trim() !== sourceTree ||
    git(workspace, ['status', '--porcelain', '--untracked-files=normal']).trim() !== '' ||
    !isDeepStrictEqual(
      git(workspace, ['diff', '--no-renames', '--name-only', parent, projected.sha])
        .trim()
        .split('\n')
        .sort(),
      ['package.json', 'schemas/conformance-vectors.json', 'src/index.ts'],
    )
  ) {
    throw new Error('First-release projection is not version-only');
  }
  const baselineManifest = JSON.parse(
    git(sourceWorkspace, ['show', `${approvedSha}:package.json`]),
  );
  const projectedManifest = JSON.parse(git(workspace, ['show', `${projected.sha}:package.json`]));
  const baselineVectors = JSON.parse(
    git(sourceWorkspace, ['show', `${approvedSha}:schemas/conformance-vectors.json`]),
  );
  const projectedVectors = JSON.parse(
    git(workspace, ['show', `${projected.sha}:schemas/conformance-vectors.json`]),
  );
  if (
    baselineManifest.version !== baselineVersion ||
    baselineVectors.generatedFrom !== `${packageName}@${baselineVersion}` ||
    !isDeepStrictEqual(projectedVectors, {
      ...baselineVectors,
      generatedFrom: `${packageName}@${firstVersion}`,
    }) ||
    !isDeepStrictEqual(projectedManifest, {
      ...baselineManifest,
      version: firstVersion,
    }) ||
    git(workspace, ['show', `${projected.sha}:src/index.ts`]) !==
      git(sourceWorkspace, ['show', `${approvedSha}:src/index.ts`]).replace(
        "export const SDK_VERSION = '0.1.1' as const;",
        "export const SDK_VERSION = '0.1.2' as const;",
      )
  ) {
    throw new Error('First-release version files differ from the approved projection');
  }
  const { verifySuiteProofs } = await import('./ci/interop/candidate-proof.mjs');
  verifySuiteProofs(suiteDirectory, receipt, { workspace, subject });
  const { pkg } = inspectArtifact(tarball);
  if (pkg.name !== packageName || pkg.version !== firstVersion) {
    throw new Error('Unexpected first-release tarball version');
  }
  return {
    version: pkg.version,
    sha: approvedSha,
    integrity: subject.integrity,
    sha256: subject.tarballSha256,
  };
}

// No live publisher or GitHub transport is bundled into this entry point.
export async function rehearseFirstRelease({
  approvedSha,
  approvedArtifact,
  github,
  npm,
  ledger,
  readSource,
  baseline,
  publishMock,
}) {
  requireApprovedSha(await github.readRef(canonicalMain), approvedSha);
  if (
    approvedArtifact?.version !== firstVersion ||
    approvedArtifact.sha !== approvedSha ||
    !/^sha512-[A-Za-z0-9+/]{85}[AQgw]==$/.test(approvedArtifact.integrity) ||
    !/^[a-f0-9]{64}$/.test(approvedArtifact.sha256) ||
    baseline?.version !== baselineVersion ||
    typeof publishMock !== 'function'
  ) {
    throw new Error('Invalid first-release candidate or rehearsal port');
  }

  async function readRegistry(name, version) {
    const observed = await npm.readRegistry(name, version);
    if (
      !observed ||
      ![baselineVersion, firstVersion].includes(observed.distTags?.latest) ||
      !Array.isArray(observed.versions) ||
      !observed.versions.every((value) => typeof value === 'string') ||
      !observed.versions.includes(observed.distTags.latest) ||
      observed.versions.includes(version) !== (observed.package !== null) ||
      (observed.package !== null && observed.package?.version !== version)
    )
      throw new Error('First-release registry state is unavailable or latest has advanced');
    return observed;
  }

  function unverifiedVersion(observed) {
    return observed.versions.find(
      (version) => version !== firstVersion && releaseTagAtOrAfter('latest', version, firstVersion),
    );
  }

  function verifyExisting(observed) {
    if (
      observed.package?.version !== firstVersion ||
      observed.package.integrity !== approvedArtifact.integrity ||
      observed.distTags.latest !== firstVersion
    )
      throw new Error('Published first release differs from the approved candidate');
  }

  let existingBeforeRelease = false;
  return runReleaseWithReaders({
    github: {
      readRef: async (ref) => {
        const sha = await github.readRef(ref);
        requireApprovedSha(sha, approvedSha);
        return sha;
      },
      async readVerifiedArtifact(request) {
        const result = await github.readVerifiedArtifact(request);
        const artifact = result?.artifact;
        if (
          artifact?.version !== firstVersion ||
          artifact.sha !== approvedSha ||
          artifact.integrity !== approvedArtifact.integrity ||
          !Buffer.isBuffer(artifact.bytes) ||
          digest(artifact.bytes) !== approvedArtifact.sha256
        )
          throw new Error('First-release artifact differs from the aggregate proof');
        return result;
      },
    },
    npm: {
      async readRegistry(name, version) {
        const observed = await readRegistry(name, version);
        if (unverifiedVersion(observed))
          throw new Error('An upper stable version appeared during SDK release reconciliation');
        if (version === firstVersion && observed.package !== null) verifyExisting(observed);
        return observed;
      },
    },
    ledger: (name, run) =>
      ledger(name, async (lease) => {
        requireApprovedSha(await github.readRef(canonicalMain), approvedSha);
        const observed = await readRegistry(packageName, firstVersion);
        const newer = unverifiedVersion(observed);
        if (newer)
          return {
            action: 'reconcile',
            reason: 'stable-version-not-in-ledger',
            version: newer,
          };
        existingBeforeRelease = observed.package !== null;
        if (existingBeforeRelease) verifyExisting(observed);

        const result = await run(lease);
        const alreadyReleased = result.action === 'noop' && result.reason === 'already-released';
        if (!alreadyReleased && !['published', 'record-only'].includes(result.action)) {
          return result;
        }
        requireApprovedSha(await github.readRef(canonicalMain), approvedSha);
        const current = await readRegistry(packageName, firstVersion);
        if (unverifiedVersion(current))
          throw new Error('An upper stable version appeared during SDK release reconciliation');
        verifyExisting(current);
        const { reservations, releases } = await lease.readFreshLedger();
        const matchingReservations = reservations.filter((entry) => entry.version === firstVersion);
        const matchingReleases = releases.filter((entry) => entry.version === firstVersion);
        const [reservation] = matchingReservations;
        if (
          matchingReservations.length !== 1 ||
          matchingReleases.length !== 1 ||
          reservation.sha !== approvedSha ||
          reservation.channel !== 'latest' ||
          reservation.integrity !== approvedArtifact.integrity ||
          !isDeepStrictEqual(reservation, matchingReleases[0])
        ) {
          throw new Error('First release lacks its matching durable reservation and record');
        }
        return result.action === 'published'
          ? result
          : { action: 'already-verified', version: firstVersion };
      }),
    request: { kind: 'main', ref: canonicalMain },
    readSource,
    baseline,
    publishTarball(candidate) {
      if (existingBeforeRelease) throw new Error('Refusing to upload an existing version');
      return publishMock(candidate);
    },
  });
}
