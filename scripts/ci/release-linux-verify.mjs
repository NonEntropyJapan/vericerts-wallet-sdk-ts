import assert from 'node:assert/strict';
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { git } from '../lib/repo-files.mjs';
import { digest, inspectArtifact } from '../packed-consumer/archive.mjs';
import { packageName } from '../release-plan.mjs';
import { execute } from './environment.mjs';
import { firstReleaseBaseline } from './first-release-plan.mjs';
import { projectSdk, snapshot, validRevision } from './git-projection.mjs';
import { preparePlannedReleaseWorkspace } from './prepare-workspace.mjs';
import { compareReleaseDistribution } from './release-comparison.mjs';

const source = fileURLToPath(new URL('../../', import.meta.url));
const repository = 'NonEntropyJapan/vericerts-wallet-sdk-ts';
const workflow = '.github/workflows/sdk-release-linux-verify.yml';
const published = {
  version: '0.1.2',
  sha: '3f86c08af294c59c8e80215400c9a87901fe21f7',
  fingerprint: 'b909c187c62ffbb22bfaeff9a1675fd643deda3c5b3bc473ffe4be26edd3a945',
  channel: 'latest',
};

function approvedRun(env) {
  const sha = env.SDK_APPROVED_SHA;
  const ref = env.GITHUB_REF;
  const runId = Number(env.GITHUB_RUN_ID);
  const attempt = Number(env.GITHUB_RUN_ATTEMPT);
  const event = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, 'utf8'));
  assert.ok(
    validRevision(sha) &&
      sha === env.GITHUB_SHA &&
      sha === env.GITHUB_WORKFLOW_SHA &&
      sha === git(source, ['rev-parse', 'HEAD']).trim() &&
      env.GITHUB_EVENT_NAME === 'workflow_dispatch' &&
      env.GITHUB_REPOSITORY === repository &&
      event.repository?.full_name === repository &&
      event.repository.private === true &&
      event.inputs?.approved_sha === sha &&
      ['refs/heads/main', 'refs/heads/sdk-release-linux-verify'].includes(ref) &&
      env.GITHUB_WORKFLOW_REF === `${repository}/${workflow}@${ref}` &&
      [runId, attempt].every((id) => Number.isSafeInteger(id) && id > 0),
    'Verification requires an exact approved commit and dispatch context',
  );
  return { repository, workflow, ref, sha, runId, attempt };
}

// This snapshot is solely a fixture for the read-only rehearsal.
function planInput(workspace, comparison) {
  const sha = comparison.candidate.sha;
  const { name, version } = JSON.parse(git(workspace, ['show', `${sha}:package.json`]));
  return {
    event: { kind: 'main' },
    source: {
      name,
      version,
      sha,
      fingerprint: digest(git(workspace, ['rev-parse', `${sha}^{tree}`]).trim()),
      comparison: {
        sha: comparison.baseline.sha,
        version: published.version,
        baselineFingerprint: comparison.baseline.fingerprint,
        candidateFingerprint: comparison.candidate.fingerprint,
      },
    },
    state: {
      name: packageName,
      heads: { main: sha, develop: null },
      verifiedBaseline: {
        ...firstReleaseBaseline,
        fingerprint: digest(firstReleaseBaseline.integrity),
      },
      latest: published.version,
      latestSha: comparison.baseline.sha,
      latestFingerprint: published.fingerprint,
      versions: [firstReleaseBaseline.version, published.version],
      distTags: { latest: published.version, next: null },
      next: null,
      reservations: [],
      releases: [{ ...published, sha: comparison.baseline.sha }],
      manualIntent: null,
    },
  };
}

function prepare(workspace, output, run, comparison) {
  const input = planInput(workspace, comparison);
  // The policy fixture models main. The receipt keeps the actual verification ref.
  const approval = { ...run, ref: 'refs/heads/main', sha: input.source.sha };
  return preparePlannedReleaseWorkspace({ source: workspace, output, approval, input });
}

function packProbe(root, projection, run) {
  const bundle = join(root, 'bundle');
  mkdirSync(bundle);
  const options = {
    env: {
      ...(process.env.BUN_INSTALL_CACHE_DIR && {
        BUN_INSTALL_CACHE_DIR: process.env.BUN_INSTALL_CACHE_DIR,
      }),
    },
  };
  execute(
    'bun',
    ['install', '--frozen-lockfile', '--prefer-offline'],
    projection.workspace,
    options,
  );
  const tarball = join(bundle, 'sdk.tgz');
  execute(
    'npm',
    ['pack', '--offline', '--logs-max=0', '--pack-destination', bundle],
    projection.workspace,
    options,
  );
  const files = readdirSync(bundle, { withFileTypes: true });
  assert.equal(files.length, 1, 'Expected one verification tarball');
  const [file] = files;
  assert.ok(file.isFile(), 'Expected a regular verification tarball');
  assert.match(file.name, /^vericerts-vericerts-wallet-sdk-[0-9a-z.-]+\.tgz$/);
  renameSync(join(bundle, file.name), tarball);
  const { artifact } = inspectArtifact(tarball);
  const { producer, plan } = projection.releasePlan;
  assert.equal(git(projection.workspace, ['status', '--porcelain']).trim(), '');
  assert.equal(producer.sha, projection.producerRevision);
  assert.equal(plan.version, artifact.version);
  const receipt = {
    purpose: 'verification-only',
    id: `sdk-linux-verify-${run.runId}-${run.attempt}`,
    run,
    producer,
    planSha256: digest(JSON.stringify(plan)),
    version: plan.version,
    tarballSha256: artifact.sha256,
    integrity: artifact.integrity,
  };
  writeFileSync(join(bundle, 'receipt.json'), JSON.stringify(receipt), { flag: 'wx' });
  const archive = join(root, 'verification.zip');
  execute('zip', ['-q', archive, 'receipt.json', 'sdk.tgz'], bundle);
  return { archive, archiveSha256: digest(readFileSync(archive)), receipt };
}

function verifyProbe(root, { archive, archiveSha256, receipt }, expectedRun, expectedVersion) {
  assert.equal(digest(readFileSync(archive)), archiveSha256, 'Verification archive hash mismatch');
  assert.deepEqual(execute('unzip', ['-Z1', archive], root).trim().split('\n').sort(), [
    'receipt.json',
    'sdk.tgz',
  ]);
  const observed = JSON.parse(execute('unzip', ['-p', archive, 'receipt.json'], root));
  assert.deepEqual(observed, receipt, 'Verification receipt mismatch');
  assert.deepEqual(observed.run, expectedRun, 'Verification run or attempt mismatch');
  assert.equal(observed.version, expectedVersion, 'Verification version mismatch');
  const bytes = execute('unzip', ['-p', archive, 'sdk.tgz'], root, { encoding: null });
  assert.equal(digest(bytes), observed.tarballSha256, 'Verification tarball hash mismatch');
  assert.equal(`sha512-${digest(bytes, 'sha512', 'base64')}`, observed.integrity);
}

const run = approvedRun(process.env);
const root = mkdtempSync(join(tmpdir(), 'sdk-release-linux-verify-'));
try {
  const current = compareReleaseDistribution({
    source,
    baselineSha: published.sha,
    candidateSha: run.sha,
  });
  assert.deepEqual(prepare(source, join(root, 'noop'), run, current).plan, {
    action: 'noop',
    reason: 'unchanged-distribution',
  });
  console.log('Approved source: unchanged SDK distribution');

  const fixture = projectSdk(source, join(root, 'fixture'), { head: run.sha }).workspace;
  const baselineSha = git(fixture, ['rev-parse', 'HEAD']).trim();
  appendFileSync(
    join(fixture, 'src/index.ts'),
    '\nexport const SDK_VERIFICATION_FIXTURE = true;\n',
  );
  const candidateSha = snapshot(fixture, 'SDK verification fixture');
  const compareFixture = (sha) =>
    compareReleaseDistribution({ source: fixture, baselineSha, candidateSha: sha });
  const changed = compareFixture(candidateSha);
  const projection = prepare(fixture, join(root, 'pack'), run, changed);
  assert.equal(projection.releasePlan.plan.version, '0.1.3');
  assert.throws(
    () =>
      preparePlannedReleaseWorkspace({
        source: fixture,
        approval: { ...run, ref: 'refs/heads/main' },
        input: planInput(fixture, changed),
      }),
    /exact approved SDK producer/,
  );
  const probe = packProbe(root, projection, run);
  verifyProbe(root, probe, run, '0.1.3');
  assert.throws(
    () => verifyProbe(root, probe, { ...run, sha: published.sha }, '0.1.3'),
    /run or attempt/,
  );
  assert.throws(
    () => verifyProbe(root, probe, { ...run, attempt: run.attempt + 1 }, '0.1.3'),
    /run or attempt/,
  );
  assert.throws(() => verifyProbe(root, probe, run, '0.1.4'), /version mismatch/);
  const corrupt = mkdtempSync(join(root, 'bad-archive-'));
  const corruptArchive = join(corrupt, 'verification.zip');
  writeFileSync(corruptArchive, Buffer.concat([readFileSync(probe.archive), Buffer.from([0])]));
  assert.throws(
    () => verifyProbe(root, { ...probe, archive: corruptArchive }, run, '0.1.3'),
    /archive hash/,
  );
  assert.throws(
    () =>
      verifyProbe(root, { ...probe, receipt: { ...probe.receipt, id: 'different' } }, run, '0.1.3'),
    /receipt mismatch/,
  );
  console.log(
    JSON.stringify({
      verificationOnly: true,
      ...probe.receipt,
      archiveSha256: probe.archiveSha256,
    }),
  );

  const lock = join(fixture, 'bun.lock');
  const originalLock = readFileSync(lock);
  appendFileSync(lock, '\n');
  assert.throws(
    () => compareFixture(snapshot(fixture, 'Different lock')),
    /dependency inputs differ/,
  );
  writeFileSync(lock, originalLock);
  writeFileSync(join(fixture, '.bun-version'), '0.0.0\n');
  assert.throws(
    () => compareFixture(snapshot(fixture, 'Different Bun pin')),
    /toolchain inputs differ/,
  );
  assert.equal(git(source, ['status', '--porcelain']).trim(), '');
  console.log(
    'Rejected different approval, attempt, artifact, version, dependency lock and toolchain',
  );
} finally {
  rmSync(root, { recursive: true, force: true });
}
