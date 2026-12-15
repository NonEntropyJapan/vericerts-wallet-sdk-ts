import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { compareFirstReleaseTarballs } from './ci/first-release-distribution.mjs';
import { firstReleaseBaseline, writeFirstReleasePlan } from './ci/first-release-plan.mjs';
import { prepareWorkspace } from './ci/prepare-workspace.mjs';
import { digest } from './packed-consumer/archive.mjs';
import { fixture as packageFixture } from './packed-consumer/artifact-fixtures.mjs';
import { boundedExecFileSync } from './packed-consumer/bounded-process.mjs';
import { packageName } from './release-plan.mjs';
import {
  ledgerRef,
  localGitReleaseRef,
  recoverReleaseRefLease,
  releaseRefLedger,
} from './release-ref-ledger.mjs';
import {
  firstVersion,
  prepareFirstReleaseSource,
  rehearseFirstRelease,
} from './sdk-first-release.mjs';

const sha = 'a'.repeat(40);
const fingerprint = 'b'.repeat(64);
const baseline = {
  version: '0.1.1',
  sha: '96e2e297cce2b3c5f810d73de566eb0e8290a249',
  fingerprint: 'c'.repeat(64),
};
const source = {
  name: packageName,
  version: baseline.version,
  sha,
  fingerprint,
};
const repository = 'NonEntropyJapan/vericerts-wallet-sdk-ts';
const ref = 'refs/heads/main';

const planningInput = () => ({
  event: { kind: 'main' },
  source,
  state: {
    name: packageName,
    heads: { main: sha, develop: null },
    verifiedBaseline: baseline,
    latest: baseline.version,
    latestSha: baseline.sha,
    latestFingerprint: baseline.fingerprint,
    versions: [baseline.version],
    distTags: { latest: baseline.version, next: null },
    next: null,
    reservations: [],
    releases: [],
    manualIntent: null,
  },
});

function scratch(t) {
  const root = mkdtempSync(join(tmpdir(), 'sdk-first-release-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return root;
}

function fixture(t) {
  const root = scratch(t);
  const input = {
    approvedSha: sha,
    input: planningInput(),
    manifest: { name: packageName, version: baseline.version },
    indexSource: "export const SDK_VERSION = '0.1.1' as const;",
    vectors: {
      generatedFrom: `${packageName}@0.1.1`,
      cases: [{ name: 'synthetic' }],
    },
  };
  const prepared = prepareFirstReleaseSource(input);
  assert.equal(prepared.plan.version, firstVersion);
  assert.match(prepared.indexSource, /SDK_VERSION = '0\.1\.2'/);
  assert.deepEqual(prepared.vectors, {
    ...input.vectors,
    generatedFrom: `${packageName}@0.1.2`,
  });
  const pack = join(root, 'pack');
  mkdirSync(pack);
  writeFileSync(
    join(pack, 'package.json'),
    JSON.stringify({ ...prepared.manifest, files: ['index.js'] }),
  );
  writeFileSync(join(pack, 'index.js'), prepared.indexSource.replace(' as const', ''));
  const [metadata] = JSON.parse(
    boundedExecFileSync(
      'npm',
      [
        'pack',
        '--offline',
        '--ignore-scripts',
        '--no-update-notifier',
        '--logs-max=0',
        '--json',
        `--cache=${join(root, 'npm-cache')}`,
      ],
      { cwd: pack, encoding: 'utf8' },
    ),
  );
  const bytes = readFileSync(join(pack, metadata.filename));
  const integrity = `sha512-${digest(bytes, 'sha512', 'base64')}`;
  const mirror = join(root, 'ledger.git');
  boundedExecFileSync('git', ['init', '-q', '--bare', '--object-format=sha1', mirror]);
  const storage = localGitReleaseRef(mirror);
  const owner = {
    runId: 75,
    attempt: 1,
    sha,
    version: firstVersion,
    integrity,
  };
  const ledger = releaseRefLedger(storage, owner);
  const registry = new Map([
    [baseline.version, { version: baseline.version, integrity: 'baseline' }],
  ]);
  let latest = baseline.version;
  let uploads = 0;
  const controls = {
    head: sha,
    registryOffline: false,
    replaceArtifact: false,
    interrupt: false,
  };
  const ports = {
    approvedSha: sha,
    approvedArtifact: {
      version: firstVersion,
      sha,
      integrity,
      sha256: digest(bytes),
    },
    github: {
      readRef: () => controls.head,
      readVerifiedArtifact({ version }) {
        assert.equal(version, firstVersion);
        return {
          ci: {
            repository,
            workflow: '.github/workflows/ci.yml',
            ref,
            sha,
            event: 'push',
            status: 'completed',
            conclusion: 'success',
            runId: 52,
            attempt: 1,
          },
          artifact: {
            name: packageName,
            repository,
            version,
            sha,
            integrity,
            bytes: controls.replaceArtifact ? Buffer.from('different fixture') : bytes,
            runId: 52,
            attempt: 1,
            id: 71,
          },
        };
      },
    },
    npm: {
      readRegistry(_, version) {
        assert.ok(storage.read(ledgerRef).state.lease, 'registry read must hold the package lease');
        if (controls.registryOffline) throw new Error('registry unavailable');
        return {
          versions: [...registry.keys()],
          package: registry.get(version) ?? null,
          distTags: { latest, next: null },
        };
      },
    },
    ledger,
    readSource: () => ({ source, manualIntent: null }),
    baseline,
    publishMock(candidate) {
      assert.deepEqual(candidate, {
        name: packageName,
        version: firstVersion,
        tag: 'latest',
        bytes,
      });
      const reservation = storage.read(ledgerRef).state.reservations[0];
      assert.equal(reservation.integrity, integrity);
      assert.equal(reservation.sha, sha);
      registry.set(firstVersion, { version: firstVersion, integrity });
      latest = firstVersion;
      uploads++;
      if (controls.interrupt) throw new Error('interrupted after mock upload');
    },
  };
  return {
    ports,
    storage,
    owner,
    controls,
    get uploads() {
      return uploads;
    },
    setRegistry(version, digest, tag = version) {
      registry.set(version, { version, integrity: digest });
      latest = tag;
    },
  };
}

test('initial release reserves the exact packed bytes and reopens as verify-only', async (t) => {
  const f = fixture(t);
  assert.equal((await rehearseFirstRelease(f.ports)).action, 'published');
  assert.equal(f.uploads, 1);
  assert.equal(f.storage.read(ledgerRef).state.releases.length, 1);
  const reopened = {
    ...f.ports,
    ledger: releaseRefLedger(f.storage, { ...f.owner, runId: 76 }),
  };
  assert.equal((await rehearseFirstRelease(reopened)).action, 'already-verified');
  assert.equal(f.uploads, 1);
});

test('recover an interrupted release without uploading again', async (t) => {
  const f = fixture(t);
  f.controls.interrupt = true;
  await assert.rejects(rehearseFirstRelease(f.ports), /interrupted/);
  assert.equal(f.storage.read(ledgerRef).state.releases.length, 0);
  assert.equal((await rehearseFirstRelease(f.ports)).action, 'already-verified');
  assert.equal(f.storage.read(ledgerRef).state.releases.length, 1);
  assert.equal(f.uploads, 1);
});

test('reject wrong SHA, changed artifact, registry failure, different digest, ahead tag and held lease', async (t) => {
  const f = fixture(t);
  f.controls.head = 'f'.repeat(40);
  await assert.rejects(rehearseFirstRelease(f.ports), /source SHA is not approved/);
  f.controls.head = sha;
  f.controls.replaceArtifact = true;
  await assert.rejects(rehearseFirstRelease(f.ports), /differs from the aggregate proof/);
  f.controls.replaceArtifact = false;
  f.controls.registryOffline = true;
  await assert.rejects(rehearseFirstRelease(f.ports), /registry unavailable/);
  f.controls.registryOffline = false;
  await f.ports.ledger(packageName, async () => {
    await assert.rejects(rehearseFirstRelease(f.ports), /lease already held/);
  });
  f.setRegistry(firstVersion, 'different');
  await assert.rejects(rehearseFirstRelease(f.ports), /differs from the approved candidate/);
  f.setRegistry('0.1.3', 'later');
  await assert.rejects(rehearseFirstRelease(f.ports), /latest has advanced/);
  assert.equal(f.uploads, 0);
});

test('an unverified upper stable version cannot become an already-verified result', async (t) => {
  const f = fixture(t);
  await rehearseFirstRelease(f.ports);
  f.setRegistry('0.1.3', 'unverified upper digest', firstVersion);
  assert.deepEqual(await rehearseFirstRelease(f.ports), {
    action: 'reconcile',
    reason: 'stable-version-not-in-ledger',
    version: '0.1.3',
  });
  assert.equal(f.uploads, 1);
});

test('a previously published package requires a matching reservation and completion record', async (t) => {
  const f = fixture(t);
  f.setRegistry(firstVersion, f.owner.integrity);
  const result = await rehearseFirstRelease(f.ports);
  assert.equal(result.action, 'reconcile');
  assert.deepEqual(f.storage.read(ledgerRef).state.releases, []);
  assert.equal(f.uploads, 0);
});

test('a terminated publisher lease is cleared with CAS and its reservation is then completed', async (t) => {
  const f = fixture(t);
  f.controls.interrupt = true;
  await assert.rejects(rehearseFirstRelease(f.ports), /interrupted/);
  const prior = f.storage.read(ledgerRef);
  const abandoned = {
    ...prior.state,
    lease: { token: 'abandoned', owner: f.owner },
  };
  const expectedOid = f.storage.compareAndSet(ledgerRef, prior.oid, abandoned);
  const canonical = { full_name: repository, private: true };
  const run = {
    id: f.owner.runId,
    run_attempt: f.owner.attempt,
    repository: canonical,
    head_repository: canonical,
    path: '.github/workflows/sdk-publish.yml',
    event: 'workflow_dispatch',
    head_branch: 'main',
    head_sha: sha,
    status: 'completed',
    conclusion: 'cancelled',
  };
  const options = {
    storage: f.storage,
    expectedOid,
    readRun(id) {
      assert.equal(id, f.owner.runId);
      return run;
    },
    readRegistry: f.ports.npm.readRegistry,
  };
  await assert.rejects(recoverReleaseRefLease({ ...options, expectedOid: sha }), /ref changed/);
  await assert.rejects(
    recoverReleaseRefLease({
      ...options,
      readRun: () => ({ ...run, run_attempt: 2 }),
    }),
    /not confirmed terminal/,
  );
  await assert.rejects(
    recoverReleaseRefLease({
      ...options,
      readRun: () => ({ ...run, status: 'in_progress' }),
    }),
    /not confirmed terminal/,
  );
  await assert.rejects(
    recoverReleaseRefLease({
      ...options,
      readRegistry: () => ({
        versions: [baseline.version, firstVersion],
        distTags: { latest: firstVersion },
        package: { version: firstVersion, integrity: 'unrelated digest' },
      }),
    }),
    /could not confirm/,
  );
  f.controls.registryOffline = true;
  await assert.rejects(recoverReleaseRefLease(options), /registry unavailable/);
  f.controls.registryOffline = false;
  await assert.rejects(
    recoverReleaseRefLease({
      ...options,
      storage: {
        ...f.storage,
        compareAndSet(ref, oid) {
          assert.equal(ref, ledgerRef);
          assert.equal(oid, expectedOid);
          return null;
        },
      },
    }),
    /ref conflict/,
  );
  assert.deepEqual(f.storage.read(ledgerRef), {
    oid: expectedOid,
    state: abandoned,
  });
  const recovery = await recoverReleaseRefLease(options);
  assert.deepEqual(f.storage.read(ledgerRef), {
    oid: recovery.oid,
    state: { ...abandoned, lease: null },
  });
  assert.equal(recovery.action, 'lease-cleared');

  const reopened = {
    ...f.ports,
    ledger: releaseRefLedger(f.storage, { ...f.owner, runId: 76 }),
  };
  assert.equal((await rehearseFirstRelease(reopened)).action, 'already-verified');
  assert.equal(f.storage.read(ledgerRef).state.releases.length, 1);
  assert.equal(f.uploads, 1);
});

test('the verify job hands its approved plan to workspace preparation in the same run attempt', async (t) => {
  const root = scratch(t);
  const source = join(root, 'source');
  mkdirSync(source);
  const git = (...args) =>
    boundedExecFileSync('git', ['-C', source, ...args], { encoding: 'utf8' }).trim();
  git('init', '-q', '--object-format=sha1');
  mkdirSync(join(source, 'src'));
  mkdirSync(join(source, 'schemas'));
  writeFileSync(
    join(source, 'package.json'),
    JSON.stringify({ name: packageName, version: '0.1.1' }),
  );
  writeFileSync(join(source, 'src/index.ts'), "export const SDK_VERSION = '0.1.1' as const;\n");
  writeFileSync(
    join(source, 'schemas/conformance-vectors.json'),
    JSON.stringify({ generatedFrom: `${packageName}@0.1.1`, cases: [] }),
  );
  git('add', '.');
  git(
    '-c',
    'user.name=SDK fixture',
    '-c',
    'user.email=fixture@example.invalid',
    'commit',
    '-qm',
    'fixture',
  );
  const head = git('rev-parse', 'HEAD');
  const event = join(root, 'event.json');
  const output = join(root, 'github-output');
  const payload = {
    ref,
    after: head,
    deleted: false,
    repository: { full_name: repository, private: true, id: 1234, default_branch: 'main' },
  };
  writeFileSync(event, JSON.stringify(payload));
  const context = {
    SDK_FIRST_RELEASE_APPROVED_SHA: head,
    GITHUB_REPOSITORY: repository,
    GITHUB_REPOSITORY_ID: '1234',
    GITHUB_REF: ref,
    GITHUB_REF_PROTECTED: 'true',
    GITHUB_EVENT_NAME: 'push',
    GITHUB_EVENT_PATH: event,
    GITHUB_SHA: head,
    GITHUB_WORKFLOW_REF: `${repository}/.github/workflows/ci.yml@${ref}`,
    GITHUB_WORKFLOW_SHA: head,
    GITHUB_RUN_ID: '75',
    GITHUB_RUN_ATTEMPT: '1',
    GITHUB_OUTPUT: output,
  };
  const observed = {
    package: { version: baseline.version, integrity: firstReleaseBaseline.integrity },
    versions: [baseline.version],
    distTags: { latest: baseline.version, next: null },
  };
  const published = {
    integrity: firstReleaseBaseline.integrity,
    sha256: 'b'.repeat(64),
    packedFilesSha256: 'c'.repeat(64),
    distributionSha256: 'd'.repeat(64),
  };
  const candidate = {
    integrity: `sha512-${digest(Buffer.from('candidate'), 'sha512', 'base64')}`,
    sha256: 'e'.repeat(64),
    packedFilesSha256: 'f'.repeat(64),
    distributionSha256: '9'.repeat(64),
  };
  const comparison = { version: baseline.version, published, candidate };
  const producer = {
    source,
    env: context,
    readRegistry(name, version) {
      assert.equal(name, packageName);
      assert.equal(version, baseline.version);
      return observed;
    },
    compareDistribution(request) {
      assert.deepEqual(request, {
        source,
        sha: head,
        version: baseline.version,
        integrity: published.integrity,
      });
      return comparison;
    },
  };
  // The workflow only supplies the approval from the matching push. If the
  // variable is still set to another SHA, none of the comparison inputs exist.
  const workflow = readFileSync(new URL('../.github/workflows/ci.yml', import.meta.url), 'utf8');
  assert.match(workflow, /github.sha == vars.SDK_FIRST_RELEASE_APPROVED_SHA && github.sha/);
  await writeFirstReleasePlan({
    ...producer,
    env: { ...context, SDK_FIRST_RELEASE_APPROVED_SHA: '' },
    readRegistry() {
      assert.fail('Ordinary CI must not read npm');
    },
    compareDistribution() {
      assert.fail('Ordinary CI must not prepack');
    },
  });
  await writeFirstReleasePlan(producer);
  const [proof, proofHash] = readFileSync(output, 'utf8').trimEnd().split('\n');
  assert.ok(proof.startsWith('plan='));
  assert.ok(proofHash.startsWith('sha256='));
  const downstream = {
    ...context,
    SDK_FIRST_RELEASE_PLAN: proof.slice('plan='.length),
    SDK_FIRST_RELEASE_PLAN_SHA256: proofHash.slice('sha256='.length),
  };

  const regular = prepareWorkspace({
    source,
    output: join(root, 'regular'),
    env: {},
  });
  const versioned = (output, env = downstream) =>
    prepareWorkspace({ source, output: join(root, output), env });
  const release = versioned('release');
  const consumer = versioned('consumer');
  assert.equal(release.producerRevision, head);
  assert.equal(release.sdkProjectedSHA, consumer.sdkProjectedSHA);
  assert.equal(release.sdkTree, consumer.sdkTree);
  assert.notEqual(release.sdkTree, regular.sdkTree);
  const version = (workspace) =>
    JSON.parse(readFileSync(join(workspace, 'package.json'), 'utf8')).version;
  assert.equal(version(source), '0.1.1');
  assert.equal(version(regular.workspace), '0.1.1');
  assert.equal(version(release.workspace), firstVersion);
  assert.match(readFileSync(join(release.workspace, 'src/index.ts'), 'utf8'), /0\.1\.2/);

  for (const [field, value] of Object.entries({
    SDK_FIRST_RELEASE_APPROVED_SHA: sha,
    GITHUB_EVENT_NAME: 'pull_request',
    GITHUB_REF: 'refs/heads/develop',
    GITHUB_REF_PROTECTED: 'false',
    GITHUB_REPOSITORY: 'other/repo',
    GITHUB_WORKFLOW_SHA: sha,
  })) {
    assert.throws(
      () => versioned(`invalid-${field}`, { ...downstream, [field]: value }),
      /requires the approved protected SDK main/,
    );
  }
  writeFileSync(
    event,
    JSON.stringify({
      ...payload,
      repository: { ...payload.repository, private: false },
    }),
  );
  assert.throws(() => versioned('wrong-repository'), /does not match the canonical SDK push/);
  writeFileSync(event, JSON.stringify(payload));
  assert.throws(
    () => versioned('missing-proof', { ...downstream, SDK_FIRST_RELEASE_PLAN: '' }),
    /Missing first-release plan output/,
  );
  assert.throws(
    () => versioned('missing-digest', { ...downstream, SDK_FIRST_RELEASE_PLAN_SHA256: '' }),
    /Missing first-release plan output/,
  );
  assert.throws(
    () =>
      versioned('changed-proof', {
        ...downstream,
        SDK_FIRST_RELEASE_PLAN: `${downstream.SDK_FIRST_RELEASE_PLAN} `,
      }),
    /plan digest mismatch/,
  );
  for (const [field, value] of Object.entries({ GITHUB_RUN_ID: '76', GITHUB_RUN_ATTEMPT: '2' })) {
    assert.throws(
      () => versioned(`stale-${field}`, { ...downstream, [field]: value }),
      /different SDK workflow run or attempt/,
    );
  }
  const forged = JSON.parse(downstream.SDK_FIRST_RELEASE_PLAN);
  forged.producer.sha = sha;
  const forgedProof = JSON.stringify(forged);
  assert.throws(
    () =>
      versioned('foreign-source', {
        ...downstream,
        SDK_FIRST_RELEASE_PLAN: forgedProof,
        SDK_FIRST_RELEASE_PLAN_SHA256: digest(Buffer.from(forgedProof)),
      }),
    /different SDK workflow run or attempt/,
  );
  const withoutComparison = JSON.parse(downstream.SDK_FIRST_RELEASE_PLAN);
  delete withoutComparison.comparison;
  const incompleteProof = JSON.stringify(withoutComparison);
  assert.throws(
    () =>
      versioned('missing-comparison', {
        ...downstream,
        SDK_FIRST_RELEASE_PLAN: incompleteProof,
        SDK_FIRST_RELEASE_PLAN_SHA256: digest(Buffer.from(incompleteProof)),
      }),
    /invalid tarball comparison evidence/,
  );
  await assert.rejects(
    writeFirstReleasePlan({
      ...producer,
      compareDistribution: () => ({
        ...comparison,
        candidate: { ...candidate, distributionSha256: published.distributionSha256 },
      }),
    }),
    /unchanged-distribution/,
  );
  await assert.rejects(
    writeFirstReleasePlan({
      ...producer,
      env: { ...context, SDK_FIRST_RELEASE_APPROVED_SHA: sha },
    }),
    /requires the approved protected SDK main/,
  );
  await assert.rejects(
    writeFirstReleasePlan({
      ...producer,
      readRegistry: () => ({ ...observed, package: { ...observed.package, integrity: 'wrong' } }),
    }),
    /baseline does not match/,
  );
  await assert.rejects(
    writeFirstReleasePlan({
      ...producer,
      readRegistry: () => ({ ...observed, versions: [...observed.versions, firstVersion] }),
    }),
    /did not select 0.1.2/,
  );
});

test('compares real tarballs, preserving raw SBOM differences without counting test-only changes', (t) => {
  const f = packageFixture();
  t.after(() => rmSync(f.root, { force: true, recursive: true }));
  const packageFile = join(f.packageRoot, 'package.json');
  const manifest = JSON.parse(readFileSync(packageFile, 'utf8'));
  manifest.files = ['dist', 'LICENSE', 'NOTICE', 'sbom/sdk.cdx.json'];
  writeFileSync(packageFile, JSON.stringify(manifest));

  function pack(name) {
    const dir = join(f.root, name);
    mkdirSync(dir);
    const [metadata] = JSON.parse(
      boundedExecFileSync(
        'npm',
        [
          'pack',
          '--offline',
          '--ignore-scripts',
          '--no-update-notifier',
          '--logs-max=0',
          '--json',
          `--pack-destination=${dir}`,
        ],
        { cwd: f.packageRoot, encoding: 'utf8' },
      ),
    );
    return { path: join(dir, metadata.filename), integrity: metadata.integrity };
  }

  const published = pack('published');
  const compare = (candidate, integrity = published.integrity) =>
    compareFirstReleaseTarballs({
      published: published.path,
      candidate: candidate.path,
      version: manifest.version,
      integrity,
    });
  mkdirSync(join(f.packageRoot, 'test'));
  writeFileSync(join(f.packageRoot, 'test/regression.test.mjs'), '// Test-only change.\n');
  const testOnly = compare(pack('test-only'));
  assert.equal(testOnly.published.packedFilesSha256, testOnly.candidate.packedFilesSha256);
  assert.equal(testOnly.published.distributionSha256, testOnly.candidate.distributionSha256);

  const bomFile = join(f.packageRoot, 'sbom/sdk.cdx.json');
  const bom = JSON.parse(readFileSync(bomFile, 'utf8'));
  bom.serialNumber = 'urn:uuid:01234567-89ab-4def-0123-456789abcdef';
  bom.metadata.timestamp = '2026-01-01T00:00:00Z';
  writeFileSync(bomFile, JSON.stringify(bom));
  const bomOnly = compare(pack('sbom-only'));
  assert.notEqual(bomOnly.published.packedFilesSha256, bomOnly.candidate.packedFilesSha256);
  assert.equal(bomOnly.published.distributionSha256, bomOnly.candidate.distributionSha256);

  writeFileSync(join(f.packageRoot, 'dist/index.js'), 'export const version = "fixture";\n');
  const changed = pack('changed');
  const difference = compare(changed);
  assert.notEqual(difference.published.distributionSha256, difference.candidate.distributionSha256);
  assert.equal(difference.candidate.integrity, changed.integrity);
  assert.throws(() => compare(changed, changed.integrity), /integrity does not match npm/);
});
