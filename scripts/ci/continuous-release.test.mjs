import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { digest } from '../packed-consumer/archive.mjs';
import { fixture } from '../packed-consumer/artifact-fixtures.mjs';
import { packageName } from '../release-plan.mjs';
import {
  openContinuousPlan,
  readCompletedContinuousPublish,
  readContinuousArtifact,
  saveContinuousArtifact,
} from './continuous-artifact.mjs';
import { continuousNpmPublisher, publishContinuousRelease } from './continuous-publish.mjs';
import {
  actionsApi,
  approvedPolicyDigest,
  continuousEnvironmentAllowsRef,
  continuousPublishChannel,
  createActionsHistory,
  createContinuousPlan,
  finalizeContinuousPlan,
  repository,
  repositoryId,
  requireContinuousRun,
  workflow,
} from './continuous-release.mjs';
import { execute } from './environment.mjs';
import { snapshot } from './git-projection.mjs';
import { prepareHostedReleaseCheckpoint } from './hosted-release-rehearsal.mjs';
import { prepareWorkspace } from './prepare-workspace.mjs';
import { hostedReleaseBootstrap as baseline } from './release-bootstrap.mjs';

const sha = 'a'.repeat(40);
const before = Date.UTC(2026, 11, 4, 10);
const iso = (seconds) => new Date(before + seconds * 1000).toISOString();
const versions = ['0.0.0-stage', '0.1.0', '0.1.1', '0.1.2'];
const registry = { versions, distTags: { latest: '0.1.2', next: null } };
const observed = { ...registry, package: { version: '0.1.2', integrity: baseline.integrity } };
const checkpoint = {
  runId: 20,
  number: 2,
  createdAt: before - 2_000,
  policyDigest: 'c'.repeat(64),
  baseline,
  registry,
  tags: {},
};
// The repository is public. The release path must not depend on its visibility.
const repo = { full_name: repository, id: repositoryId, private: false, default_branch: 'main' };

function planFixture({ kind = 'main', version = '0.1.1', identical = false, target = sha } = {}) {
  const ref = kind === 'tag' ? `refs/tags/v${version}` : `refs/heads/${kind}`;
  const run = { runId: 21, number: 3, attempt: 1, sha: target, kind, ref, repository };
  const history = {
    complete: true,
    retainedFrom: checkpoint.createdAt,
    newestNumber: 3,
    tagsComplete: true,
    tags: kind === 'tag' ? { [ref]: target } : {},
    passedMainSha: target,
    runs: [
      {
        runId: 20,
        number: 2,
        createdAt: checkpoint.createdAt,
        policyDigest: checkpoint.policyDigest,
        status: 'completed',
        checked: true,
        send: 'not-started',
        attempt: 1,
      },
      {
        runId: 21,
        number: 3,
        createdAt: before,
        policyDigest: checkpoint.policyDigest,
        status: 'in_progress',
        checked: true,
        send: 'not-started',
        attempt: 1,
        intent: { kind, ref, sha: target },
      },
    ],
  };
  return {
    run,
    checkpoint,
    readHistory: async () => history,
    readRef: async () => target,
    readRegistry: async (_name, selected) =>
      selected === baseline.version ? observed : { ...registry, package: null },
    manifest: { name: packageName, version },
    fingerprint: 'd'.repeat(64),
    isAncestor: async () => true,
    compare: () => ({
      baseline: { fingerprint: 'e'.repeat(64) },
      candidate: { fingerprint: (identical ? 'e' : 'f').repeat(64) },
    }),
    observationOptions: { budgetMs: 50, delayMs: 1 },
  };
}

function continuousSource(
  t,
  {
    kind = 'main',
    manifestVersion,
    sdkVersion = manifestVersion,
    vectorsVersion = manifestVersion,
  },
) {
  const root = mkdtempSync(join(tmpdir(), 'sdk-continuous-source-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  execute('git', ['init', '-q', '--initial-branch=main'], root);
  mkdirSync(join(root, 'src'));
  mkdirSync(join(root, 'schemas'));
  writeFileSync(
    join(root, 'package.json'),
    JSON.stringify({ name: packageName, version: manifestVersion }),
  );
  writeFileSync(
    join(root, 'src/index.ts'),
    `export const SDK_VERSION = '${sdkVersion}' as const;\n`,
  );
  writeFileSync(
    join(root, 'schemas/conformance-vectors.json'),
    JSON.stringify({ generatedFrom: `${packageName}@${vectorsVersion}` }),
  );
  const head = snapshot(root, 'Continuous source');
  const desired = planFixture({ kind, version: manifestVersion, target: head });
  const event = {
    repository: repo,
    ref: desired.run.ref,
    after: head,
    forced: false,
    deleted: false,
  };
  const eventDir = mkdtempSync(join(tmpdir(), 'sdk-continuous-event-'));
  t.after(() => rmSync(eventDir, { recursive: true, force: true }));
  const eventPath = join(eventDir, 'event.json');
  writeFileSync(eventPath, JSON.stringify(event));
  const env = {
    GITHUB_SHA: head,
    GITHUB_REF: desired.run.ref,
    GITHUB_EVENT_NAME: 'push',
    GITHUB_REPOSITORY: repository,
    GITHUB_WORKFLOW_SHA: head,
    GITHUB_WORKFLOW_REF: `${repository}/${workflow}@${desired.run.ref}`,
    GITHUB_REF_PROTECTED: 'true',
    GITHUB_RUN_ID: '21',
    GITHUB_RUN_NUMBER: '3',
    GITHUB_RUN_ATTEMPT: '1',
  };
  const project = (plan) => {
    const text = plan === undefined ? '' : JSON.stringify(plan);
    const result = prepareWorkspace({
      source: root,
      env: {
        ...env,
        GITHUB_EVENT_PATH: eventPath,
        SDK_CONTINUOUS_PLAN: text,
        SDK_CONTINUOUS_PLAN_SHA256: text && digest(text),
      },
    });
    t.after(() => rmSync(join(result.workspace, '..'), { recursive: true, force: true }));
    return result;
  };
  return { root, desired, event, env, project };
}

test('normal develop and main pushes, verified minor and major tags, no-change and manual hold', async () => {
  for (const [options, version, channel] of [
    [{ kind: 'develop' }, '0.1.3-next.1', 'next'],
    [{}, '0.1.3', 'latest'],
    [{ kind: 'tag', version: '0.2.0' }, '0.2.0', 'latest'],
    [{ kind: 'tag', version: '1.0.0' }, '1.0.0', 'latest'],
  ]) {
    const prepared = await createContinuousPlan(planFixture(options));
    assert.equal(prepared.plan.version, version);
    assert.equal(prepared.plan.channel, channel);
    const text = JSON.stringify(prepared);
    assert.deepEqual(openContinuousPlan(text, digest(text), prepared.run), prepared);
    assert.throws(() => openContinuousPlan(text, 'f'.repeat(64), prepared.run), /digest mismatch/);
  }
  for (const options of [{}, { kind: 'develop' }, { kind: 'tag', version: '0.2.0' }])
    assert.deepEqual(await createContinuousPlan(planFixture({ ...options, identical: true })), {
      action: 'noop',
      reason: 'unchanged-distribution',
    });
  assert.equal(
    (await createContinuousPlan(planFixture({ version: '0.2.0' }))).reason,
    'manual-release-pending',
  );
  assert.equal(
    (
      await createContinuousPlan({
        ...planFixture({ kind: 'tag', version: '0.2.0' }),
        isAncestor: () => false,
      })
    ).reason,
    'manual-provenance-mismatch',
  );
});

test('a reconciled stable or prerelease advances the next cycle without resending', async () => {
  const prior = 'b'.repeat(40);
  for (const [priorChannel, priorVersion, kind, candidate] of [
    ['latest', '0.1.3', 'main', '0.1.4'],
    ['latest', '0.1.3', 'develop', '0.1.4-next.1'],
    ['next', '0.1.3-next.1', 'develop', '0.1.3-next.2'],
    ['latest', '0.1.3', 'tag', '0.2.0'],
    ['latest', '0.1.3', 'tag', '1.0.0'],
  ]) {
    const f = planFixture({ kind, ...(kind === 'tag' && { version: candidate }) });
    const history = await f.readHistory();
    const priorKind = priorChannel === 'latest' ? 'main' : 'develop';
    const priorRun = {
      ...history.runs[0],
      number: 3,
      runId: 22,
      createdAt: before - 1_000,
      send: 'attempted',
      intent: { kind: priorKind, ref: `refs/heads/${priorKind}`, sha: prior },
      receipt: {
        runId: 22,
        attempt: 1,
        sha: prior,
        packageName,
        channel: priorChannel,
        version: priorVersion,
        integrity: `sha512-${'A'.repeat(86)}==`,
        fingerprint: 'c'.repeat(64),
      },
    };
    history.runs[1].number = f.run.number = history.newestNumber = 4;
    history.runs.splice(1, 0, priorRun);
    const registryAfter = {
      versions: [...versions, priorVersion],
      distTags: { ...registry.distTags, [priorChannel]: priorVersion },
    };
    const readRegistry = (_name, version) => ({
      ...registryAfter,
      package:
        version === priorVersion
          ? { version, integrity: priorRun.receipt.integrity }
          : version === baseline.version
            ? observed.package
            : null,
    });
    const compare = (source, desired) => {
      assert.equal(source, prior);
      assert.equal(desired, sha);
      return f.compare();
    };
    const prepared = await createContinuousPlan({ ...f, readRegistry, compare });
    assert.equal(prepared.plan.version, candidate);
    assert.equal(prepared.input.source.comparison.version, priorVersion);
    const final = await finalizeContinuousPlan({
      ...f,
      prepared,
      readRegistry,
      readHandoff: () => ({ action: 'verified', evidence: prepared.plan }),
    });
    assert.equal(final.action, 'eligible-for-review');
    const unchanged = await createContinuousPlan({
      ...f,
      readRegistry,
      compare: () => ({
        baseline: { fingerprint: 'f'.repeat(64) },
        candidate: { fingerprint: 'f'.repeat(64) },
      }),
    });
    assert.deepEqual(unchanged, { action: 'noop', reason: 'unchanged-distribution' });
    if (kind === priorKind) {
      const duplicate = {
        ...f,
        run: { ...f.run, sha: prior },
        fingerprint: priorRun.receipt.fingerprint,
        readHistory: () => {
          const copied = structuredClone(history);
          copied.runs.at(-1).intent.sha = prior;
          return copied;
        },
        readRef: () => prior,
        readRegistry,
        compare: () => assert.fail('Already published SHA must not be repacked'),
      };
      assert.deepEqual(await createContinuousPlan(duplicate), {
        action: 'noop',
        reason: 'already-released',
      });
    }
    const unresolved = await createContinuousPlan({
      ...f,
      readRegistry: (_name, version) => ({
        ...readRegistry(_name, version),
        ...(version === priorVersion && {
          package: { version, integrity: `sha512-${'B'.repeat(85)}A==` },
        }),
      }),
      compare: () => assert.fail('Unconfirmed prior bytes cannot authorize a new pack'),
    });
    assert.deepEqual(unresolved, { action: 'manual-review', reason: 'unconfirmed-prior-send' });
    const delayed = await createContinuousPlan({
      ...f,
      readRegistry: (_name, version) =>
        version === baseline.version ? observed : { ...registry, package: null },
      compare: () => assert.fail('Pending registry observation cannot authorize a new pack'),
    });
    assert.deepEqual(delayed, { action: 'manual-review', reason: 'unconfirmed-prior-send' });
  }
});

test('an explicit release tag stops if main moves after its prepared plan', async () => {
  const tagged = planFixture({ kind: 'tag', version: '0.2.0' });
  const prepared = await createContinuousPlan(tagged);
  const result = await finalizeContinuousPlan({
    ...tagged,
    prepared,
    readRef: (ref) => (ref === 'refs/heads/main' ? 'b'.repeat(40) : prepared.plan.sha),
    readHandoff: () => ({ action: 'verified', evidence: prepared.plan }),
  });
  assert.deepEqual(result, { action: 'manual-review', reason: 'stale-release-ref' });
});

test('the authoritative 0.1.2 digest survives a failed old publishing run and delayed registry reads', async () => {
  const fixture = planFixture();
  let reads = 0;
  const result = await createContinuousPlan({
    ...fixture,
    readRegistry: async (_name, version) => {
      assert.equal(version, baseline.version);
      if (++reads === 1)
        return {
          versions: versions.filter((v) => v !== '0.1.2'),
          distTags: { latest: '0.1.1', next: null },
          package: null,
        };
      return observed;
    },
  });
  assert.equal(result.plan.version, '0.1.3');
  assert.equal(reads, 3);
  const noVersion = {
    versions: ['0.1.1'],
    distTags: { latest: '0.1.1', next: null },
    package: null,
  };
  const blocked = await createContinuousPlan({
    ...fixture,
    observationOptions: { budgetMs: 8, delayMs: 1 },
    readRegistry: () => noVersion,
    compare: () => assert.fail('An unresolved publication may only be read'),
  });
  assert.deepEqual(blocked, { action: 'manual-review', reason: 'publish-result-unconfirmed' });
  const wrong = await createContinuousPlan({
    ...fixture,
    readRegistry: () => ({
      ...observed,
      package: { ...observed.package, integrity: `sha512-${'A'.repeat(86)}==` },
    }),
  });
  assert.equal(wrong.action, 'manual-review');
});

test('protected push context and workspace bind source, plan and projection to attempt 1', async (t) => {
  const { root, desired, event, env, project } = continuousSource(t, { manifestVersion: '0.1.1' });
  assert.deepEqual(requireContinuousRun({ env, event, source: root }), desired.run);
  for (const changes of [
    { GITHUB_EVENT_NAME: 'pull_request' },
    { GITHUB_RUN_ATTEMPT: '2' },
    { GITHUB_REF_PROTECTED: 'false' },
    { GITHUB_REF: 'refs/heads/sdk-release-linux-rehearsal' },
  ])
    assert.throws(
      () => requireContinuousRun({ env: { ...env, ...changes }, event, source: root }),
      /Expected the exact protected SDK push/,
    );
  const prepared = await createContinuousPlan(desired);
  const refused = await createContinuousPlan({
    ...desired,
    readRegistry: () => {
      throw new Error('npm history unavailable');
    },
    compare: () => assert.fail('An unreadable registry cannot authorize a release'),
  });
  assert.deepEqual(refused, { action: 'manual-review', reason: 'registry-unconfirmed' });
  await assert.rejects(
    createContinuousPlan({
      ...desired,
      readHistory: () => {
        throw new Error('GitHub history is incomplete');
      },
      compare: () => assert.fail('Missing history cannot authorize a release'),
    }),
    /history is incomplete/,
  );
  const unprojected = project();
  assert.equal(unprojected.releasePlan, undefined);
  assert.equal(
    JSON.parse(readFileSync(join(unprojected.workspace, 'package.json'))).version,
    '0.1.1',
  );

  const result = project(prepared);
  assert.equal(JSON.parse(readFileSync(join(result.workspace, 'package.json'))).version, '0.1.3');
  assert.equal(JSON.parse(readFileSync(join(root, 'package.json'))).version, '0.1.1');
});

test('the push producer is the canonical repository whether it is public or private', (t) => {
  const { root, desired, event, env } = continuousSource(t, { manifestVersion: '0.1.1' });
  for (const visibility of [false, true])
    assert.deepEqual(
      requireContinuousRun({
        env,
        event: { ...event, repository: { ...repo, private: visibility } },
        source: root,
      }),
      desired.run,
    );
  for (const changes of [{ id: repositoryId + 1 }, { full_name: 'other/vericerts-wallet-sdk-ts' }])
    assert.throws(
      () =>
        requireContinuousRun({
          env,
          event: { ...event, repository: { ...repo, ...changes } },
          source: root,
        }),
      /Expected the exact protected SDK push/,
    );
});

test('package.json, SDK_VERSION, vectors and the release tag must agree before a continuous projection', async (t) => {
  const release = async (options, plannedVersion) => {
    const source = continuousSource(t, { manifestVersion: '0.1.2', ...options });
    const prepared = await createContinuousPlan(source.desired);
    // Planning passes; only the projection may stop the release.
    assert.equal(prepared.plan?.version, plannedVersion);
    return () => source.project(prepared);
  };

  const { workspace } = (await release({}, '0.1.3'))();
  assert.equal(JSON.parse(readFileSync(join(workspace, 'package.json'))).version, '0.1.3');
  assert.match(readFileSync(join(workspace, 'src/index.ts'), 'utf8'), /SDK_VERSION = '0\.1\.3'/);
  assert.equal(
    JSON.parse(readFileSync(join(workspace, 'schemas/conformance-vectors.json'))).generatedFrom,
    `${packageName}@0.1.3`,
  );

  assert.throws(
    await release({ sdkVersion: '0.1.1' }, '0.1.3'),
    /SDK version source and baseline manifest differ/,
  );
  assert.throws(
    await release({ vectorsVersion: '0.1.1' }, '0.1.3'),
    /consistent package manifest and vectors/,
  );
  assert.throws(
    await release({ kind: 'tag', manifestVersion: '0.2.0', sdkVersion: '0.1.2' }, '0.2.0'),
    /SDK version source and baseline manifest differ/,
  );
  const wrongTag = await createContinuousPlan({
    ...planFixture({ kind: 'tag', version: '0.2.0' }),
    manifest: { name: packageName, version: '0.2.1' },
  });
  assert.deepEqual(wrongTag, { action: 'stop', reason: 'manual-provenance-mismatch' });
});

test('the actual Actions history adapter proves a contiguous interval and identifies prior green main', async (t) => {
  const source = mkdtempSync(join(tmpdir(), 'sdk-continuous-history-'));
  t.after(() => rmSync(source, { recursive: true, force: true }));
  execute('git', ['init', '-q', '--initial-branch=main'], source);
  mkdirSync(join(source, '.github/workflows'), { recursive: true });
  writeFileSync(join(source, workflow), 'approved read-only workflow\n');
  writeFileSync(join(source, 'package.json'), '{}');
  const head = snapshot(source, 'Reviewed workflow');
  const config = { ...checkpoint, policyDigest: approvedPolicyDigest(source, head) };
  const { run } = planFixture({ kind: 'tag', version: '0.2.0', target: head });
  const row = {
    workflow_id: 8,
    path: workflow,
    repository: repo,
    head_repository: repo,
    head_sha: head,
    event: 'push',
    run_attempt: 1,
  };
  const anchor = {
    ...row,
    id: 20,
    run_number: 2,
    status: 'completed',
    conclusion: 'success',
    head_branch: 'main',
    created_at: iso(-2),
  };
  const current = {
    ...row,
    id: 21,
    run_number: 3,
    status: 'in_progress',
    head_branch: 'v0.2.0',
    created_at: iso(0),
  };
  const requests = [];
  function adapter(runs) {
    return createActionsHistory({
      source,
      checkpoint: config,
      run,
      transport: {
        getJson: async (url) => {
          requests.push(url);
          if (url.endsWith('/47348026043'))
            return { id: 47348026043, status: 'completed', conclusion: 'failure' };
          if (url.endsWith('ci.yml')) return { id: 8, path: workflow, state: 'active' };
          const ref = url.endsWith('/heads/main') ? 'refs/heads/main' : run.ref;
          return { ref, object: { type: 'commit', sha: head } };
        },
        getPage: async (url) =>
          url.includes('/workflows/8/runs?')
            ? { data: { total_count: runs.length, workflow_runs: runs }, link: null }
            : { data: [{ ref: run.ref }], link: null },
      },
    });
  }
  const history = await adapter([current, anchor]).readHistory();
  assert.equal(history.passedMainSha, head);
  assert.equal(history.newestNumber, 3);
  assert.equal(history.tags[run.ref], head);
  const tagged = await createContinuousPlan({
    ...planFixture({ kind: 'tag', version: '0.2.0', target: head }),
    ...adapter([current, anchor]),
    checkpoint: config,
  });
  assert.equal(tagged.plan.version, '0.2.0');
  assert.ok(requests.every((url) => !url.endsWith('/47348026043')));

  // Pull request and fork runs sit in the interval, but only protected release pushes carry a
  // policy digest. Their head SHAs have none (one is not even in the source), they may be a
  // re-run, and an unfinished one must not hold the release.
  writeFileSync(join(source, workflow), 'unreviewed workflow\n');
  const unreviewed = snapshot(source, 'Unreviewed workflow');
  assert.notEqual(approvedPolicyDigest(source, unreviewed), config.policyDigest);
  const pullRequest = {
    ...row,
    id: 22,
    run_number: 4,
    event: 'pull_request',
    head_branch: 'feature',
    head_sha: unreviewed,
    run_attempt: 2,
    status: 'in_progress',
    created_at: iso(1),
  };
  const fork = {
    ...row,
    id: 23,
    run_number: 5,
    event: 'pull_request',
    head_branch: 'main',
    head_repository: { full_name: 'someone/vericerts-wallet-sdk-ts', id: 7 },
    head_sha: 'b'.repeat(40),
    status: 'queued',
    created_at: iso(2),
  };
  const withPulls = adapter([fork, pullRequest, current, anchor]);
  const pulled = await withPulls.readHistory();
  assert.equal(pulled.newestNumber, 5);
  assert.equal(pulled.runs.length, 4);
  const plannedWithPulls = await createContinuousPlan({
    ...planFixture({ kind: 'tag', version: '0.2.0', target: head }),
    ...withPulls,
    checkpoint: config,
  });
  assert.equal(plannedWithPulls.plan.version, '0.2.0');
  // A hole in the numbers is still an incomplete history.
  await assert.rejects(adapter([fork, current, anchor]).readHistory(), /Incomplete or stale/);
  // A push to a protected release ref without the approved digest still fails, for each ref kind.
  for (const head_branch of ['main', 'develop', 'v0.3.0'])
    await assert.rejects(
      adapter([
        current,
        anchor,
        { ...pullRequest, event: 'push', head_branch, run_attempt: 1 },
      ]).readHistory(),
      /unreviewed policy or attempt/,
    );

  writeFileSync(join(source, workflow), 'jobs:\n  continuous-publish:\n    if: false\n');
  const reviewedPublisher = snapshot(source, 'Reviewed sender shape');
  const nextConfig = { ...config, policyDigest: approvedPolicyDigest(source, reviewedPublisher) };
  const publicationRow = { ...anchor, head_sha: reviewedPublisher };
  const nextCurrent = { ...current, head_sha: reviewedPublisher };
  const fetchHistory = (readCompletedPublish) =>
    createActionsHistory({
      source,
      checkpoint: nextConfig,
      run: { ...run, sha: reviewedPublisher },
      readCompletedPublish,
      transport: {
        getJson: async (url) =>
          url.endsWith('ci.yml')
            ? { id: 8, path: workflow, state: 'active' }
            : { ref: run.ref, object: { type: 'commit', sha: reviewedPublisher } },
        getPage: async (url) =>
          url.includes('/workflows/8/runs?')
            ? { data: { total_count: 2, workflow_runs: [publicationRow, nextCurrent] }, link: null }
            : { data: [{ ref: run.ref }], link: null },
      },
    });
  assert.throws(() => fetchHistory(undefined), /Unrecognized SDK publishing policy/);
  const withProof = await fetchHistory((row) => {
    assert.deepEqual(row, publicationRow);
    return { send: 'not-started' };
  }).readHistory();
  assert.equal(withProof.runs.length, 2);
  await assert.rejects(
    fetchHistory(() => {
      throw new Error('Attempt evidence missing');
    }).readHistory(),
    /Attempt evidence missing/,
  );
  await assert.rejects(adapter([current]).readHistory(), /Incomplete or stale/);
  await assert.rejects(
    adapter([{ ...current, run_attempt: 2 }, anchor]).readHistory(),
    /unreviewed policy or attempt/,
  );
});

test('actual pack fixture survives same-attempt REST readback while stale or non-production audit fails', async (t) => {
  const f = fixture();
  t.after(() => rmSync(f.root, { recursive: true, force: true }));
  const setVersion = (file, update) => {
    const value = JSON.parse(readFileSync(file));
    update(value);
    writeFileSync(file, JSON.stringify(value));
  };
  setVersion(join(f.packageRoot, 'package.json'), (pkg) => {
    pkg.version = '0.1.3';
  });
  setVersion(join(f.packageRoot, 'sbom/sdk.cdx.json'), (sbom) => {
    sbom.metadata.component.version = '0.1.3';
  });
  f.repack();
  const source = join(f.root, 'producer');
  mkdirSync(source);
  execute('git', ['init', '-q', '--initial-branch=main'], source);
  mkdirSync(join(source, '.github/workflows'), { recursive: true });
  writeFileSync(join(source, workflow), 'jobs:\n  continuous-publish:\n    if: false\n');
  writeFileSync(join(source, 'package.json'), '{}');
  const producerSha = snapshot(source, 'Approved publication policy');
  const fixturePlan = planFixture({ target: producerSha });
  const prepared = await createContinuousPlan(fixturePlan);
  const subject = {
    sha: producerSha,
    scope: 'production',
    platform: 'linux',
    arch: 'x64',
    toolchain: { bun: '1.4.4' },
    lockSha256: 'e95d6fca807427380e050081a9b5ca9d7919b30662b4515b8f976954e473aff6',
    dependencyGraphSha256: 'c'.repeat(64),
    targets: { audited: ['ws'], bundled: ['ws'], dependencies: [], peerDependencies: [] },
  };
  const ws = {
    ws: [
      {
        severity: 'high',
        id: 1251030,
        url: 'https://github.com/advisories/GHSA-37g9-w4hg-h9qr',
        vulnerable_versions: '>=8.0.0 <8.23.0',
      },
    ],
  };
  let index = 0;
  async function read({
    report = {},
    changedSubject = {},
    checkedAt = before + 4000,
    wrongAttempt = false,
    priorSend = false,
    sendConclusion = 'failure',
    wrongArchive = false,
    expired = false,
    retained,
    publisherState,
    wrongName,
    publishing = false,
    readbackStatus = 'success',
    lateSendStep = false,
  } = {}) {
    const output = join(f.root, `bundle-${index++}`);
    const reportText = JSON.stringify(report);
    const hash = saveContinuousArtifact({
      source: f.root,
      prepared,
      inputDirectory: f.root,
      outputDirectory: output,
      captureAudit: () => ({
        status: 'completed',
        checkedAt,
        subject: { ...subject, ...changedSubject },
        report: reportText,
        reportSha256: digest(reportText),
      }),
    });
    execute('zip', ['-q', 'archive.zip', 'sdk.tgz', 'receipt.json'], output);
    const zip = readFileSync(join(output, 'archive.zip'));
    const archiveSha = digest(zip);
    const path = `${actionsApi}/runs/21`;
    const attempt = {
      id: 21,
      run_number: 3,
      run_attempt: 1,
      path: workflow,
      repository: repo,
      head_repository: repo,
      head_sha: producerSha,
      head_branch: 'main',
      event: 'push',
      status: priorSend ? 'completed' : 'in_progress',
      ...(priorSend && { conclusion: 'failure', workflow_id: 8 }),
      run_started_at: iso(0),
    };
    const names = [
      'Prepare continuous SDK plan',
      'verify',
      'SDK (Bun)',
      'SDK (Bun static checks)',
      'SDK (Bun build)',
      'SDK (Node 20 LTS)',
      'SDK (Node 22)',
      'SDK (Node 24.7.0 Package Interop)',
      'SDK (validated candidate)',
      'Produce continuous SDK evidence',
      'Verify continuous SDK evidence',
      ...(priorSend || publisherState || publishing ? ['Publish continuous SDK'] : []),
    ];
    const jobs = names.map((name, i) => ({
      id: i + 1,
      name: wrongName && name === 'SDK (Bun)' ? wrongName : name,
      run_id: 21,
      head_sha: producerSha,
      status:
        !priorSend && !publishing && name === 'Verify continuous SDK evidence'
          ? 'in_progress'
          : name === 'Publish continuous SDK' && (publisherState || publishing)
            ? (publisherState ?? 'in_progress')
            : 'completed',
      conclusion:
        name === 'Publish continuous SDK'
          ? sendConclusion
          : name === 'Verify continuous SDK evidence'
            ? readbackStatus
            : 'success',
      steps: (name === 'SDK (validated candidate)'
        ? [['Require successful jobs and evidence for one SDK tarball', 1, 2]]
        : name === 'Produce continuous SDK evidence'
          ? [
              ['Write continuous SDK receipt', 3, 5],
              ['Save continuous SDK artifact', 6, 9],
            ]
          : name === 'Verify continuous SDK evidence'
            ? [['Verify same-attempt artifact and registry state', 9, 10]]
            : name === 'Publish continuous SDK'
              ? [['Publish verified SDK tarball', 11, 13]]
              : []
      ).map(([name, start, end]) => ({
        name,
        started_at: iso(start),
        completed_at: iso(end),
        status:
          publishing && name === 'Publish verified SDK tarball' && !lateSendStep
            ? 'in_progress'
            : 'completed',
        conclusion: name === 'Publish verified SDK tarball' ? sendConclusion : 'success',
      })),
    }));
    const now = () => before + 15_000;
    const transport = {
      getJson: async (url) => ({
        ...attempt,
        ...(wrongAttempt && url === path && { run_attempt: 2 }),
      }),
      getPage: async (url) => {
        if (url.includes('/jobs?')) {
          const page = Number(new URL(url).searchParams.get('page'));
          const size = Number(new URL(url).searchParams.get('per_page'));
          const next = new URL(url);
          next.searchParams.set('page', String(page + 1));
          return {
            data: {
              total_count: jobs.length,
              jobs: jobs.slice((page - 1) * size, page * size),
            },
            link: page * size < jobs.length ? `<${next}>; rel="next"` : null,
          };
        }
        if (retained) assert.fail('Kept receipt must survive Action archive expiration');
        return {
          data: {
            total_count: 1,
            artifacts: [
              {
                id: 33,
                name: 'sdk-continuous-artifact-21-1',
                expired,
                expires_at: iso(86400),
                created_at: iso(7),
                size_in_bytes: zip.length,
                digest: `sha256:${archiveSha}`,
                workflow_run: {
                  id: 21,
                  head_sha: producerSha,
                  head_branch: 'main',
                  repository_id: repositoryId,
                  head_repository_id: repositoryId,
                },
              },
            ],
          },
          link: null,
        };
      },
      getBytes: async () => (wrongArchive ? Buffer.alloc(zip.length) : zip),
    };
    if (priorSend)
      return readCompletedContinuousPublish({ row: attempt, transport, source, retained, now });
    return readContinuousArtifact({
      prepared,
      expected: { id: 33, zip: archiveSha, receipt: hash, lock: subject.lockSha256, bun: '1.4.4' },
      publishing,
      now,
      transport,
    });
  }
  const unavailable = join(f.root, 'unavailable-audit');
  assert.throws(
    () =>
      saveContinuousArtifact({
        source: f.root,
        prepared,
        inputDirectory: f.root,
        outputDirectory: unavailable,
        captureAudit() {
          throw new Error('SDK production audit unavailable');
        },
      }),
    /SDK production audit unavailable/,
  );
  assert.equal(existsSync(unavailable), false);
  const evidence = await read();
  assert.equal(evidence.action, 'verified');
  assert.equal(evidence.evidence.version, '0.1.3');
  assert.equal((await read({ publisherState: 'queued' })).action, 'verified');
  await assert.rejects(read({ publisherState: 'in_progress' }), /Required SDK validation/);
  await assert.rejects(read({ wrongName: 'verify' }), /mixes jobs or attempts/);
  await assert.rejects(read({ wrongName: 'unexpected' }), /unreviewed job/);
  const finish = await finalizeContinuousPlan({
    ...fixturePlan,
    prepared,
    readHandoff: () => evidence,
  });
  assert.equal(finish.action, 'eligible-for-review');
  const readyToSend = await read({ publishing: true });
  assert.equal(readyToSend.action, 'verified');
  assert.equal(digest(readyToSend.bytes), evidence.evidence.tarballSha256);
  assert.equal(evidence.bytes, undefined);
  await assert.rejects(
    read({ publishing: true, readbackStatus: 'failure' }),
    /successful readback/,
  );
  await assert.rejects(
    read({ publishing: true, lateSendStep: true }),
    /did not follow successful readback/,
  );
  await assert.rejects(
    read({ publishing: true, wrongAttempt: true }),
    /Wrong active SDK CI attempt/,
  );
  let sends = 0;
  let afterSendReads = 0;
  let submitted;
  const warnings = [];
  const unchangedPackument = fixturePlan.readRegistry;
  const publicationPorts = {
    ...fixturePlan,
    prepared,
    warn: (text) => warnings.push(text),
    readHandoff: () => readyToSend,
    publish: (payload) => {
      sends++;
      submitted = payload;
      throw new Error('Connection cut after npm accepted the package');
    },
    readRegistry: async (name, version) => {
      if (!sends || ++afterSendReads === 1) return unchangedPackument(name, version);
      return {
        ...registry,
        versions: [...versions, '0.1.3'],
        distTags: { ...registry.distTags, latest: '0.1.3' },
        package: { version: '0.1.3', integrity: readyToSend.evidence.integrity },
      };
    },
    observation: { budgetMs: 1000, delayMs: 1 },
  };
  assert.equal((await publishContinuousRelease(publicationPorts)).action, 'published-and-verified');
  assert.equal(sends, 1);
  // The failed submission is reported, not silently dropped.
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /Connection cut after npm accepted the package/);
  assert.equal(afterSendReads, 2);
  assert.deepEqual(submitted, {
    name: packageName,
    version: '0.1.3',
    tag: 'latest',
    bytes: readyToSend.bytes,
  });
  let blockedSends = 0;
  for (const [ports, reason] of [
    [
      { readHandoff: () => ({ ...readyToSend, bytes: Buffer.from('different bytes') }) },
      'sdk-send-bytes-unverified',
    ],
    [
      { readHandoff: () => read({ publishing: true, report: ws }) },
      'production-advisory-high-or-critical',
    ],
    [{ readRef: () => sha }, 'stale-release-ref'],
  ]) {
    const blocked = await publishContinuousRelease({
      ...publicationPorts,
      readRegistry: unchangedPackument,
      publish: () => {
        blockedSends++;
      },
      ...ports,
    });
    assert.equal(blocked.reason, reason);
  }
  assert.equal(blockedSends, 0);
  sends = 0;
  const ambiguous = await publishContinuousRelease({
    ...publicationPorts,
    readRegistry: unchangedPackument,
    observation: { budgetMs: 8, delayMs: 1 },
  });
  assert.deepEqual(ambiguous, { action: 'manual-review', reason: 'publish-result-unconfirmed' });
  assert.equal(sends, 1);
  const high = await read({ report: ws });
  assert.deepEqual(high, { action: 'hold', reason: 'production-advisory-high-or-critical' });
  await assert.rejects(
    read({ changedSubject: { scope: 'all' } }),
    /wrong production dependency audit/,
  );
  await assert.rejects(
    read({ changedSubject: { lockSha256: '0'.repeat(64) } }),
    /wrong production dependency audit/,
  );
  await assert.rejects(
    read({ changedSubject: { targets: undefined } }),
    /wrong production dependency audit/,
  );
  for (const bad of [
    { ...subject.targets, audited: 'ws' },
    { ...subject.targets, audited: [] },
    { ...subject.targets, audited: [1] },
    { ...subject.targets, bundled: undefined },
    { ...subject.targets, bundled: [] },
    { ...subject.targets, dependencies: 'ws' },
    { ...subject.targets, peerDependencies: undefined },
    { ...subject.targets, bundled: ['ws', 'other'] },
    { ...subject.targets, dependencies: ['other'] },
    { ...subject.targets, peerDependencies: ['other'] },
  ]) {
    await assert.rejects(
      read({ changedSubject: { targets: bad } }),
      /wrong production dependency audit/,
    );
  }
  await assert.rejects(read({ checkedAt: before - 86400001 }), /wrong production dependency audit/);
  await assert.rejects(read({ wrongAttempt: true }), /Wrong active SDK CI attempt/);
  const previous = await read({ priorSend: true });
  assert.equal(previous.send, 'attempted');
  assert.equal(previous.receipt.integrity, evidence.evidence.integrity);
  assert.equal(previous.receipt.sha, producerSha);
  assert.deepEqual(
    await read({ priorSend: true, expired: true, retained: previous.receipt }),
    previous,
  );
  await assert.rejects(
    read({ priorSend: true, expired: true, retained: { ...previous.receipt, sha } }),
    /belongs to another send/,
  );
  await assert.rejects(
    read({ priorSend: true, retained: previous.receipt, sendConclusion: 'skipped' }),
    /no longer in Actions/,
  );
  const initialHistory = await fixturePlan.readHistory();
  const rows = [
    initialHistory.runs[0],
    { ...initialHistory.runs[1], status: 'completed', ...previous },
  ];
  const history = { ...initialHistory, runs: rows };
  const published = {
    versions: [...versions, previous.receipt.version],
    distTags: { latest: previous.receipt.version, next: null },
  };
  const readRegistry = (_name, version) => ({
    ...published,
    package:
      version === previous.receipt.version
        ? { version, integrity: previous.receipt.integrity }
        : version === baseline.version
          ? observed.package
          : null,
  });
  const checkpointPorts = {
    checkpoint: fixturePlan.checkpoint,
    readHistory: () => history,
    readRegistry,
  };
  const rotated = await prepareHostedReleaseCheckpoint(checkpointPorts);
  assert.equal(rotated.action, 'checkpoint-candidate');
  assert.equal(rotated.checkpoint.runId, 21);
  assert.deepEqual(rotated.checkpoint.confirmed, [previous.receipt]);
  // A newer pull request run is only counted: the next anchor stays the reviewed run, and an
  // excluded run never carries evidence of a send.
  const excluded = {
    runId: 22,
    number: 4,
    attempt: 2,
    createdAt: rows[1].createdAt + 1,
    status: 'in_progress',
    release: false,
    send: 'not-started',
  };
  const withPull = { ...history, newestNumber: 4, runs: [...rows, excluded] };
  const pulled = await prepareHostedReleaseCheckpoint({
    ...checkpointPorts,
    readHistory: () => withPull,
  });
  assert.equal(pulled.action, 'checkpoint-candidate');
  assert.equal(pulled.checkpoint.runId, 21);
  assert.equal(pulled.checkpoint.number, 3);
  const hidden = { ...withPull, runs: [...rows, { ...excluded, send: 'attempted' }] };
  assert.deepEqual(
    await prepareHostedReleaseCheckpoint({ ...checkpointPorts, readHistory: () => hidden }),
    { action: 'manual-review', reason: 'history-unavailable-or-incomplete' },
  );
  const reviewedTag = 'refs/tags/v0.2.0';
  const proofOfTag = {
    ...previous.receipt,
    ref: reviewedTag,
    kind: 'tag',
    tagRef: reviewedTag,
    version: '0.2.0',
  };
  const tagHistory = {
    ...history,
    tags: { [reviewedTag]: producerSha },
    runs: [
      rows[0],
      {
        ...rows[1],
        receipt: proofOfTag,
        intent: { kind: 'tag', ref: reviewedTag, sha: producerSha },
      },
    ],
  };
  const readTagRegistry = (_name, version) => ({
    versions: [...versions, proofOfTag.version],
    distTags: { latest: proofOfTag.version, next: null },
    package:
      version === proofOfTag.version
        ? { version, integrity: proofOfTag.integrity }
        : observed.package,
  });
  const tagged = await prepareHostedReleaseCheckpoint({
    ...checkpointPorts,
    readHistory: () => tagHistory,
    readRegistry: readTagRegistry,
  });
  assert.equal(tagged.action, 'checkpoint-candidate');
  assert.equal(tagged.checkpoint.confirmed[0].tagRef, reviewedTag);
  const moved = await prepareHostedReleaseCheckpoint({
    ...checkpointPorts,
    readHistory: () => ({ ...tagHistory, tags: { [reviewedTag]: sha } }),
    readRegistry: readTagRegistry,
  });
  assert.equal(moved.reason, 'unreconciled-semver-tags');
  assert.equal(
    (
      await prepareHostedReleaseCheckpoint({
        ...checkpointPorts,
        readHistory: () => ({ ...history, runs: [rows[0], { ...rows[1], receipt: null }] }),
      })
    ).reason,
    'unconfirmed-prior-send',
  );
  assert.equal(
    (
      await prepareHostedReleaseCheckpoint({
        ...checkpointPorts,
        readHistory: () => ({ ...history, runs: rows.slice(0, 1) }),
      })
    ).reason,
    'history-unavailable-or-incomplete',
  );
  assert.equal(
    (
      await prepareHostedReleaseCheckpoint({
        ...checkpointPorts,
        readHistory: () => ({
          ...history,
          runs: [rows[0], { ...rows[1], status: 'queued', send: 'not-started' }],
        }),
      })
    ).reason,
    'concurrent-release-run',
  );
  assert.equal(
    (
      await prepareHostedReleaseCheckpoint({
        ...checkpointPorts,
        readRegistry: fixturePlan.readRegistry,
      })
    ).reason,
    'unconfirmed-prior-send',
  );
  const nextFixture = planFixture();
  const nextHistory = await nextFixture.readHistory();
  const retained = await read({ priorSend: true, expired: true, retained: previous.receipt });
  const nextCandidate = {
    ...nextFixture,
    run: { ...nextFixture.run, runId: 23, number: 4 },
    checkpoint: rotated.checkpoint,
    readHistory: () => ({
      ...nextHistory,
      retainedFrom: rotated.checkpoint.createdAt,
      newestNumber: 4,
      runs: [
        { ...rows[1], ...retained },
        { ...nextHistory.runs[1], runId: 23, number: 4 },
      ],
    }),
    readRegistry,
  };
  assert.equal((await createContinuousPlan(nextCandidate)).plan.version, '0.1.4');
  assert.equal(
    (
      await createContinuousPlan({
        ...nextCandidate,
        run: { ...nextCandidate.run, sha: producerSha },
        fingerprint: previous.receipt.fingerprint,
        readRef: () => producerSha,
        readHistory: async () => {
          const result = structuredClone(await nextCandidate.readHistory());
          result.runs[1].intent.sha = producerSha;
          return result;
        },
      })
    ).reason,
    'already-released',
  );
  assert.deepEqual(await read({ priorSend: true, sendConclusion: 'skipped' }), {
    send: 'not-started',
  });
  await assert.rejects(read({ priorSend: true, wrongArchive: true }), /ZIP does not match CI/);
  await assert.rejects(read({ priorSend: true, expired: true }), /artifact or upload window/);
  await assert.rejects(read({ priorSend: true, wrongAttempt: true }), /attempt changed/);
});

test('continuous channels require independent flags on the exact supported refs', () => {
  const settings = [undefined, '', 'false', 'true'];
  for (const global of settings) {
    for (const main of settings) {
      for (const tag of settings) {
        const env = {
          SDK_CONTINUOUS_PUBLISH_ENABLED: global,
          SDK_CONTINUOUS_PUBLISH_MAIN_ENABLED: main,
          SDK_CONTINUOUS_PUBLISH_TAG_ENABLED: tag,
        };
        for (const [ref, expected] of [
          ['refs/heads/develop', 'next'],
          ['refs/heads/main', main === 'true' ? 'latest' : null],
          ['refs/tags/v0.2.0', tag === 'true' ? 'latest' : null],
          ['refs/heads/release', null],
          ['refs/pull/1/merge', null],
          ['refs/tags/v0.2.0-next.1', null],
        ]) {
          assert.equal(
            continuousPublishChannel({ ...env, GITHUB_REF: ref }),
            global === 'true' ? expected : null,
          );
        }
      }
    }
  }
});

test('continuous Environment preflight requires a matching typed, complete allowlist', async () => {
  const transport = (entries, link = null) => ({
    async getPage(url) {
      assert.ok(url.includes('/environments/sdk-continuous-publish/deployment-branch-policies?'));
      return {
        data: {
          total_count: entries.length,
          branch_policies: entries.map((rule, index) => ({ ...rule, id: index + 1 })),
        },
        link,
      };
    },
  });
  const main = { type: 'branch', name: 'main' };
  const develop = { type: 'branch', name: 'develop' };
  const tag = { type: 'tag', name: 'v0.2.0' };
  assert.equal(await continuousEnvironmentAllowsRef(transport([main]), 'refs/heads/main'), true);
  assert.equal(
    await continuousEnvironmentAllowsRef(transport([main]), 'refs/heads/develop'),
    false,
  );
  assert.equal(
    await continuousEnvironmentAllowsRef(transport([main, develop]), 'refs/heads/develop'),
    true,
  );
  assert.equal(
    await continuousEnvironmentAllowsRef(transport([main, develop]), 'refs/tags/v0.2.0'),
    false,
  );
  assert.equal(await continuousEnvironmentAllowsRef(transport([tag]), 'refs/tags/v0.2.0'), true);
  assert.equal(
    await continuousEnvironmentAllowsRef(transport([{ ...tag, name: 'v*' }]), 'refs/tags/v0.2.0'),
    true,
  );
  assert.equal(
    await continuousEnvironmentAllowsRef(
      transport([{ ...tag, type: 'branch' }]),
      'refs/tags/v0.2.0',
    ),
    false,
  );
  assert.equal(await continuousEnvironmentAllowsRef(transport([]), 'refs/heads/develop'), false);
  assert.equal(
    await continuousEnvironmentAllowsRef(transport([develop], 'invalid'), 'refs/heads/develop'),
    false,
  );
  assert.equal(
    await continuousEnvironmentAllowsRef(
      {
        getPage: async () => {
          throw new Error('unavailable');
        },
      },
      'refs/heads/develop',
    ),
    false,
  );
});

const provenanceNames = [
  'GITHUB_SERVER_URL',
  'GITHUB_REPOSITORY',
  'GITHUB_REPOSITORY_ID',
  'GITHUB_REPOSITORY_OWNER_ID',
  'GITHUB_WORKFLOW_REF',
  'GITHUB_EVENT_NAME',
  'GITHUB_REF',
  'GITHUB_SHA',
  'GITHUB_RUN_ID',
  'GITHUB_RUN_ATTEMPT',
  'RUNNER_ENVIRONMENT',
];

function continuousPublishFixture(overrides = {}) {
  return {
    GITHUB_SERVER_URL: 'https://github.com',
    GITHUB_REPOSITORY: 'NonEntropyJapan/vericerts-wallet-sdk-ts',
    GITHUB_REPOSITORY_ID: '1001',
    GITHUB_REPOSITORY_OWNER_ID: '2002',
    GITHUB_WORKFLOW_REF:
      'NonEntropyJapan/vericerts-wallet-sdk-ts/.github/workflows/x.yml@refs/heads/develop',
    GITHUB_EVENT_NAME: 'push',
    GITHUB_REF: 'refs/heads/develop',
    GITHUB_SHA: 'b'.repeat(40),
    GITHUB_RUN_ID: '3003',
    GITHUB_RUN_ATTEMPT: '1',
    RUNNER_ENVIRONMENT: 'github-hosted',
    SDK_CONTINUOUS_PUBLISH_ENABLED: 'true',
    GITHUB_ACTIONS: 'true',
    GITHUB_JOB: 'continuous-publish',
    ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc.invalid/?audience=secret-audience',
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'fixture-oidc-secret-value',
    GITHUB_TOKEN: 'fixture-github-token',
    PATH: process.env.PATH,
    ...overrides,
  };
}

const versionProbe = (_command, args) => {
  assert.equal(args[0], '--version');
  return '11.12.1\n';
};

// What `spawnSync` returns for `npm publish`.
function npmAnswer(overrides = {}) {
  return { status: 0, signal: null, stdout: '', stderr: '', ...overrides };
}

test('the continuous npm publish receives the provenance context and nothing else from the job', () => {
  const env = continuousPublishFixture();
  let published;
  const submit = continuousNpmPublisher(env, versionProbe, {
    warn: () => {},
    spawn: (_command, _args, options) => {
      published = options.env;
      return npmAnswer();
    },
  });
  submit({ name: packageName, version: '0.1.3-next.1', tag: 'next', bytes: Buffer.from('x') });
  for (const name of provenanceNames) assert.equal(published[name], env[name], name);
  assert.equal(published.GITHUB_TOKEN, undefined);
  assert.equal(published.GITHUB_JOB, undefined);

  // Unset values are not passed as empty strings.
  const sparse = continuousPublishFixture({ GITHUB_SERVER_URL: undefined, GITHUB_RUN_ID: '' });
  let sparseEnv;
  continuousNpmPublisher(sparse, versionProbe, {
    warn: () => {},
    spawn: (_command, _args, options) => {
      sparseEnv = options.env;
      return npmAnswer();
    },
  })({ name: packageName, version: '0.1.3-next.1', tag: 'next', bytes: Buffer.from('x') });
  assert.equal('GITHUB_SERVER_URL' in sparseEnv, false);
  assert.equal('GITHUB_RUN_ID' in sparseEnv, false);
});

test('a failed continuous npm publish reports the exit code and stderr without any credential', () => {
  const env = continuousPublishFixture();
  const oidc = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  const jwt = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl';
  const stderr = [
    'npm error code E422',
    `npm error Provenance: ${env.ACTIONS_ID_TOKEN_REQUEST_URL} failed with ${oidc}`,
    `npm error Authorization: Bearer ${jwt}`,
    `npm error ACTIONS_ID_TOKEN_REQUEST_TOKEN=${oidc}`,
    '::add-mask::injected',
  ].join('\n');
  const submit = continuousNpmPublisher(env, versionProbe, {
    warn: () => {},
    spawn: () => npmAnswer({ status: 1, stderr }),
  });
  let message;
  try {
    submit({ name: packageName, version: '0.1.3-next.1', tag: 'next', bytes: Buffer.from('x') });
  } catch (error) {
    message = error.message;
  }
  assert.match(message, /^npm did not confirm the SDK upload \(exit code 1\)/);
  assert.match(message, /npm error code E422/);
  for (const secret of [oidc, jwt, 'secret-audience', 'Bearer eyJ'])
    assert.equal(message.includes(secret), false, secret);
  assert.equal(message.includes('Command failed'), false);
  assert.equal(/^::/m.test(message), false);

  const killed = continuousNpmPublisher(continuousPublishFixture(), versionProbe, {
    warn: () => {},
    spawn: () => npmAnswer({ status: null, signal: 'SIGTERM', error: { code: 'ETIMEDOUT' } }),
  });
  assert.throws(
    () =>
      killed({ name: packageName, version: '0.1.3-next.1', tag: 'next', bytes: Buffer.from('x') }),
    /\(signal SIGTERM\); npm wrote nothing to stderr/,
  );
});

test("every continuous npm publish logs npm's masked stdout and stderr once, even on exit 0", () => {
  const env = continuousPublishFixture();
  const oidc = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  const jwt = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl';
  const stdout = JSON.stringify({ id: `${packageName}@0.2.0`, note: `Bearer ${jwt}`, oidc });
  const stderr = `npm notice published\nnpm notice ${env.ACTIONS_ID_TOKEN_REQUEST_URL}\n::add-mask::injected`;
  let args;
  const warnings = [];
  const submit = continuousNpmPublisher(env, versionProbe, {
    warn: (text) => warnings.push(text),
    spawn: (_command, spawned) => {
      args = spawned;
      return npmAnswer({ stdout, stderr });
    },
  });
  submit({ name: packageName, version: '0.1.3-next.1', tag: 'next', bytes: Buffer.from('x') });

  assert.ok(args.includes('--json'));
  assert.equal(warnings.length, 1);
  const [text] = warnings;
  assert.match(text, /status 0, signal none, error none/);
  assert.match(text, /npm stdout:\n.*"id":"[^"]*@0\.2\.0"/);
  assert.match(text, /npm stderr:\n {4}npm notice published/);
  for (const secret of [oidc, jwt, 'secret-audience', 'Bearer eyJ'])
    assert.equal(text.includes(secret), false, secret);
  assert.equal(/^::/m.test(text), false);

  // The streams are bounded to their tail.
  const long = continuousNpmPublisher(continuousPublishFixture(), versionProbe, {
    warn: (output) => warnings.push(output),
    spawn: () => npmAnswer({ stdout: `${'a'.repeat(10_000)}END`, stderr: 'b'.repeat(10_000) }),
  });
  long({ name: packageName, version: '0.1.3-next.1', tag: 'next', bytes: Buffer.from('x') });
  assert.equal(warnings.length, 2);
  assert.ok(warnings[1].length < 9000);
  assert.match(warnings[1], /END$|END\n/);
});

test('a failed continuous npm publish logs both streams and its error carries stdout', () => {
  const env = continuousPublishFixture();
  const oidc = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  const warnings = [];
  const submit = continuousNpmPublisher(env, versionProbe, {
    warn: (text) => warnings.push(text),
    spawn: () =>
      npmAnswer({
        status: 1,
        stdout: `{"error":{"code":"E403","token":"${oidc}"}}`,
        stderr: 'npm error code E403',
      }),
  });
  let message;
  try {
    submit({ name: packageName, version: '0.1.3-next.1', tag: 'next', bytes: Buffer.from('x') });
  } catch (error) {
    message = error.message;
  }
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /status 1, signal none, error none/);
  assert.match(warnings[0], /npm stdout:\n.*E403/);
  assert.match(warnings[0], /npm stderr:\n {4}npm error code E403/);
  assert.match(message, /^npm did not confirm the SDK upload \(exit code 1\); npm stderr:/);
  assert.match(message, /npm error code E403/);
  assert.match(message, /npm stdout:\n {4}\{"error":\{"code":"E403"/);
  for (const text of [message, warnings[0]]) assert.equal(text.includes(oidc), false);

  // A spawn error is reported even when the exit status is 0.
  const errored = continuousNpmPublisher(continuousPublishFixture(), versionProbe, {
    warn: () => {},
    spawn: () => npmAnswer({ status: 0, error: { code: 'ENOBUFS' }, stdout: 'cut' }),
  });
  assert.throws(
    () =>
      errored({ name: packageName, version: '0.1.3-next.1', tag: 'next', bytes: Buffer.from('x') }),
    /npm did not confirm the SDK upload \(exit code 0\)/,
  );
});

test('the continuous OIDC adapter uses exact bytes, no write token and one npm subprocess', () => {
  const env = {
    GITHUB_REF: 'refs/heads/develop',
    SDK_CONTINUOUS_PUBLISH_ENABLED: 'true',
    GITHUB_ACTIONS: 'true',
    RUNNER_ENVIRONMENT: 'github-hosted',
    GITHUB_JOB: 'continuous-publish',
    GITHUB_RUN_ATTEMPT: '1',
    ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc.invalid/',
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'fixture-oidc',
    GH_TOKEN: 'fixture-read',
    NODE_AUTH_TOKEN: 'fixture-unrelated',
    PATH: process.env.PATH,
  };
  const blocked = () => assert.fail('Forbidden environment opened npm');
  for (const alteration of [
    { SDK_CONTINUOUS_PUBLISH_ENABLED: 'false' },
    { SDK_CONTINUOUS_PUBLISH_ENABLED: undefined },
    { GITHUB_REF: 'refs/heads/main', SDK_CONTINUOUS_PUBLISH_MAIN_ENABLED: 'false' },
    { GITHUB_REF: 'refs/heads/main' },
    { GITHUB_REF: 'refs/tags/v0.2.0', SDK_CONTINUOUS_PUBLISH_TAG_ENABLED: 'false' },
    { GITHUB_REF: 'refs/tags/v0.2.0' },
    { RUNNER_ENVIRONMENT: 'self-hosted' },
    { GITHUB_JOB: 'verify' },
    { GITHUB_RUN_ATTEMPT: '2' },
    { ACTIONS_ID_TOKEN_REQUEST_TOKEN: '' },
  ]) {
    assert.throws(
      () => continuousNpmPublisher({ ...env, ...alteration }, blocked),
      /approved first-attempt OIDC job/,
    );
  }
  const bytes = Buffer.from('mock exact tgz');
  for (const [ref, flag, tag, version] of [
    ['refs/heads/main', 'SDK_CONTINUOUS_PUBLISH_MAIN_ENABLED', 'latest', '0.1.3'],
    ['refs/tags/v0.2.0', 'SDK_CONTINUOUS_PUBLISH_TAG_ENABLED', 'latest', '0.2.0'],
    ['refs/heads/develop', null, 'next', '0.1.3-next.1'],
  ]) {
    let sends = 0;
    const processEnv = { ...env, GITHUB_REF: ref, ...(flag && { [flag]: 'true' }) };
    const probe = (command, args, options) => {
      assert.equal(command, 'npm');
      assert.equal(options.env.GH_TOKEN, undefined);
      assert.equal(options.env.NODE_AUTH_TOKEN, undefined);
      assert.deepEqual(args, ['--version']);
      assert.equal(options.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN, undefined);
      assert.deepEqual(options.stdio, ['ignore', 'pipe', 'ignore']);
      return '11.12.1\n';
    };
    const submit = continuousNpmPublisher(processEnv, probe, {
      warn: () => {},
      spawn: (command, args, options) => {
        assert.equal(command, 'npm');
        assert.equal(options.env.GH_TOKEN, undefined);
        assert.equal(options.env.NODE_AUTH_TOKEN, undefined);
        sends++;
        assert.equal(args[0], 'publish');
        assert.deepEqual(readFileSync(args[1]), bytes);
        assert.deepEqual(args.slice(2, 4), ['--tag', tag]);
        assert.ok(args.includes('--json'));
        assert.ok(args.includes('--fetch-retries=0'));
        assert.ok(args.includes('--ignore-scripts'));
        assert.equal(options.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN, 'fixture-oidc');
        assert.deepEqual(options.stdio, ['ignore', 'pipe', 'pipe']);
        return npmAnswer({ status: null, error: { code: 'ECONNRESET' } });
      },
    });
    delete processEnv.ACTIONS_ID_TOKEN_REQUEST_URL;
    delete processEnv.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
    const payload = { name: packageName, version, tag, bytes };
    assert.throws(
      () => submit({ ...payload, tag: tag === 'next' ? 'latest' : 'next' }),
      /Unexpected or repeated continuous SDK submission/,
    );
    assert.equal(sends, 0);
    assert.throws(() => submit(payload), /npm did not confirm/);
    assert.throws(() => submit(payload), /repeated continuous SDK submission/);
    assert.equal(sends, 1);
  }
});
