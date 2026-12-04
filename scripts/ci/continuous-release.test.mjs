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
  readContinuousArtifact,
  saveContinuousArtifact,
} from './continuous-artifact.mjs';
import {
  actionsApi,
  approvedPolicyDigest,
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
const repo = { full_name: repository, id: repositoryId, private: true, default_branch: 'main' };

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
  const root = mkdtempSync(join(tmpdir(), 'sdk-continuous-source-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  execute('git', ['init', '-q', '--initial-branch=main'], root);
  writeFileSync(
    join(root, 'package.json'),
    JSON.stringify({ name: packageName, version: '0.1.1' }),
  );
  mkdirSync(join(root, 'src'));
  mkdirSync(join(root, 'schemas'));
  writeFileSync(join(root, 'src/index.ts'), "export const SDK_VERSION = '0.1.1' as const;\n");
  writeFileSync(
    join(root, 'schemas/conformance-vectors.json'),
    JSON.stringify({ generatedFrom: `${packageName}@0.1.1` }),
  );
  const newest = snapshot(root, 'Continuous source');
  const desired = planFixture({ target: newest });
  const event = {
    repository: repo,
    ref: desired.run.ref,
    after: newest,
    forced: false,
    deleted: false,
  };
  const env = {
    GITHUB_SHA: newest,
    GITHUB_REF: desired.run.ref,
    GITHUB_EVENT_NAME: 'push',
    GITHUB_REPOSITORY: repository,
    GITHUB_WORKFLOW_SHA: newest,
    GITHUB_WORKFLOW_REF: `${repository}/${workflow}@${desired.run.ref}`,
    GITHUB_REF_PROTECTED: 'true',
    GITHUB_RUN_ID: '21',
    GITHUB_RUN_NUMBER: '3',
    GITHUB_RUN_ATTEMPT: '1',
  };
  assert.deepEqual(requireContinuousRun({ env, event, source: root }), desired.run);
  for (const changes of [
    { GITHUB_EVENT_NAME: 'pull_request' },
    { GITHUB_RUN_ATTEMPT: '2' },
    { GITHUB_REF_PROTECTED: 'false' },
    { GITHUB_REF: 'refs/heads/sdk-release-linux-rehearsal' },
    { SDK_FIRST_RELEASE_APPROVED_SHA: newest },
  ])
    assert.throws(
      () => requireContinuousRun({ env: { ...env, ...changes }, event, source: root }),
      /Expected the exact protected SDK push/,
    );
  const prepared = await createContinuousPlan(desired);
  const eventDir = mkdtempSync(join(tmpdir(), 'sdk-continuous-event-'));
  t.after(() => rmSync(eventDir, { recursive: true, force: true }));
  const eventPath = join(eventDir, 'event.json');
  writeFileSync(eventPath, JSON.stringify(event));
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
  const unprojected = prepareWorkspace({
    source: root,
    env: {
      ...env,
      GITHUB_EVENT_PATH: eventPath,
      SDK_CONTINUOUS_PLAN: '',
      SDK_CONTINUOUS_PLAN_SHA256: '',
    },
  });
  t.after(() => rmSync(join(unprojected.workspace, '..'), { recursive: true, force: true }));
  assert.equal(unprojected.releasePlan, undefined);
  assert.equal(
    JSON.parse(readFileSync(join(unprojected.workspace, 'package.json'))).version,
    '0.1.1',
  );

  const plan = JSON.stringify(prepared);
  const result = prepareWorkspace({
    source: root,
    env: {
      ...env,
      GITHUB_EVENT_PATH: eventPath,
      SDK_CONTINUOUS_PLAN: plan,
      SDK_CONTINUOUS_PLAN_SHA256: digest(plan),
    },
  });
  t.after(() => rmSync(join(result.workspace, '..'), { recursive: true, force: true }));
  assert.equal(JSON.parse(readFileSync(join(result.workspace, 'package.json'))).version, '0.1.3');
  assert.equal(JSON.parse(readFileSync(join(root, 'package.json'))).version, '0.1.1');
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
  const fixturePlan = planFixture();
  const prepared = await createContinuousPlan(fixturePlan);
  const subject = {
    sha,
    scope: 'production',
    platform: 'linux',
    arch: 'x64',
    toolchain: { bun: '1.4.4' },
    lockSha256: 'e95d6fca807427380e050081a9b5ca9d7919b30662b4515b8f976954e473aff6',
    dependencyGraphSha256: 'c'.repeat(64),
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
      head_sha: sha,
      head_branch: 'main',
      event: 'push',
      status: 'in_progress',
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
      'SDK (validated candidate)',
      'Produce continuous SDK evidence',
      'Verify continuous SDK evidence',
    ];
    const jobs = names.map((name, i) => ({
      id: i + 1,
      name,
      run_id: 21,
      head_sha: sha,
      status: 'completed',
      conclusion: 'success',
      steps: (name === 'SDK (validated candidate)'
        ? [['Require successful jobs and evidence for one SDK tarball', 1, 2]]
        : name === 'Produce continuous SDK evidence'
          ? [
              ['Write continuous SDK receipt', 3, 5],
              ['Save continuous SDK artifact', 6, 9],
            ]
          : []
      ).map(([name, start, end]) => ({
        name,
        started_at: iso(start),
        completed_at: iso(end),
        status: 'completed',
        conclusion: 'success',
      })),
    }));
    return readContinuousArtifact({
      prepared,
      expected: { id: 33, zip: archiveSha, receipt: hash, lock: subject.lockSha256, bun: '1.4.4' },
      now: () => before + 15_000,
      transport: {
        getJson: async (url) => ({
          ...attempt,
          ...(wrongAttempt && url === path && { run_attempt: 2 }),
        }),
        getPage: async (url) => {
          if (url.includes('/jobs?')) {
            const page = Number(new URL(url).searchParams.get('page'));
            const next = new URL(url);
            next.searchParams.set('page', '2');
            return {
              data: {
                total_count: jobs.length,
                jobs: page === 1 ? jobs.slice(0, 5) : jobs.slice(5),
              },
              link: page === 1 ? `<${next}>; rel="next"` : null,
            };
          }
          return {
            data: {
              total_count: 1,
              artifacts: [
                {
                  id: 33,
                  name: 'sdk-continuous-artifact-21-1',
                  expired: false,
                  expires_at: iso(86400),
                  created_at: iso(7),
                  size_in_bytes: zip.length,
                  digest: `sha256:${archiveSha}`,
                  workflow_run: {
                    id: 21,
                    head_sha: sha,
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
        getBytes: async () => zip,
      },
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
  const finish = await finalizeContinuousPlan({
    ...fixturePlan,
    prepared,
    readHandoff: () => evidence,
  });
  assert.equal(finish.action, 'eligible-for-review');
  const high = await read({ report: ws });
  assert.equal(high.action, 'hold');
  assert.equal(high.exception.action, 'exception-candidate-for-review');
  assert.equal(
    (await read({ report: { ...ws, other: [{ severity: 'high' }] } })).exception,
    undefined,
  );
  await assert.rejects(
    read({ changedSubject: { scope: 'all' } }),
    /wrong production dependency audit/,
  );
  await assert.rejects(
    read({ changedSubject: { lockSha256: '0'.repeat(64) } }),
    /wrong production dependency audit/,
  );
  await assert.rejects(read({ checkedAt: before - 86400001 }), /wrong production dependency audit/);
  await assert.rejects(read({ wrongAttempt: true }), /Wrong active SDK CI attempt/);
});
