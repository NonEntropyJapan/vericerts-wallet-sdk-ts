import assert from 'node:assert/strict';
import test from 'node:test';
import { digest } from '../packed-consumer/archive.mjs';
import { packageName } from '../release-plan.mjs';
import { firstReleaseBaseline } from './first-release-plan.mjs';
import {
  rehearseHostedRelease,
  waitForHostedReleaseObservation,
} from './hosted-release-rehearsal.mjs';
import { describeNextWsException } from './next-ws-exception.mjs';
import { hostedReleaseBootstrap as bootstrap } from './release-bootstrap.mjs';

const sha = 'a'.repeat(40);
const policyDigest = 'b'.repeat(64);
const group = 'sdk-publish-vericerts-wallet';
const integrity = `sha512-${'A'.repeat(86)}==`;
const mainIntent = { kind: 'main', ref: 'refs/heads/main', sha };
const plan = { action: 'plan', packageName, channel: 'latest', version: '0.1.3', sha };
const emptyRegistry = {
  versions: ['0.1.2'],
  distTags: { latest: '0.1.2', next: null },
  package: null,
};
const publishedRegistry = {
  versions: ['0.1.2', '0.1.3'],
  distTags: { latest: '0.1.3', next: null },
  package: { version: '0.1.3', integrity },
};

function row(number, properties = {}) {
  return {
    number,
    runId: 100 + number,
    createdAt: 1000 + number,
    policyDigest,
    attempt: 1,
    checked: true,
    status: 'completed',
    send: 'not-started',
    ...properties,
  };
}

function fixture({ number = 2, runs, tags = {}, intent, candidate = plan } = {}) {
  const selectedIntent = intent ?? mainIntent;
  const own = row(number, { status: 'in_progress', intent: selectedIntent });
  const history = {
    complete: true,
    retainedFrom: 1000,
    newestNumber: Math.max(number, ...(runs ?? []).map((run) => run.number)),
    tagsComplete: true,
    tags,
    runs: runs?.map((run) =>
      run.number === number ? { intent: selectedIntent, ...run } : run,
    ) ?? [row(1), own],
  };
  return {
    history,
    ports: {
      plan: candidate,
      intent: selectedIntent,
      current: { number, runId: own.runId, attempt: 1, group, cancelInProgress: false },
      checkpoint: {
        number: 1,
        runId: 101,
        createdAt: 1001,
        policyDigest,
        registry: emptyRegistry,
        baseline: bootstrap,
      },
      readHistory: () => history,
      readRegistry: (_name, version) => ({
        ...emptyRegistry,
        package:
          version === bootstrap.version
            ? {
                version,
                integrity: version === bootstrap.version ? bootstrap.integrity : integrity,
              }
            : null,
      }),
      readRef: () => sha,
      readHandoff: () => ({
        action: 'verified',
        evidence: { version: candidate.version, sha: candidate.sha, channel: candidate.channel },
      }),
    },
  };
}

test('only a verified initial checkpoint and one active package run can yield a review candidate', async () => {
  const f = fixture();
  assert.equal((await rehearseHostedRelease(f.ports)).action, 'eligible-for-review');
  const rejects = async (ports, reason) =>
    assert.deepEqual(await rehearseHostedRelease(ports), { action: 'manual-review', reason });
  await rejects({ ...f.ports, checkpoint: undefined }, 'history-unavailable-or-incomplete');
  for (const altered of [
    { integrity: firstReleaseBaseline.integrity },
    { sha: firstReleaseBaseline.sha },
    { tarballSha256: '0'.repeat(64) },
    { attempt: 1 },
    { artifactId: bootstrap.artifactId + 1 },
  ]) {
    const baseline = { ...bootstrap, ...altered };
    await rejects(
      {
        ...f.ports,
        checkpoint: { ...f.ports.checkpoint, baseline },
        readRegistry: (_name, version) => ({
          ...emptyRegistry,
          package: version === baseline.version ? { version, integrity: baseline.integrity } : null,
        }),
      },
      'bootstrap-baseline-unverified',
    );
  }
  await rejects(
    {
      ...f.ports,
      checkpoint: {
        ...f.ports.checkpoint,
        baseline: { ...bootstrap, integrity: `sha512-${'B'.repeat(85)}A==` },
      },
    },
    'bootstrap-baseline-unverified',
  );
  await rejects(
    {
      ...f.ports,
      readHistory: () => ({
        ...f.history,
        runs: [
          row(1),
          row(2, { status: 'in_progress', intent: { ...mainIntent, sha: 'f'.repeat(40) } }),
        ],
      }),
    },
    'history-unavailable-or-incomplete',
  );

  await rejects(
    {
      ...f.ports,
      readHistory: () => {
        throw new Error('unavailable');
      },
    },
    'release-evidence-unavailable',
  );
  await rejects(
    { ...f.ports, current: { ...f.ports.current, attempt: 2 } },
    'unverified-package-serialization',
  );
  const conflict = fixture({
    runs: [row(1), row(2, { status: 'in_progress' }), row(3, { status: 'in_progress' })],
  });
  await rejects(conflict.ports, 'concurrent-release-run');
  for (const altered of [
    { complete: false },
    { retainedFrom: 1002 },
    { runs: [row(2, { status: 'in_progress' })] },
    { newestNumber: 3 },
    { runs: [row(1), row(2, { status: 'in_progress', checked: false })] },
    { runs: [row(1), row(2, { status: 'in_progress', policyDigest: 'c'.repeat(64) })] },
  ]) {
    await rejects(
      { ...f.ports, readHistory: () => ({ ...f.history, ...altered }) },
      'history-unavailable-or-incomplete',
    );
  }
  await rejects(
    { ...f.ports, plan: { ...plan, version: undefined } },
    'unverified-version-or-intent',
  );
});

test('a prior attempt remains blocked during registry delay and is reconciled only by exact proof', async () => {
  const receipt = { ...plan, runId: 102, attempt: 1, integrity };
  const f = fixture({
    number: 3,
    runs: [
      row(1),
      row(2, { send: 'attempted', receipt, intent: mainIntent }),
      row(3, { status: 'in_progress' }),
    ],
    candidate: { ...plan, version: '0.1.4' },
  });
  assert.deepEqual(await rehearseHostedRelease(f.ports), {
    action: 'manual-review',
    reason: 'unconfirmed-prior-send',
  });
  const readConfirmed = (_name, version) => ({
    ...publishedRegistry,
    package: publishedRegistry.versions.includes(version)
      ? { version, integrity: version === bootstrap.version ? bootstrap.integrity : integrity }
      : null,
  });
  assert.equal(
    (await rehearseHostedRelease({ ...f.ports, readRegistry: readConfirmed })).action,
    'eligible-for-review',
  );
  f.history.runs[1].receipt = null;
  assert.deepEqual(await rehearseHostedRelease({ ...f.ports, readRegistry: readConfirmed }), {
    action: 'manual-review',
    reason: 'unconfirmed-prior-send',
  });
  const untracked = fixture();
  assert.deepEqual(
    await rehearseHostedRelease({
      ...untracked.ports,
      readRegistry: readConfirmed,
    }),
    { action: 'manual-review', reason: 'unreconciled-registry-change' },
  );
});

test('a replaced pending tag stops a newer main run, and main rereads its actual head last', async () => {
  // GitHub single-pending fixture: the new main push replaces this pending tag.
  // The cancelled tag never reached the send step, but its ref still exists.
  const tag = 'refs/tags/v0.2.0';
  const tagSha = 'c'.repeat(40);
  const beforeReplacement = [row(1), row(2, { status: 'queued' })];
  const afterReplacement = [
    beforeReplacement[0],
    { ...beforeReplacement[1], status: 'completed' },
    row(3, { status: 'in_progress' }),
  ];
  const f = fixture({ number: 3, runs: afterReplacement, tags: { [tag]: tagSha } });
  assert.deepEqual(await rehearseHostedRelease(f.ports), {
    action: 'manual-review',
    reason: 'unreconciled-semver-tags',
  });
  const exact = fixture({
    tags: { [tag]: tagSha },
    intent: { kind: 'tag', ref: tag, sha: tagSha },
    candidate: { ...plan, sha: tagSha, version: '0.2.0' },
  });
  assert.equal(
    (await rehearseHostedRelease({ ...exact.ports, readRef: () => tagSha })).action,
    'eligible-for-review',
  );
  assert.deepEqual(await rehearseHostedRelease(exact.ports), {
    action: 'manual-review',
    reason: 'stale-release-ref',
  });
  const main = fixture();
  let head = sha;
  const moved = await rehearseHostedRelease({
    ...main.ports,
    readRef: () => head,
    async readHandoff() {
      head = tagSha;
      return main.ports.readHandoff();
    },
  });
  assert.deepEqual(moved, { action: 'manual-review', reason: 'stale-release-ref' });
  const changing = fixture();
  assert.deepEqual(
    await rehearseHostedRelease({
      ...changing.ports,
      async readHandoff() {
        changing.history.tags[tag] = tagSha;
        return changing.ports.readHandoff();
      },
    }),
    { action: 'manual-review', reason: 'release-history-changed' },
  );
});

test('confirmation polling is read-only, bounded, and accepts only matching registry evidence', async () => {
  const reservation = { ...plan, integrity };
  let reads = 0;
  assert.equal(
    (
      await waitForHostedReleaseObservation({
        reservation,
        budgetMs: 100,
        delayMs: 1,
        readRegistry: () => (++reads < 2 ? emptyRegistry : publishedRegistry),
      })
    ).action,
    'record-only',
  );
  assert.equal(reads, 2);
  assert.deepEqual(
    await waitForHostedReleaseObservation({
      reservation,
      budgetMs: 5,
      delayMs: 1,
      readRegistry: () => new Promise(() => {}),
    }),
    { action: 'manual-review', reason: 'publish-result-unconfirmed' },
  );
  assert.deepEqual(
    await waitForHostedReleaseObservation({
      reservation,
      budgetMs: 100,
      delayMs: 1,
      readRegistry: () => ({
        ...publishedRegistry,
        package: { version: '0.1.3', integrity: `sha512-${'B'.repeat(85)}A==` },
      }),
    }),
    { action: 'manual-review', reason: 'published-package-mismatch' },
  );
});

test('only one exact ws advisory on the approved next stable artifact can be recorded for review', () => {
  const subject = {
    sha,
    scope: 'production',
    dependencyGraphSha256: 'e'.repeat(64),
    lockSha256: 'e95d6fca807427380e050081a9b5ca9d7919b30662b4515b8f976954e473aff6',
  };
  const approval = {
    sha,
    version: '0.1.3',
    tarballSha256: 'e'.repeat(64),
    runId: 23,
    attempt: 1,
    artifactId: 91,
  };
  const ws = {
    severity: 'high',
    id: 1251030,
    url: 'https://github.com/advisories/GHSA-37g9-w4hg-h9qr',
    vulnerable_versions: '>=8.0.0 <8.23.0',
  };
  const audit = (entries) => {
    const report = JSON.stringify(entries);
    return {
      subject,
      status: 'completed',
      report,
      reportSha256: digest(report),
      runId: 23,
      attempt: 1,
      checkedAt: 123,
    };
  };
  const args = { plan, approval, subject, publishedLatest: '0.1.2', audit: audit({ ws: [ws] }) };
  const report = describeNextWsException(args);
  assert.equal(report.action, 'exception-candidate-for-review');
  assert.equal(report.tarballSha256, approval.tarballSha256);
  assert.equal(Object.hasOwn(report, 'bytes'), false);
  for (const patch of [
    { audit: audit({ ws: [{ ...ws, id: 1251031 }] }) },
    { audit: audit({ ws: [{ ...ws, severity: 'critical' }] }) },
    { audit: audit({ ws: [ws], other: [{ severity: 'high' }] }) },
    { subject: { ...subject, lockSha256: '0'.repeat(64) } },
    { plan: { ...plan, version: '0.1.4' } },
    { plan: { ...plan, channel: 'next' } },
    { approval: { ...approval, sha: '0'.repeat(40) } },
    { publishedLatest: '0.1.3' },
  ])
    assert.equal(describeNextWsException({ ...args, ...patch }).action, 'hold');
});
