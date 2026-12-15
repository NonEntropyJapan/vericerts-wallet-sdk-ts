import { setTimeout as pause } from 'node:timers/promises';
import { isDeepStrictEqual } from 'node:util';
import { packageName, releaseTagAtOrAfter } from '../release-plan.mjs';
import { validRevision } from './git-projection.mjs';
import { inspectReleaseRecovery } from './registry-observation.mjs';
import { hostedReleaseBootstrap } from './release-bootstrap.mjs';

const serialGroup = 'sdk-publish-vericerts-wallet';
const maximumCheckpointBytes = 48 * 1024;
const semverTag = /^refs\/tags\/v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const positive = (value) => Number.isSafeInteger(value) && value > 0;
const stop = (reason) => ({ action: 'manual-review', reason });

function registrySnapshot(observation) {
  const { versions, distTags } = observation ?? {};
  if (
    !Array.isArray(versions) ||
    new Set(versions).size !== versions.length ||
    !versions.every((version) => typeof version === 'string' && version !== '') ||
    !releaseTagAtOrAfter('latest', distTags?.latest, distTags?.latest) ||
    !versions.includes(distTags.latest) ||
    !Object.hasOwn(distTags, 'next') ||
    (distTags.next !== null &&
      (!releaseTagAtOrAfter('next', distTags.next, distTags.next) ||
        !versions.includes(distTags.next)))
  ) {
    return null;
  }
  return {
    versions: [...versions].sort(),
    distTags: { latest: distTags.latest, next: distTags.next },
  };
}

function planMatchesIntent(plan, intent) {
  if (
    plan?.action !== 'plan' ||
    plan.packageName !== packageName ||
    !validRevision(plan.sha) ||
    plan.sha !== intent?.sha ||
    !releaseTagAtOrAfter(plan.channel, plan.version, plan.version)
  )
    return false;
  if (intent.kind === 'tag') {
    return (
      plan.channel === 'latest' &&
      semverTag.test(intent.ref) &&
      intent.ref === `refs/tags/v${plan.version}`
    );
  }
  if (intent.kind === 'main') return intent.ref === 'refs/heads/main' && plan.channel === 'latest';
  return (
    intent.kind === 'develop' && intent.ref === 'refs/heads/develop' && plan.channel === 'next'
  );
}

// These compact records are emitted only after the same-attempt archive and
// the actual package in the registry have both been verified. Reviewers
// approve the exact checkpoint JSON in the existing repository variable.
export function checkpointPublications(checkpoint) {
  if (Buffer.byteLength(JSON.stringify(checkpoint ?? {})) > maximumCheckpointBytes) return null;
  const records = checkpoint?.confirmed ?? [];
  if (!Array.isArray(records) || records.length >= 1000) return null;
  const versions = new Set([hostedReleaseBootstrap.version]);
  const runs = new Set();
  const commitsByChannel = new Set();
  let previousNumber = 0;
  for (const record of records) {
    const { ref, kind, sha, number, runId, attempt, version } = record ?? {};
    const commit = [record?.channel, sha].join(':');
    if (
      !positive(number) ||
      number <= previousNumber ||
      number > checkpoint.number ||
      (number === checkpoint.number && runId !== checkpoint.runId) ||
      !positive(runId) ||
      runs.has(runId) ||
      attempt !== 1 ||
      versions.has(version) ||
      commitsByChannel.has(commit) ||
      !validRevision(sha) ||
      !positive(record.artifactId) ||
      ![record.fingerprint, record.tarballSha256, record.archiveSha256].every((hash) =>
        /^[a-f0-9]{64}$/.test(hash),
      ) ||
      !/^sha512-[A-Za-z0-9+/]{85}[AQgw]==$/.test(record.integrity) ||
      !planMatchesIntent({ ...record, action: 'plan' }, { ref, kind, sha }) ||
      record.tagRef !== (kind === 'tag' ? ref : undefined)
    )
      return null;
    previousNumber = number;
    versions.add(version);
    runs.add(runId);
    commitsByChannel.add(commit);
  }
  return records;
}

// The adapter must verify the canonical workflow and job/step evidence via
// GitHub, and account for pagination, deletion and the retention boundary.
// An artifact's own claim that it was not sent is never a workflow check.
function checkedHistory(history, checkpoint, current, intent, confirmed) {
  if (
    history?.complete !== true ||
    !positive(history.retainedFrom) ||
    !positive(history.newestNumber) ||
    !positive(checkpoint?.number) ||
    !positive(checkpoint.runId) ||
    !positive(checkpoint.createdAt) ||
    !/^[a-f0-9]{64}$/.test(checkpoint.policyDigest ?? '') ||
    checkpoint.createdAt < history.retainedFrom ||
    !Array.isArray(history.runs) ||
    history.runs.length === 0 ||
    history.runs.length >= 1000 ||
    history.runs.length !== history.newestNumber - checkpoint.number + 1
  )
    return null;
  const sorted = [...history.runs].sort((a, b) => a.number - b.number);
  const anchor = sorted[0];
  const recordedAnchor = confirmed.find((record) => record.number === checkpoint.number);
  if (
    anchor.runId !== checkpoint.runId ||
    anchor.createdAt !== checkpoint.createdAt ||
    anchor.status !== 'completed' ||
    (recordedAnchor
      ? anchor.send !== 'attempted' || !isDeepStrictEqual(anchor.receipt, recordedAnchor)
      : anchor.send !== 'not-started')
  )
    return null;
  const ids = new Set();
  for (const [index, run] of sorted.entries()) {
    // A run that cannot reach a publisher (pull request, fork) is only counted:
    // it has no policy or attempt to review, and it never blocks a release.
    const publishing = run.release !== false;
    if (
      run.number !== checkpoint.number + index ||
      !positive(run.runId) ||
      ids.has(run.runId) ||
      (publishing &&
        (run.policyDigest !== checkpoint.policyDigest ||
          run.checked !== true ||
          run.attempt !== 1)) ||
      (!publishing && run.send !== 'not-started') ||
      !positive(run.createdAt) ||
      run.createdAt < history.retainedFrom ||
      !['queued', 'completed', 'in_progress'].includes(run.status) ||
      !['not-started', 'attempted'].includes(run.send) ||
      (run.send === 'attempted' && run.status !== 'completed')
    )
      return null;
    ids.add(run.runId);
  }
  const publishing = sorted.filter((run) => run.release !== false);
  if (!current) return publishing;
  const own = sorted.find((run) => run.runId === current.runId);
  if (
    own?.number !== current.number ||
    own.attempt !== current.attempt ||
    own.status !== 'in_progress' ||
    own.send !== 'not-started' ||
    !isDeepStrictEqual(own.intent, intent)
  )
    return null;
  return publishing.filter((run) => run !== own);
}

export async function reconcileHostedReleaseHistory({
  history,
  current,
  intent,
  checkpoint,
  readRegistry,
  version = hostedReleaseBootstrap.version,
}) {
  const confirmed = checkpointPublications(checkpoint);
  const runs = confirmed && checkedHistory(history, checkpoint, current, intent, confirmed);
  const base = registrySnapshot(checkpoint?.registry);
  if (!runs || !base) return stop('history-unavailable-or-incomplete');
  if (
    base.distTags.latest !== hostedReleaseBootstrap.version ||
    !Object.entries(hostedReleaseBootstrap).every(
      ([key, value]) => checkpoint.baseline?.[key] === value,
    )
  )
    return stop('bootstrap-baseline-unverified');
  if (runs.some((run) => run.status === 'in_progress' || (!current && run.status !== 'completed')))
    return stop('concurrent-release-run');

  const initial = await readRegistry(packageName, version);
  const observed = registrySnapshot(initial);
  if (!observed) return stop('registry-unconfirmed');
  const reconcile = (reservation) =>
    inspectReleaseRecovery({
      reservation,
      async readRegistry(name, selected) {
        const result = selected === version ? initial : await readRegistry(name, selected);
        if (!isDeepStrictEqual(registrySnapshot(result), observed))
          throw new Error('Registry observation changed during reconciliation');
        return result;
      },
    });
  if (
    checkpoint.baseline?.channel !== 'latest' ||
    checkpoint.baseline.version !== base.distTags.latest ||
    (await reconcile(checkpoint.baseline)).action !== 'record-only'
  )
    return stop('bootstrap-baseline-unverified');
  const releases = [checkpoint.baseline];
  const tags = new Map(Object.entries(checkpoint.tags ?? {}));
  const expectedVersions = new Set(base.versions);
  const expectedTags = { ...base.distTags };
  const attempted = [
    ...confirmed.map((receipt) => ({
      runId: receipt.runId,
      attempt: receipt.attempt,
      intent: { kind: receipt.kind, ref: receipt.ref, sha: receipt.sha },
      receipt,
    })),
    ...runs.filter((entry) => entry.send === 'attempted' && entry.number > checkpoint.number),
  ];
  for (const run of attempted) {
    const proof = run.receipt;
    if (
      !proof ||
      proof.packageName !== packageName ||
      proof.runId !== run.runId ||
      proof.attempt !== run.attempt ||
      expectedVersions.has(proof.version) ||
      !planMatchesIntent({ ...proof, action: 'plan' }, run.intent) ||
      proof.tagRef !== (run.intent.kind === 'tag' ? run.intent.ref : undefined)
    )
      return stop('unconfirmed-prior-send');
    const recovery = await reconcile(proof);
    if (recovery.action !== 'record-only') return stop('unconfirmed-prior-send');
    releases.push(proof);
    expectedVersions.add(proof.version);
    if (
      expectedTags[proof.channel] === null ||
      releaseTagAtOrAfter(proof.channel, proof.version, expectedTags[proof.channel])
    ) {
      expectedTags[proof.channel] = proof.version;
    }
    if (proof.tagRef) {
      if (proof.channel !== 'latest' || tags.has(proof.tagRef))
        return stop('unverified-semver-tag');
      tags.set(proof.tagRef, proof.sha);
    }
  }
  if (
    !isDeepStrictEqual(observed.versions, [...expectedVersions].sort()) ||
    !isDeepStrictEqual(observed.distTags, expectedTags)
  )
    return stop('unreconciled-registry-change');
  if (history.tagsComplete !== true || !history.tags) return stop('unverified-semver-tags');
  if (intent?.kind === 'tag') {
    if (tags.has(intent.ref)) return stop('unverified-semver-tag');
    tags.set(intent.ref, intent.sha);
  }
  if (!isDeepStrictEqual(Object.fromEntries(tags), history.tags))
    return stop('unreconciled-semver-tags');

  return { action: 'reconciled', initial, observed, releases };
}

// Re-read the complete old interval before sealing it. Missing or ambiguous
// evidence cannot be removed by moving the anchor past it.
export async function prepareHostedReleaseCheckpoint({ checkpoint, readHistory, readRegistry }) {
  const history = structuredClone(await readHistory());
  const reconciled = await reconcileHostedReleaseHistory({ history, checkpoint, readRegistry });
  if (reconciled.action !== 'reconciled') return reconciled;
  // The next anchor is the newest run that was reviewed. A newer pull request or
  // fork run is not reviewed, can stay unfinished, and may later be deleted.
  const anchor = history.runs
    .filter((row) => row.release !== false)
    .reduce((newest, row) => (row.number > newest.number ? row : newest));
  if (anchor.number <= checkpoint.number) return { action: 'noop', reason: 'checkpoint-current' };
  const next = {
    ...checkpoint,
    runId: anchor.runId,
    number: anchor.number,
    createdAt: anchor.createdAt,
    confirmed: reconciled.releases.slice(1),
  };
  if (!checkpointPublications(next)) return stop('unconfirmed-prior-send');
  if (!isDeepStrictEqual(await readHistory(), history)) return stop('release-history-changed');
  const fresh = await readRegistry(packageName, hostedReleaseBootstrap.version);
  if (
    !isDeepStrictEqual(registrySnapshot(fresh), reconciled.observed) ||
    !isDeepStrictEqual(fresh.package, reconciled.initial.package)
  )
    return stop('registry-changed-before-checkpoint');
  return { action: 'checkpoint-candidate', checkpoint: next };
}

// Read-only rehearsal. A positive result never opens a publisher.
export async function rehearseHostedRelease({
  plan,
  intent,
  current,
  checkpoint,
  readHistory,
  readRegistry,
  readRef,
  readHandoff,
}) {
  if (!planMatchesIntent(plan, intent)) return stop('unverified-version-or-intent');
  if (
    current?.group !== serialGroup ||
    current.cancelInProgress !== false ||
    current.attempt !== 1 ||
    !positive(current.runId) ||
    !positive(current.number)
  )
    return stop('unverified-package-serialization');

  try {
    const history = structuredClone(await readHistory());
    const state = await reconcileHostedReleaseHistory({
      history,
      current,
      intent,
      checkpoint,
      readRegistry,
      version: plan.version,
    });
    if (state.action !== 'reconciled') return state;
    const { initial, observed } = state;
    if (
      observed.versions.includes(plan.version) ||
      initial.package !== null ||
      (observed.distTags[plan.channel] !== null &&
        !releaseTagAtOrAfter(plan.channel, plan.version, observed.distTags[plan.channel]))
    )
      return stop('target-version-unavailable');

    const handoff = await readHandoff();
    if (handoff?.action === 'hold') return handoff;
    if (
      handoff?.action !== 'verified' ||
      handoff.evidence?.version !== plan.version ||
      handoff.evidence.sha !== plan.sha ||
      handoff.evidence.channel !== plan.channel
    )
      return stop('unverified-package-handoff');
    if (!isDeepStrictEqual(await readHistory(), history)) return stop('release-history-changed');
    const fresh = await readRegistry(packageName, plan.version);
    if (!isDeepStrictEqual(registrySnapshot(fresh), observed) || fresh.package !== null)
      return stop('registry-changed-before-send');
    if ((await readRef(intent.ref)) !== plan.sha) return stop('stale-release-ref');
    return { action: 'eligible-for-review', evidence: handoff.evidence };
  } catch {
    return stop('release-evidence-unavailable');
  }
}

// After an attempted send, the only available operation is a bounded read.
export async function waitForHostedReleaseObservation({
  reservation,
  readRegistry,
  budgetMs = 20_000,
  delayMs = 1000,
}) {
  if (!positive(budgetMs) || budgetMs > 60_000 || !positive(delayMs) || delayMs > budgetMs)
    return stop('invalid-observation-window');
  const controller = new AbortController();
  const pending = stop('publish-result-unconfirmed');
  let timer;
  const deadline = new Promise((resolve) => {
    timer = setTimeout(() => {
      controller.abort();
      resolve(pending);
    }, budgetMs);
  });
  try {
    while (!controller.signal.aborted) {
      const result = await Promise.race([
        inspectReleaseRecovery({
          reservation,
          readRegistry: (name, version) =>
            readRegistry(name, version, { signal: controller.signal }),
        }),
        deadline,
      ]);
      if (result.action === 'record-only') return result;
      if (result.reason !== 'publish-result-unconfirmed') return stop(result.reason);
      await Promise.race([pause(delayMs), deadline]);
    }
    return pending;
  } finally {
    clearTimeout(timer);
  }
}
