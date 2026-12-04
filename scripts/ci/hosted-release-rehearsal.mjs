import { setTimeout as pause } from 'node:timers/promises';
import { isDeepStrictEqual } from 'node:util';
import { packageName, releaseTagAtOrAfter } from '../release-plan.mjs';
import { validRevision } from './git-projection.mjs';
import { inspectReleaseRecovery } from './registry-observation.mjs';
import { hostedReleaseBootstrap } from './release-bootstrap.mjs';

const serialGroup = 'sdk-publish-vericerts-wallet';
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

// The adapter must verify the canonical workflow and job/step evidence via
// GitHub, and account for pagination, deletion and the retention boundary.
// An artifact's own claim that it was not sent is never a workflow check.
function checkedHistory(history, checkpoint, current, intent) {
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
  if (
    anchor.runId !== checkpoint.runId ||
    anchor.createdAt !== checkpoint.createdAt ||
    anchor.send !== 'not-started' ||
    anchor.status !== 'completed'
  )
    return null;
  const ids = new Set();
  for (const [index, run] of sorted.entries()) {
    if (
      run.number !== checkpoint.number + index ||
      !positive(run.runId) ||
      ids.has(run.runId) ||
      run.policyDigest !== checkpoint.policyDigest ||
      run.checked !== true ||
      !positive(run.createdAt) ||
      run.createdAt < history.retainedFrom ||
      run.attempt !== 1 ||
      !['queued', 'completed', 'in_progress'].includes(run.status) ||
      !['not-started', 'attempted'].includes(run.send) ||
      (run.send === 'attempted' && run.status !== 'completed')
    )
      return null;
    ids.add(run.runId);
  }
  const own = sorted.find((run) => run.runId === current.runId);
  if (
    own?.number !== current.number ||
    own.attempt !== current.attempt ||
    own.status !== 'in_progress' ||
    own.send !== 'not-started' ||
    !isDeepStrictEqual(own.intent, intent)
  )
    return null;
  return sorted.filter((run) => run !== own);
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
    const runs = checkedHistory(history, checkpoint, current, intent);
    const base = registrySnapshot(checkpoint?.registry);
    if (!runs || !base) return stop('history-unavailable-or-incomplete');
    if (
      base.distTags.latest !== hostedReleaseBootstrap.version ||
      !Object.entries(hostedReleaseBootstrap).every(
        ([key, value]) => checkpoint.baseline?.[key] === value,
      )
    )
      return stop('bootstrap-baseline-unverified');
    if (runs.some((run) => run.status === 'in_progress')) return stop('concurrent-release-run');

    const initial = await readRegistry(packageName, plan.version);
    const observed = registrySnapshot(initial);
    if (!observed) return stop('registry-unconfirmed');
    const reconcile = (reservation) =>
      inspectReleaseRecovery({
        reservation,
        async readRegistry(name, version) {
          const result = await readRegistry(name, version);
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
    const tags = new Map(Object.entries(checkpoint.tags ?? {}));
    const expectedVersions = new Set(base.versions);
    const expectedTags = { ...base.distTags };
    for (const run of runs.filter((entry) => entry.send === 'attempted')) {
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
      expectedVersions.add(proof.version);
      if (
        expectedTags[proof.channel] === null ||
        releaseTagAtOrAfter(proof.channel, proof.version, expectedTags[proof.channel])
      ) {
        expectedTags[proof.channel] = proof.version;
      }
      if (proof.tagRef) {
        if (proof.channel !== 'latest' || proof.tagRef !== `refs/tags/v${proof.version}`)
          return stop('unverified-semver-tag');
        tags.set(proof.tagRef, proof.sha);
      }
    }
    if (
      !isDeepStrictEqual(observed.versions, [...expectedVersions].sort()) ||
      !isDeepStrictEqual(observed.distTags, expectedTags)
    )
      return stop('unreconciled-registry-change');
    if (
      expectedVersions.has(plan.version) ||
      initial.package !== null ||
      (observed.distTags[plan.channel] !== null &&
        !releaseTagAtOrAfter(plan.channel, plan.version, observed.distTags[plan.channel]))
    )
      return stop('target-version-unavailable');

    if (history.tagsComplete !== true || !history.tags) return stop('unverified-semver-tags');
    if (intent.kind === 'tag') {
      if (tags.has(intent.ref)) return stop('unverified-semver-tag');
      tags.set(intent.ref, intent.sha);
    }
    if (!isDeepStrictEqual(Object.fromEntries(tags), history.tags))
      return stop('unreconciled-semver-tags');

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
