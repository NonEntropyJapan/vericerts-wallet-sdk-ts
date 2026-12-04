import { packageName, planPublishRecovery, releaseTagAtOrAfter } from '../release-plan.mjs';

function stop(reason) {
  return { action: 'stop', reason };
}

// The registry adapter must distinguish confirmed absence (null) from errors.
// It reads the package version set, dist-tags, and requested version from the
// same observation. An error or incomplete observation must never imply absence.
function completeObservation(observation, version) {
  return (
    Array.isArray(observation?.versions) &&
    observation.versions.every((value) => typeof value === 'string') &&
    typeof observation.distTags?.latest === 'string' &&
    Object.hasOwn(observation.distTags, 'next') &&
    (observation.distTags.next === null || typeof observation.distTags.next === 'string') &&
    observation.versions.includes(observation.distTags.latest) &&
    (observation.distTags.next === null ||
      observation.versions.includes(observation.distTags.next)) &&
    (observation.package === null || observation.package?.version === version) &&
    observation.versions.includes(version) === (observation.package !== null)
  );
}

function planObservedRecovery(reservation, observation) {
  const result = planPublishRecovery(reservation, {
    ...observation.package,
    distTags: observation.distTags,
  });
  if (result.action !== 'record-only') return result;
  if (
    !releaseTagAtOrAfter(
      reservation.channel,
      observation.distTags[reservation.channel],
      reservation.version,
    )
  ) {
    return stop('publish-result-unconfirmed');
  }
  return result;
}

// Use an independently retained reservation when the local ledger is untrusted.
// This inspection never writes a recovery record or opens a publisher.
export async function inspectReleaseRecovery({ reservation, readRegistry }) {
  const { version, channel } = reservation ?? {};
  if (!releaseTagAtOrAfter(channel, version, version)) return stop('invalid-publish-reservation');
  let observed;
  try {
    observed = await readRegistry(packageName, version);
  } catch {
    return stop('registry-unconfirmed');
  }
  if (!completeObservation(observed, version)) return stop('registry-unconfirmed');
  if (observed.package === null) return stop('publish-result-unconfirmed');
  return planObservedRecovery(reservation, observed);
}
