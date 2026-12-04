import { isDeepStrictEqual } from 'node:util';
import { digest } from './packed-consumer/archive.mjs';
import {
  packageName,
  planPublishRecovery,
  planRelease,
  releaseTagAtOrAfter,
} from './release-plan.mjs';
import { reserveVerifiedRelease } from './release-reservation.mjs';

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

async function recordObserved(lease, reservation, observation) {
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
  // The durable adapter writes the completed record idempotently under the
  // same lease and may only complete this exact reservation.
  await lease.recordRelease(reservation);
  return result;
}

async function recoverExisting(lease, { origin, ref, owner, input }, readRegistry) {
  const { source, state } = input;
  if (source?.name !== packageName || state?.name !== packageName) return stop('package-mismatch');
  if (!Array.isArray(state.reservations) || !Array.isArray(state.releases)) return;
  const channel = input.event.kind === 'develop' ? 'next' : 'latest';
  const matches = state.reservations.filter(
    (value) => value?.owner === owner && value.channel === channel && value.sha === source.sha,
  );
  if (matches.length === 0) return;
  const [reservation] = matches;
  if (
    matches.length !== 1 ||
    reservation.fingerprint !== source.fingerprint ||
    reservation.evidence?.repository !== origin ||
    reservation.evidence.ref !== ref ||
    (input.event.kind === 'tag' && ref !== `refs/tags/v${reservation.version}`) ||
    !isDeepStrictEqual(await lease.readReservation(reservation.version), reservation)
  ) {
    return stop('durable-reservation-mismatch');
  }
  if (state.releases.some((entry) => entry.version === reservation.version)) return;
  const observed = await readRegistry(packageName, reservation.version);
  if (!completeObservation(observed, reservation.version)) return stop('registry-unconfirmed');
  if (observed.package === null) return;
  return recordObserved(lease, reservation, observed);
}

async function publishReserved(lease, { origin, ref, owner, input }, reservation, bytes, ports) {
  const { version, channel } = reservation;
  const observed = await ports.readRegistry(packageName, version);
  if (!completeObservation(observed, version)) return stop('registry-unconfirmed');
  if (observed.package !== null) return recordObserved(lease, reservation, observed);

  const fresh = await lease.readSnapshot();
  if (fresh?.origin !== origin || fresh.ref !== ref || !fresh.input?.event) {
    return stop('snapshot-changed-before-publish');
  }
  const plan = planRelease({
    ...fresh.input,
    event: { ...fresh.input.event, reservationOwner: owner },
  });
  if (
    plan.action !== 'plan' ||
    plan.reservation !== 'owned' ||
    plan.version !== version ||
    plan.channel !== channel ||
    plan.sha !== reservation.sha ||
    plan.fingerprint !== reservation.fingerprint ||
    !isDeepStrictEqual(input.state.distTags, observed.distTags) ||
    !isDeepStrictEqual(fresh.input.state.distTags, observed.distTags) ||
    !isDeepStrictEqual(new Set(fresh.input.state.versions), new Set(observed.versions)) ||
    !isDeepStrictEqual(await lease.readReservation(version), reservation)
  ) {
    return stop('snapshot-changed-before-publish');
  }
  if (reservation.integrity !== `sha512-${digest(bytes, 'sha512', 'base64')}`) {
    return stop('reserved-artifact-integrity-mismatch');
  }

  // A rejected or interrupted publish leaves the reservation intact. Retrying
  // always reads the registry first and never changes a dist-tag separately.
  await ports.publishTarball({ name: packageName, version, tag: channel, bytes });
  const result = await ports.readRegistry(packageName, version);
  if (!completeObservation(result, version) || result.distTags[channel] !== version) {
    return stop('publish-result-unconfirmed');
  }
  const recorded = await recordObserved(lease, reservation, result);
  if (recorded.action !== 'record-only') return recorded;
  return { action: 'published', record: recorded.record };
}

export function releasePackage(ports) {
  return reserveVerifiedRelease({
    ...ports,
    recover: (lease, context) => recoverExisting(lease, context, ports.readRegistry),
    complete: (lease, context, reservation, bytes) =>
      publishReserved(lease, context, reservation, bytes, ports),
  });
}
