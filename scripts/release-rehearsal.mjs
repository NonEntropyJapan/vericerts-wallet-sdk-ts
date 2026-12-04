import { digest } from './packed-consumer/archive.mjs';
import { planPublishRecovery, planRelease } from './release-plan.mjs';

function stop(reason) {
  return { action: 'stop', reason };
}

// The caller supplies trusted snapshots and an offline artifact verifier.
// This entry cannot upload bytes, write records, or change registry tags.
export async function rehearseRelease(input, { prepareVerifiedArtifact, recovery } = {}) {
  const plan = planRelease(input);
  if (recovery !== undefined) {
    const { reservation, observed } = recovery ?? {};
    if (
      plan.action !== 'reconcile' ||
      !reservation ||
      plan.version !== reservation.version ||
      plan.channel !== reservation.channel ||
      input.state.distTags.latest !== observed?.distTags?.latest ||
      !input.state.versions.includes(reservation.version)
    ) {
      return stop('recovery-not-bound-to-snapshot');
    }
    const records = input.state.reservations.filter(
      (record) => record.version === reservation.version,
    );
    const [record] = records;
    if (
      records.length !== 1 ||
      record.channel !== reservation.channel ||
      record.sha !== reservation.sha ||
      record.fingerprint !== reservation.fingerprint ||
      record.integrity !== reservation.integrity
    ) {
      return stop('recovery-not-bound-to-snapshot');
    }
    return planPublishRecovery(reservation, observed);
  }

  if (plan.action !== 'plan') return plan;
  if (typeof prepareVerifiedArtifact !== 'function') return stop('missing-artifact-verifier');
  const artifact = await prepareVerifiedArtifact(plan);
  if (
    !Buffer.isBuffer(artifact?.bytes) ||
    artifact.bytes.length === 0 ||
    artifact.name !== plan.packageName ||
    artifact.version !== plan.version ||
    artifact.sha !== plan.sha ||
    artifact.integrity !== `sha512-${digest(artifact.bytes, 'sha512', 'base64')}`
  ) {
    return stop('verified-artifact-mismatch');
  }

  if (plan.reservation === 'owned') {
    const record = input.state.reservations.find(({ version }) => version === plan.version);
    if (record?.integrity !== artifact.integrity) {
      return stop('reserved-artifact-integrity-mismatch');
    }
  }

  return {
    action: 'dry-run',
    reservation: {
      channel: plan.channel,
      version: plan.version,
      sha: plan.sha,
      fingerprint: plan.fingerprint,
      integrity: artifact.integrity,
    },
  };
}
