import { isDeepStrictEqual } from 'node:util';
import { packageName, planRelease } from './release-plan.mjs';
import { rehearseRelease } from './release-rehearsal.mjs';

const repository = 'NonEntropyJapan/vericerts-wallet-sdk-ts';
const workflow = '.github/workflows/ci.yml';

function stop(reason) {
  return { action: 'stop', reason };
}

function positiveId(value) {
  return Number.isSafeInteger(value) && value > 0;
}

// Trusted adapters must obtain ref/history and CI metadata from the canonical
// repository. A PR payload or artifact-authored manifest is not CI evidence.
// The package lock spans a fresh snapshot, artifact verification, and a
// durable create-if-absent reservation followed by exact read-back.
export function reserveVerifiedRelease({
  withPackageLock,
  readVerifiedArtifact,
  recover,
  complete,
}) {
  return withPackageLock(packageName, async (lease) => {
    const { readSnapshot, createReservation, readReservation } = lease;
    const { origin, ref, input } = (await readSnapshot()) ?? {};
    const kind = input?.event?.kind;
    const expectedRef = { develop: 'refs/heads/develop', main: 'refs/heads/main' }[kind];
    const eventRef = kind === 'tag' ? `refs/tags/${input.event.tag}` : expectedRef;
    if (origin !== repository || !eventRef || ref !== eventRef)
      return stop('untrusted-release-ref');

    const sha = input.source?.sha;
    const owner = `sdk-release:${kind}:${sha}`;
    const planInput = { ...input, event: { ...input.event, reservationOwner: owner } };
    const context = { origin, ref, owner, input: planInput };
    const recovered = await recover?.(lease, context);
    if (recovered) return recovered;
    const plan = planRelease(planInput);
    if (plan.action !== 'plan') return plan;

    // For a manual tag, require an already successful canonical main push.
    const ciRef = kind === 'tag' ? 'refs/heads/main' : eventRef;
    const { ci, artifact } =
      (await readVerifiedArtifact({
        repository,
        workflow,
        ref: ciRef,
        sha: plan.sha,
        version: plan.version,
      })) ?? {};
    if (
      ci?.repository !== repository ||
      ci.workflow !== workflow ||
      ci.event !== 'push' ||
      ci.ref !== ciRef ||
      ci.sha !== plan.sha ||
      ci.status !== 'completed' ||
      ci.conclusion !== 'success' ||
      !positiveId(ci.runId) ||
      !positiveId(ci.attempt)
    ) {
      return stop('unverified-release-ci');
    }
    if (
      artifact?.repository !== repository ||
      artifact.runId !== ci.runId ||
      artifact.attempt !== ci.attempt ||
      !positiveId(artifact.id)
    ) {
      return stop('artifact-ci-mismatch');
    }

    const verifiedArtifact = {
      ...artifact,
      bytes: Buffer.isBuffer(artifact.bytes) ? Buffer.from(artifact.bytes) : null,
    };
    const verified = await rehearseRelease(planInput, {
      prepareVerifiedArtifact: () => verifiedArtifact,
    });
    if (verified.action !== 'dry-run') return verified;

    const reservation = {
      ...verified.reservation,
      owner,
      evidence: {
        repository,
        ref,
        workflow,
        runId: ci.runId,
        attempt: ci.attempt,
        artifactId: artifact.id,
      },
    };
    if (plan.reservation === 'required') await createReservation(reservation);
    const stored = await readReservation(reservation.version);
    if (!isDeepStrictEqual(stored, reservation)) return stop('durable-reservation-mismatch');

    if (complete) return complete(lease, context, reservation, verifiedArtifact.bytes);

    // The result describes a reservation, not permission to publish outside
    // the lock. A future writer must recheck the live inputs inside its lease.
    return { action: 'reserved-for-review', reservation: stored };
  });
}
