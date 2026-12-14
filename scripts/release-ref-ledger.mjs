import { randomUUID } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { boundedExecFileSync } from './packed-consumer/bounded-process.mjs';
import { packageName, planPublishRecovery } from './release-plan.mjs';

export const ledgerRef = 'refs/heads/sdk-release-ledger';
const repository = 'NonEntropyJapan/vericerts-wallet-sdk-ts';
const publisherWorkflow = '.github/workflows/sdk-publish.yml';
const sha = /^[a-f0-9]{40}$/;
const sri = /^sha512-[A-Za-z0-9+/]{85}[AQgw]==$/;
const emptyState = {
  package: packageName,
  lease: null,
  reservations: [],
  releases: [],
};

function validOwner(owner) {
  return (
    [owner?.runId, owner?.attempt].every((id) => Number.isSafeInteger(id) && id > 0) &&
    sha.test(owner.sha) &&
    owner.version === '0.1.2' &&
    sri.test(owner.integrity)
  );
}

function checkState(state) {
  if (
    state?.package !== packageName ||
    (state.lease !== null &&
      (!validOwner(state.lease?.owner) || typeof state.lease.token !== 'string')) ||
    !Array.isArray(state.reservations) ||
    !Array.isArray(state.releases)
  ) {
    throw new Error('Invalid SDK release ref ledger');
  }
}

// The ref transport must use an atomic compare-and-set and report conflicts.
// Leases do not expire automatically after an interrupted publisher.
export function releaseRefLedger({ read, compareAndSet }, owner) {
  if (!validOwner(owner)) throw new Error('Missing SDK release run and package identity');
  const identity = structuredClone(owner);
  return async (name, callback) => {
    if (name !== packageName) throw new Error('Unexpected package lock');
    const initial = await read(ledgerRef);
    let oid = initial?.oid ?? null;
    let state = initial?.state ?? emptyState;
    checkState(state);
    if (state.lease !== null) throw new Error('SDK release lease already held');
    const token = randomUUID();
    const update = async (next) => {
      const nextOid = await compareAndSet(ledgerRef, oid, next);
      if (!nextOid) throw new Error('SDK release ref conflict');
      oid = nextOid;
      state = next;
    };
    await update({ ...state, lease: { token, owner: identity } });
    const reservation = (version) => state.reservations.find((entry) => entry.version === version);
    try {
      return await callback({
        readLedger: () => structuredClone(state),
        async readFreshLedger() {
          const observed = await read(ledgerRef);
          if (observed?.oid !== oid || !isDeepStrictEqual(observed.state, state)) {
            throw new Error('SDK release ledger changed while leased');
          }
          return structuredClone(observed.state);
        },
        readReservation: (version) => structuredClone(reservation(version)),
        async createReservation(record) {
          if (
            record.version !== identity.version ||
            record.sha !== identity.sha ||
            record.integrity !== identity.integrity ||
            record.channel !== 'latest'
          ) {
            throw new Error('Release reservation differs from the lease package identity');
          }
          if (reservation(record.version)) throw new Error('Release is already reserved');
          await update({
            ...state,
            reservations: [...state.reservations, structuredClone(record)],
          });
        },
        async recordRelease(record) {
          if (!isDeepStrictEqual(reservation(record.version), record)) {
            throw new Error('Release does not match its durable reservation');
          }
          const existing = state.releases.find((entry) => entry.version === record.version);
          if (existing && !isDeepStrictEqual(existing, record)) {
            throw new Error('Conflicting release record');
          }
          if (!existing) {
            await update({
              ...state,
              releases: [...state.releases, structuredClone(record)],
            });
          }
        },
      });
    } finally {
      await update({ ...state, lease: null });
    }
  };
}

// Use trusted read adapters to confirm an interrupted publisher has exited and
// to inspect the reserved package. The caller must name the observed ref OID.
export async function recoverReleaseRefLease({ storage, expectedOid, readRun, readRegistry }) {
  const { oid, state } = (await storage.read(ledgerRef)) ?? {};
  if (!sha.test(expectedOid) || oid !== expectedOid) {
    throw new Error('SDK release recovery ref changed');
  }
  checkState(state);
  if (!state.lease) throw new Error('SDK release recovery has no lease to clear');
  const { owner } = state.lease;
  const run = await readRun(owner.runId);
  const canonical = (repo) => repo?.full_name === repository && repo.private === true;
  if (
    run?.id !== owner.runId ||
    run.run_attempt !== owner.attempt ||
    !canonical(run.repository) ||
    !canonical(run.head_repository) ||
    run.path !== publisherWorkflow ||
    run.event !== 'workflow_dispatch' ||
    run.head_branch !== 'main' ||
    run.head_sha !== owner.sha ||
    run.status !== 'completed' ||
    typeof run.conclusion !== 'string' ||
    run.conclusion.length === 0
  ) {
    throw new Error('Prior SDK publisher run and attempt are not confirmed terminal');
  }

  const reservations = state.reservations.filter((entry) => entry.version === owner.version);
  const releases = state.releases.filter((entry) => entry.version === owner.version);
  const [reservation] = reservations;
  if (
    reservations.length > 1 ||
    releases.length > 1 ||
    (reservation &&
      (reservation.sha !== owner.sha ||
        reservation.integrity !== owner.integrity ||
        reservation.channel !== 'latest')) ||
    (releases.length && !isDeepStrictEqual(releases[0], reservation))
  ) {
    throw new Error('SDK lease recovery does not match its durable reservation');
  }

  const observed = await readRegistry(packageName, owner.version);
  const { versions, distTags, package: existing } = observed ?? {};
  if (
    !Array.isArray(versions) ||
    !versions.every((value) => typeof value === 'string') ||
    !versions.includes(distTags?.latest) ||
    !['0.1.1', owner.version].includes(distTags.latest) ||
    versions.includes(owner.version) !== (existing !== null) ||
    (existing === null && (releases.length || distTags.latest === owner.version)) ||
    (existing !== null &&
      (!reservation ||
        planPublishRecovery(reservation, { ...existing, distTags }).action !== 'record-only'))
  ) {
    throw new Error('SDK lease recovery could not confirm the npm version and digest');
  }

  const nextOid = await storage.compareAndSet(ledgerRef, expectedOid, {
    ...state,
    lease: null,
  });
  if (!nextOid) throw new Error('SDK release recovery ref conflict');
  return { action: 'lease-cleared', oid: nextOid };
}

// Local rehearsal transport. Only writes objects and the dedicated ref in a bare
// test repository. No remote URL, credential, or network command is accepted.
export function localGitReleaseRef(directory) {
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([name]) => !name.startsWith('GIT_')),
  );
  const git = (args, input) =>
    boundedExecFileSync(
      'git',
      [
        '--no-replace-objects',
        '-C',
        directory,
        '-c',
        'user.name=SDK release rehearsal',
        '-c',
        'user.email=rehearsal@example.invalid',
        ...args,
      ],
      { env, input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] },
    ).trim();
  if (
    git(['rev-parse', '--is-bare-repository']) !== 'true' ||
    git(['rev-parse', '--show-object-format']) !== 'sha1' ||
    git(['remote']) !== ''
  ) {
    throw new Error('Expected an isolated bare Git repository for the SDK rehearsal');
  }
  return {
    read(ref) {
      const entries = git(['for-each-ref', '--format=%(refname) %(objectname)', ref]);
      if (!entries) return null;
      const match = new RegExp(`^${ledgerRef} ([a-f0-9]{40})$`).exec(entries);
      if (ref !== ledgerRef || !match) throw new Error('Invalid SDK ledger ref');
      return {
        oid: match[1],
        state: JSON.parse(git(['show', `${match[1]}:ledger.json`])),
      };
    },
    compareAndSet(ref, previous, state) {
      if (ref !== ledgerRef) throw new Error('Unexpected SDK ledger ref');
      const blob = git(['hash-object', '-w', '--stdin'], `${JSON.stringify(state)}\n`);
      const tree = git(['mktree'], `100644 blob ${blob}\tledger.json\n`);
      const commit = git([
        'commit-tree',
        tree,
        ...(previous ? ['-p', previous] : []),
        '-m',
        'SDK release rehearsal ledger',
      ]);
      git(['update-ref', ref, commit, previous ?? '0'.repeat(40)]);
      return commit;
    },
  };
}
