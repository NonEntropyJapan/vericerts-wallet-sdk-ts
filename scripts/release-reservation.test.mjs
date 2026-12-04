import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { digest } from './packed-consumer/archive.mjs';
import { packageName } from './release-plan.mjs';
import { reserveVerifiedRelease } from './release-reservation.mjs';

const repository = 'NonEntropyJapan/vericerts-wallet-sdk-ts';
const workflow = '.github/workflows/ci.yml';
const sha = 'a'.repeat(40);
const baseline = {
  version: '0.1.1',
  sha: '96e2e297cce2b3c5f810d73de566eb0e8290a249',
  fingerprint: 'b'.repeat(64),
};

function fixture() {
  const input = {
    event: { kind: 'develop' },
    source: { name: packageName, version: baseline.version, sha, fingerprint: 'a'.repeat(64) },
    state: {
      name: packageName,
      heads: { main: sha, develop: sha },
      latest: baseline.version,
      latestSha: baseline.sha,
      latestFingerprint: baseline.fingerprint,
      verifiedBaseline: baseline,
      distTags: { latest: baseline.version, next: null },
      next: null,
      manualIntent: null,
      versions: [baseline.version],
      reservations: [],
      releases: [],
    },
  };
  const snapshot = { origin: repository, ref: 'refs/heads/develop', input };
  const ci = {
    repository,
    workflow,
    event: 'push',
    ref: snapshot.ref,
    sha,
    status: 'completed',
    conclusion: 'success',
    runId: 42,
    attempt: 1,
  };
  const bytes = Buffer.from('synthetic already-verified artifact bytes');
  const artifact = {
    repository,
    runId: ci.runId,
    attempt: ci.attempt,
    id: 75,
    bytes,
    name: packageName,
    version: '0.1.2-next.1',
    sha,
    integrity: `sha512-${digest(bytes, 'sha512', 'base64')}`,
  };
  return { snapshot, ci, artifact };
}

test('reserves the verified CI artifact once and reopens the same reservation on retry', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'sdk-reservation-fixture-'));
  t.after(() => rm(directory, { force: true, recursive: true }));
  const file = join(directory, 'reservation.json');
  async function readReservation() {
    try {
      return JSON.parse(await readFile(file, 'utf8'));
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      return null;
    }
  }
  const { snapshot, ci, artifact } = fixture();
  let creates = 0;
  function ports() {
    return {
      async withPackageLock(name, callback) {
        assert.equal(name, packageName);
        return callback({
          async readSnapshot() {
            const stored = await readReservation();
            snapshot.input.state.reservations = stored ? [stored] : [];
            return snapshot;
          },
          async createReservation(record) {
            creates++;
            await writeFile(file, JSON.stringify(record), { flag: 'wx' });
          },
          readReservation,
        });
      },
      readVerifiedArtifact(request) {
        assert.deepEqual(request, {
          repository,
          workflow,
          ref: ci.ref,
          sha,
          version: artifact.version,
        });
        return { ci, artifact };
      },
    };
  }
  const initial = await reserveVerifiedRelease(ports());
  assert.equal(initial.action, 'reserved-for-review');
  assert.equal(initial.reservation.integrity, artifact.integrity);
  assert.equal(initial.reservation.evidence.artifactId, artifact.id);
  assert.deepEqual(await reserveVerifiedRelease(ports()), initial);
  assert.equal(creates, 1);

  artifact.id++;
  assert.deepEqual(await reserveVerifiedRelease(ports()), {
    action: 'stop',
    reason: 'durable-reservation-mismatch',
  });
  artifact.id--;
  snapshot.input.state.versions.push(artifact.version, '0.1.2');
  assert.equal((await reserveVerifiedRelease(ports())).action, 'reconcile');
  assert.equal(creates, 1);
});

test('repository, ref, CI attempt and artifact mismatches never reach reservation', async () => {
  const cases = [
    [
      'untrusted-release-ref',
      (f) => {
        f.snapshot.origin = 'fork/sdk';
      },
    ],
    [
      'untrusted-release-ref',
      (f) => {
        f.snapshot.ref = 'refs/pull/7/merge';
      },
    ],
    [
      'unverified-release-ci',
      (f) => {
        f.ci.repository = 'fork/sdk';
      },
    ],
    [
      'unverified-release-ci',
      (f) => {
        f.ci.ref = 'refs/heads/main';
      },
    ],
    [
      'unverified-release-ci',
      (f) => {
        f.ci.sha = baseline.sha;
      },
    ],
    [
      'unverified-release-ci',
      (f) => {
        f.ci.workflow = '.github/workflows/unrelated.yml';
      },
    ],
    [
      'unverified-release-ci',
      (f) => {
        f.ci.status = 'in_progress';
      },
    ],
    [
      'unverified-release-ci',
      (f) => {
        f.ci.conclusion = 'failure';
      },
    ],
    [
      'artifact-ci-mismatch',
      (f) => {
        f.artifact.attempt++;
      },
    ],
    [
      'artifact-ci-mismatch',
      (f) => {
        f.artifact.runId++;
      },
    ],
    [
      'verified-artifact-mismatch',
      (f) => {
        f.artifact.bytes = Buffer.from('changed bytes');
      },
    ],
    [
      'verified-artifact-mismatch',
      (f) => {
        f.artifact.sha = baseline.sha;
      },
    ],
  ];
  for (const [reason, mutate] of cases) {
    const f = fixture();
    mutate(f);
    const result = await reserveVerifiedRelease({
      withPackageLock(_, callback) {
        return callback({
          readSnapshot: () => f.snapshot,
          createReservation: () => assert.fail('unverified candidate reached reservation'),
          readReservation: () => assert.fail('unverified reservation reached read-back'),
        });
      },
      readVerifiedArtifact: () => f,
    });
    assert.deepEqual(result, { action: 'stop', reason });
  }
});

test('manual tag uses verified main CI and stops when the reservation cannot be read back', async () => {
  const { snapshot, ci, artifact } = fixture();
  snapshot.ref = 'refs/tags/v0.2.0';
  snapshot.input.source.version = '0.2.0';
  snapshot.input.state.manualIntent = { sha, version: '0.2.0' };
  snapshot.input.event = {
    kind: 'tag',
    tag: 'v0.2.0',
    targetSha: sha,
    verifiedMainSha: sha,
    passedCiSha: sha,
    orderProof: {
      sourceSha: sha,
      mainSha: sha,
      latestVersion: baseline.version,
      latestSha: baseline.sha,
      relativeToLatest: 'strict-descendant',
      onMainHistory: true,
    },
  };
  artifact.version = '0.2.0';
  ci.ref = snapshot.ref;
  let record;
  const ports = {
    withPackageLock(_, callback) {
      return callback({
        readSnapshot: () => snapshot,
        createReservation: (value) => {
          record = value;
        },
        readReservation: () => null,
      });
    },
    readVerifiedArtifact({ ref }) {
      assert.equal(ref, 'refs/heads/main');
      return { ci, artifact };
    },
  };
  assert.deepEqual(await reserveVerifiedRelease(ports), {
    action: 'stop',
    reason: 'unverified-release-ci',
  });
  assert.equal(record, undefined);
  ci.ref = 'refs/heads/main';
  assert.deepEqual(await reserveVerifiedRelease(ports), {
    action: 'stop',
    reason: 'durable-reservation-mismatch',
  });
  assert.equal(record.version, '0.2.0');
});
