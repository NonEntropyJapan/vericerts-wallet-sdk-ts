import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { packageName } from './release-plan.mjs';
import { rehearseRelease } from './release-rehearsal.mjs';

const seed = '96e2e297cce2b3c5f810d73de566eb0e8290a249';
const sha = 'a'.repeat(40);
const fingerprint = 'a'.repeat(64);
const baseline = { version: '0.1.1', sha: seed, fingerprint: 'b'.repeat(64) };

function inputFor(kind) {
  return {
    event: { kind },
    source: { name: packageName, version: baseline.version, sha, fingerprint },
    state: {
      name: packageName,
      heads: { main: sha, develop: sha },
      latest: baseline.version,
      latestSha: seed,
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
}

function packFixture(t, plan) {
  const directory = mkdtempSync(join(tmpdir(), 'sdk-rehearsal-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  writeFileSync(
    join(directory, 'package.json'),
    JSON.stringify({ name: packageName, version: plan.version, files: ['fixture.js'] }),
  );
  writeFileSync(join(directory, 'fixture.js'), 'export const fixture = true;');
  const [metadata] = JSON.parse(
    execFileSync('npm', ['pack', '--ignore-scripts', '--offline', '--json'], {
      cwd: directory,
      encoding: 'utf8',
    }),
  );
  return { ...metadata, sha: plan.sha, bytes: readFileSync(join(directory, metadata.filename)) };
}

test('binds a single packed fixture to the develop plan and stops if its verified bytes change', async (t) => {
  const input = inputFor('develop');
  let count = 0;
  const prepareVerifiedArtifact = (plan) => {
    count++;
    return packFixture(t, plan);
  };
  const result = await rehearseRelease(input, { prepareVerifiedArtifact });
  assert.equal(count, 1);
  assert.equal(result.action, 'dry-run');
  assert.equal(result.reservation.version, '0.1.2-next.1');
  assert.equal(result.reservation.channel, 'next');
  assert.equal(result.reservation.sha, sha);
  assert.match(result.reservation.integrity, /^sha512-/);

  input.source.fingerprint = baseline.fingerprint;
  assert.deepEqual(await rehearseRelease(input, { prepareVerifiedArtifact }), {
    action: 'noop',
    reason: 'unchanged-distribution',
  });
  assert.equal(count, 1);

  input.source.fingerprint = fingerprint;
  assert.deepEqual(
    await rehearseRelease(input, {
      prepareVerifiedArtifact(plan) {
        const artifact = packFixture(t, plan);
        return { ...artifact, bytes: Buffer.from('changed fixture') };
      },
    }),
    { action: 'stop', reason: 'verified-artifact-mismatch' },
  );
});

test('retries a published main patch without packing again and stops when latest has advanced without a record', async (t) => {
  const input = inputFor('main');
  const draft = await rehearseRelease(input, {
    prepareVerifiedArtifact: (plan) => packFixture(t, plan),
  });
  assert.equal(draft.action, 'dry-run');
  const { reservation } = draft;
  assert.equal(reservation.version, '0.1.2');
  assert.equal(reservation.channel, 'latest');

  input.state.versions.push(reservation.version, '0.2.0');
  input.state.reservations.push({ ...reservation, owner: 'fixture' });
  input.state.distTags.latest = '0.2.0';
  const observed = {
    version: reservation.version,
    integrity: reservation.integrity,
    distTags: { latest: '0.2.0' },
  };
  // The planner reports the highest unknown version, so this earlier reservation
  // must wait for the newer version to be bound to the ledger.
  assert.deepEqual(await rehearseRelease(input, { recovery: { reservation, observed } }), {
    action: 'stop',
    reason: 'recovery-not-bound-to-snapshot',
  });
  // Simulate a retry before the newer version is published.
  input.state.versions.pop();
  input.state.distTags.latest = observed.distTags.latest = reservation.version;
  assert.deepEqual(await rehearseRelease(input, { recovery: { reservation } }), {
    action: 'stop',
    reason: 'recovery-not-bound-to-snapshot',
  });
  assert.deepEqual(
    await rehearseRelease(input, {
      recovery: { reservation, observed: { ...observed, integrity: `sha512-${'A'.repeat(86)}==` } },
    }),
    { action: 'stop', reason: 'published-package-mismatch' },
  );
  input.state.reservations.push({ ...reservation, owner: 'another' });
  assert.deepEqual(await rehearseRelease(input, { recovery: { reservation, observed } }), {
    action: 'stop',
    reason: 'recovery-not-bound-to-snapshot',
  });
  input.state.reservations.pop();
  const recovered = await rehearseRelease(input, {
    recovery: { reservation, observed },
    prepareVerifiedArtifact: () => assert.fail('recovery must not pack again'),
  });
  assert.deepEqual(recovered, {
    action: 'record-only',
    record: { version: reservation.version, sha, integrity: reservation.integrity },
  });
});

test('an existing reservation must bind the same verified tarball integrity', async (t) => {
  const input = inputFor('main');
  const plan = await rehearseRelease(input, {
    prepareVerifiedArtifact: (candidate) => packFixture(t, candidate),
  });
  assert.equal(plan.action, 'dry-run');

  const artifact = packFixture(t, { sha, version: plan.reservation.version });
  assert.equal(artifact.integrity, plan.reservation.integrity);
  input.event.reservationOwner = 'fixture';
  const { integrity, ...identity } = plan.reservation;
  const stored = { ...identity, owner: input.event.reservationOwner };
  input.state.reservations.push(stored);
  const options = { prepareVerifiedArtifact: () => artifact };
  const rejected = { action: 'stop', reason: 'reserved-artifact-integrity-mismatch' };

  assert.deepEqual(await rehearseRelease(input, options), rejected);
  stored.integrity = `sha512-${'A'.repeat(86)}==`;
  assert.deepEqual(await rehearseRelease(input, options), rejected);
  stored.integrity = integrity;
  assert.deepEqual(await rehearseRelease(input, options), plan);
});

test('manual release rehearsal requires a tag bound to the verified CI source', async (t) => {
  const input = inputFor('tag');
  input.source.version = '0.2.0';
  input.state.manualIntent = { version: input.source.version, sha };
  input.event = {
    kind: 'tag',
    tag: 'v0.2.0',
    targetSha: sha,
    verifiedMainSha: sha,
    passedCiSha: '0'.repeat(40),
    orderProof: {
      sourceSha: sha,
      mainSha: sha,
      latestVersion: baseline.version,
      latestSha: seed,
      relativeToLatest: 'strict-descendant',
      onMainHistory: true,
    },
  };
  const prepareVerifiedArtifact = (plan) => packFixture(t, plan);
  assert.deepEqual(await rehearseRelease(input, { prepareVerifiedArtifact }), {
    action: 'stop',
    reason: 'manual-provenance-mismatch',
  });
  input.event.passedCiSha = sha;
  const result = await rehearseRelease(input, { prepareVerifiedArtifact });
  assert.equal(result.action, 'dry-run');
  assert.equal(result.reservation.version, '0.2.0');
});
