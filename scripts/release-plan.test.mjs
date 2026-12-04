import { strict as assert } from 'node:assert';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { packageName, planPublishRecovery, planRelease } from './release-plan.mjs';

const seed = '96e2e297cce2b3c5f810d73de566eb0e8290a249';
const sha = 'a'.repeat(40);
const fingerprint = 'a'.repeat(64);
const predecessor = 'b'.repeat(64);

function fixture(kind = 'main') {
  return {
    event: { kind },
    source: { name: packageName, version: '0.1.1', sha, fingerprint },
    state: {
      name: packageName,
      heads: { main: sha, develop: sha },
      latest: '0.1.1',
      latestFingerprint: predecessor,
      latestSha: seed,
      verifiedBaseline: {
        version: '0.1.1',
        sha: seed,
        fingerprint: predecessor,
      },
      distTags: { latest: '0.1.1', next: null },
      next: null,
      manualIntent: null,
      versions: ['0.1.1'],
      reservations: [],
      releases: [],
    },
  };
}

function publishStable(input, releaseSha = 'b'.repeat(40), releaseFingerprint = predecessor) {
  const { state } = input;
  state.latest = state.distTags.latest = '0.1.2';
  state.latestSha = releaseSha;
  state.latestFingerprint = releaseFingerprint;
  state.versions.push(state.latest);
  state.releases.push({
    channel: 'latest',
    version: state.latest,
    sha: releaseSha,
    fingerprint: releaseFingerprint,
  });
}

function manual(version = '0.2.0') {
  const input = fixture('tag');
  input.source.version = version;
  Object.assign(input.event, {
    tag: `v${version}`,
    targetSha: sha,
    verifiedMainSha: sha,
    passedCiSha: sha,
  });
  input.state.manualIntent = { version, sha };
  input.event.orderProof = {
    sourceSha: sha,
    mainSha: sha,
    latestVersion: '0.1.1',
    latestSha: seed,
    relativeToLatest: 'strict-descendant',
    onMainHistory: true,
  };
  return input;
}

test('locks the npm name to the reviewed package', () => {
  assert.equal(packageName, '@vericerts/vericerts-wallet-sdk');
  const input = fixture();
  input.source.name = '@nonentropy/vericerts-wallet-sdk-ts';
  assert.equal(planRelease(input).reason, 'package-mismatch');
  input.source.name = packageName;
  input.state.name = '@nonentropy/vericerts-wallet-sdk-ts';
  assert.equal(planRelease(input).reason, 'package-mismatch');
});

test('bootstrap commit and unchanged distribution are no-ops', () => {
  const input = fixture();
  input.source.sha = input.state.heads.main = seed;
  assert.equal(planRelease(input).action, 'noop');
  input.source.sha = input.state.heads.main = sha;
  input.source.fingerprint = predecessor;
  assert.equal(planRelease(input).action, 'noop');
});

test('develop uses the next patch with consecutive next numbers', () => {
  const input = fixture('develop');
  assert.equal(planRelease(input).version, '0.1.2-next.1');
  input.state.versions.push('0.1.2-next.1');
  input.state.distTags.next = '0.1.2-next.1';
  input.state.next = { version: '0.1.2-next.1', fingerprint: predecessor };
  assert.equal(planRelease(input).version, '0.1.2-next.2');
  input.state.next.fingerprint = fingerprint;
  assert.equal(planRelease(input).action, 'noop');
  input.state.next = null;
  assert.equal(planRelease(input).reason, 'invalid-next-snapshot');
});

test('main promotes matching develop distribution and increments later patches', () => {
  const input = fixture();
  input.state.versions.push('0.1.2-next.1');
  input.state.distTags.next = '0.1.2-next.1';
  input.state.releases.push({
    sha,
    fingerprint,
    version: '0.1.2-next.1',
    channel: 'next',
  });
  assert.equal(planRelease(input).version, '0.1.2');
  publishStable(input);
  assert.equal(planRelease(input).version, '0.1.3');
  input.event.kind = 'develop';
  input.source.sha = input.state.heads.develop = 'b'.repeat(40);
  assert.equal(planRelease(input).version, '0.1.3-next.1');
});

test('manual minor and major require a matching verified main SHA', () => {
  for (const version of ['0.2.0', '1.0.0']) {
    const input = manual(version);
    assert.equal(planRelease(input).version, version);
    input.event.passedCiSha = 'b'.repeat(40);
    assert.equal(planRelease(input).reason, 'manual-provenance-mismatch');
  }
  assert.equal(planRelease(manual('2.0.0')).reason, 'invalid-manual-version');
});

test('pending manual release blocks main and pins the first SHA', () => {
  const input = manual();
  input.event.kind = 'main';
  assert.equal(planRelease(input).reason, 'manual-release-pending');
  const successor = 'c'.repeat(40);
  input.source.sha = input.state.heads.main = successor;
  assert.equal(planRelease(input).reason, 'manual-release-pending');
  input.source.version = '0.1.1';
  assert.equal(planRelease(input).reason, 'manual-release-pending');
  input.event.kind = 'tag';
  input.source.version = '0.2.0';
  input.event.targetSha = input.event.verifiedMainSha = input.event.passedCiSha = successor;
  assert.equal(planRelease(input).reason, 'manual-provenance-mismatch');
  input.source.sha = sha;
  input.event.targetSha = input.event.verifiedMainSha = input.event.passedCiSha = sha;
  input.event.orderProof.mainSha = successor;
  assert.equal(planRelease(input).version, '0.2.0');
});

test('stale branch events stop even if delivered out of order', () => {
  for (const kind of ['develop', 'main']) {
    const input = fixture(kind);
    input.state.heads[kind] = 'b'.repeat(40);
    assert.equal(planRelease(input).reason, 'stale-ref');
  }
});

test('same SHA never allocates again and conflicting evidence stops', () => {
  const input = fixture();
  publishStable(input, sha, fingerprint);
  assert.equal(planRelease(input).reason, 'already-released');
  input.source.fingerprint = predecessor;
  assert.equal(planRelease(input).reason, 'conflicting-release-record');
});

test('an exact reservation requires matching ownership and fingerprint', () => {
  const reserved = fixture('develop');
  reserved.state.reservations.push({
    channel: 'next',
    version: '0.1.2-next.1',
    sha,
    fingerprint,
    owner: 'owner-a',
  });
  assert.equal(planRelease(reserved).reason, 'version-reservation-conflict');
  reserved.event.reservationOwner = 'owner-a';
  assert.equal(planRelease(reserved).reservation, 'owned');
  reserved.source.fingerprint = 'c'.repeat(64);
  assert.equal(planRelease(reserved).reason, 'version-reservation-conflict');
});

test('develop can return to stable content after a different next release', () => {
  const input = fixture('develop');
  input.source.fingerprint = predecessor;
  assert.equal(planRelease(input).action, 'noop');
  input.state.versions.push('0.1.2-next.1');
  input.state.distTags.next = '0.1.2-next.1';
  input.state.next = { version: '0.1.2-next.1', fingerprint };
  assert.equal(planRelease(input).version, '0.1.2-next.2');
});

test('manual ordering proof must cover the current stable release and main head', () => {
  const input = manual();
  delete input.event.orderProof;
  assert.equal(planRelease(input).reason, 'manual-order-unverified-or-stale');
  const proof = manual().event.orderProof;
  input.event.orderProof = proof;
  publishStable(input);
  assert.equal(planRelease(input).reason, 'manual-order-unverified-or-stale');
  proof.latestSha = input.state.latestSha;
  proof.latestVersion = input.state.latest;
  proof.relativeToLatest = 'ancestor';
  assert.equal(planRelease(input).reason, 'manual-order-unverified-or-stale');
});

test('develop rejects a plan below the observed next tag', () => {
  const input = fixture('develop');
  input.state.versions.push('0.1.3-next.1');
  input.state.distTags.next = '0.1.3-next.1';
  assert.equal(planRelease(input).reason, 'dist-tag-would-regress');
});

test('recorded publish and observed dist-tag are reconciled separately', () => {
  const input = fixture('develop');
  input.state.versions.push('0.1.2-next.1', '0.1.2-next.2');
  input.state.releases.push({
    channel: 'next',
    version: '0.1.2-next.2',
    sha,
    fingerprint,
  });
  assert.equal(planRelease(input).action, 'reconcile');
  input.state.distTags.next = '0.1.2-next.1';
  assert.equal(planRelease(input).action, 'reconcile');
  input.state.distTags.next = '0.1.2-next.2';
  assert.equal(planRelease(input).reason, 'already-released');
  input.state.versions.push('0.1.2-next.3');
  input.state.distTags.next = null;
  assert.equal(planRelease(input).reason, 'release-superseded');
  input.state.distTags.next = '0.1.2-next.3';
  assert.equal(planRelease(input).reason, 'release-superseded');
});

test('missing and mistyped inputs stop explicitly', () => {
  assert.equal(planRelease(null).reason, 'invalid-input');
  for (const key of [
    'versions',
    'releases',
    'reservations',
    'heads',
    'distTags',
    'next',
    'manualIntent',
    'latestSha',
  ]) {
    const input = fixture();
    delete input.state[key];
    assert.equal(planRelease(input).reason, 'invalid-snapshot', key);
  }
  const input = fixture();
  input.state.versions = '0.1.1';
  assert.equal(planRelease(input).reason, 'invalid-snapshot');
});

test('approval of the published baseline is required and cannot be a normal release record', () => {
  for (const mutate of [
    (state) => {
      delete state.verifiedBaseline;
    },
    (state) => {
      state.verifiedBaseline.sha = sha;
    },
    (state) => {
      state.verifiedBaseline.fingerprint = fingerprint;
    },
    (state) => {
      state.releases.push({ channel: 'latest', ...state.verifiedBaseline });
    },
  ]) {
    const input = fixture();
    mutate(input.state);
    assert.equal(planRelease(input).reason, 'stable-history-mismatch');
  }
});

test('the current stable anchor requires one matching version, SHA and fingerprint', () => {
  for (const mutate of [
    (state) => {
      state.releases.length = 0;
    },
    (state) => {
      state.releases[0].sha = sha;
    },
    (state) => {
      state.releases[0].fingerprint = fingerprint;
    },
    (state) => {
      state.releases.push({ ...state.releases[0] });
    },
    (state) => {
      state.releases.push({ ...state.releases[0], sha });
    },
    (state) => {
      state.versions.push('0.1.3');
      state.releases.push({ ...state.releases[0], version: '0.1.3' });
    },
  ]) {
    const input = manual();
    publishStable(input);
    mutate(input.state);
    assert.equal(planRelease(input).reason, 'stable-history-mismatch');
  }
});

test('a published stable release with no confirmed tag only awaits reconciliation', () => {
  const input = fixture();
  publishStable(input, sha, fingerprint);
  for (const observedTag of [null, '0.1.1']) {
    input.state.distTags.latest = observedTag;
    assert.deepEqual(planRelease(input), {
      action: 'reconcile',
      reason: 'published-version-tag-unconfirmed',
      channel: 'latest',
      version: '0.1.2',
      observedTag,
    });
  }
});

test('a higher unrecorded stable blocks main, develop and either manual tag', () => {
  for (const input of [fixture(), fixture('develop'), manual(), manual('1.0.0')]) {
    input.state.versions.push('0.2.0');
    assert.deepEqual(planRelease(input), {
      action: 'reconcile',
      reason: 'stable-version-not-in-ledger',
      channel: 'latest',
      version: '0.2.0',
      observedTag: '0.1.1',
    });
  }
});

test('an occupied exact version is recognized only after its release record is verified', () => {
  const input = manual();
  input.state.versions.push('0.2.0');
  assert.equal(planRelease(input).reason, 'stable-version-not-in-ledger');

  input.state.releases.push({
    channel: 'latest',
    version: '0.2.0',
    sha,
    fingerprint,
  });
  input.state.latest = '0.2.0';
  input.state.latestSha = sha;
  input.state.latestFingerprint = fingerprint;
  assert.equal(planRelease(input).reason, 'published-version-tag-unconfirmed');

  input.state.distTags.latest = '0.2.0';
  assert.equal(planRelease(input).reason, 'already-released');
});

test('a higher prerelease does not change the stable plan', () => {
  for (const [input, expected] of [
    [fixture(), '0.1.2'],
    [manual(), '0.2.0'],
  ]) {
    input.state.versions.push('1.0.1-next.2');
    assert.equal(planRelease(input).version, expected);
  }
});

test('publish recovery emits only the same release record, even after latest has advanced', () => {
  const integrity = `sha512-${createHash('sha512').update('reserved tarball fixture').digest('base64')}`;
  const reservation = Object.freeze({ version: '0.1.2', sha, integrity });
  const observed = Object.freeze({
    version: reservation.version,
    integrity,
    distTags: Object.freeze({ latest: '0.2.0' }),
  });
  const expected = { action: 'record-only', record: { ...reservation } };
  assert.deepEqual(planPublishRecovery(reservation, observed), expected);
  assert.deepEqual(planPublishRecovery(reservation, observed), expected);
  assert.deepEqual(
    planPublishRecovery(reservation, { ...observed, distTags: { latest: '0.1.2' } }),
    expected,
  );
  const next = { ...reservation, version: '0.1.3-next.1' };
  assert.deepEqual(planPublishRecovery(next, { ...observed, version: next.version }), {
    action: 'record-only',
    record: next,
  });
});

test('publish recovery stops when the reserved or observed package cannot be matched', () => {
  const digest = (fixture) => `sha512-${createHash('sha512').update(fixture).digest('base64')}`;
  const reservation = { version: '0.1.2', sha, integrity: digest('reserved') };
  const observed = {
    version: reservation.version,
    integrity: reservation.integrity,
    distTags: { latest: '0.2.0' },
  };

  for (const partial of [
    undefined,
    { ...observed, version: undefined },
    { ...observed, integrity: 'sha512-incomplete' },
    { ...observed, distTags: {} },
    { ...observed, distTags: { latest: '0.2.0-next.1' } },
  ]) {
    assert.deepEqual(planPublishRecovery(reservation, partial), {
      action: 'stop',
      reason: 'incomplete-registry-observation',
    });
  }
  for (const conflict of [
    { ...observed, version: '0.1.3' },
    { ...observed, integrity: digest('other') },
  ]) {
    assert.deepEqual(planPublishRecovery(reservation, conflict), {
      action: 'stop',
      reason: 'published-package-mismatch',
    });
  }
  assert.deepEqual(planPublishRecovery({ ...reservation, sha: undefined }, observed), {
    action: 'stop',
    reason: 'invalid-publish-reservation',
  });
});
