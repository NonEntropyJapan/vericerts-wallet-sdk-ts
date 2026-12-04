import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { digest } from './packed-consumer/archive.mjs';
import { releasePackage } from './release-executor.mjs';
import { packageName } from './release-plan.mjs';

const repository = 'NonEntropyJapan/vericerts-wallet-sdk-ts';
const sha = 'a'.repeat(40);
const baseline = {
  version: '0.1.1',
  sha: '96e2e297cce2b3c5f810d73de566eb0e8290a249',
  fingerprint: 'b'.repeat(64),
};

function pack(t, version) {
  const scratch = mkdtempSync(join(tmpdir(), 'sdk-release-executor-'));
  t.after(() => rmSync(scratch, { recursive: true, force: true }));
  writeFileSync(
    join(scratch, 'package.json'),
    JSON.stringify({ name: packageName, version, files: ['fixture.js'] }),
  );
  writeFileSync(join(scratch, 'fixture.js'), 'export const fixture = true;');
  const [metadata] = JSON.parse(
    execFileSync(
      'npm',
      [
        'pack',
        '--ignore-scripts',
        '--offline',
        '--no-update-notifier',
        '--logs-max=0',
        '--json',
        `--cache=${join(scratch, 'cache')}`,
      ],
      { cwd: scratch, encoding: 'utf8' },
    ),
  );
  return { ...metadata, bytes: readFileSync(join(scratch, metadata.filename)) };
}

function fixture(t, kind, manualVersion) {
  const tag = kind === 'develop' ? 'next' : 'latest';
  const version = manualVersion ?? (tag === 'next' ? '0.1.2-next.1' : '0.1.2');
  const ciRef = kind === 'tag' ? 'refs/heads/main' : `refs/heads/${kind}`;
  const ref = manualVersion ? `refs/tags/v${manualVersion}` : ciRef;
  const event = manualVersion
    ? {
        kind,
        tag: `v${manualVersion}`,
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
      }
    : { kind };
  const { bytes, integrity } = pack(t, version);
  const versions = new Map([[baseline.version, 'baseline']]);
  const tags = { latest: baseline.version, next: null };
  const reservations = new Map();
  const releases = new Map();
  const controls = {
    rejectAfterUpload: false,
    ciStatus: 'completed',
    staleRef: false,
    readCount: 0,
  };
  let locked = false;
  let uploads = 0;
  let recorded = 0;
  let artifactReads = 0;
  const lease = {
    readSnapshot() {
      assert.ok(locked);
      controls.readCount++;
      const stable = releases.get(tags.latest) ?? baseline;
      return {
        origin: repository,
        ref,
        input: {
          event,
          source: {
            name: packageName,
            version: manualVersion ?? baseline.version,
            sha,
            fingerprint: 'a'.repeat(64),
          },
          state: {
            name: packageName,
            latest: stable.version,
            latestSha: stable.sha,
            latestFingerprint: stable.fingerprint,
            verifiedBaseline: baseline,
            heads: { main: sha, develop: sha },
            distTags: { ...tags },
            versions: [...versions.keys()],
            manualIntent: manualVersion ? { version: manualVersion, sha } : null,
            next: releases.get(tags.next) ?? null,
            reservations: Array.from(reservations.values(), (record) => structuredClone(record)),
            releases: Array.from(releases.values(), (record) => structuredClone(record)),
          },
        },
      };
    },
    createReservation(record) {
      assert.ok(locked && !reservations.has(record.version));
      reservations.set(record.version, structuredClone(record));
    },
    readReservation(version) {
      assert.ok(locked);
      return structuredClone(reservations.get(version));
    },
    recordRelease(record) {
      assert.ok(locked);
      assert.deepEqual(record, reservations.get(record.version));
      releases.set(record.version, structuredClone(record));
      recorded++;
    },
  };
  return {
    version,
    sha,
    tag,
    integrity,
    versions,
    tags,
    reservations,
    controls,
    counts: () => ({ uploads, recorded, artifactReads }),
    ports: {
      withPackageLock: async (name, callback) => {
        assert.equal(name, packageName);
        assert.equal(locked, false);
        locked = true;
        try {
          return await callback(lease);
        } finally {
          locked = false;
        }
      },
      readVerifiedArtifact(request) {
        assert.ok(locked);
        artifactReads++;
        assert.deepEqual(request, {
          repository,
          workflow: '.github/workflows/ci.yml',
          ref: ciRef,
          sha,
          version,
        });
        return {
          ci: {
            ...request,
            event: 'push',
            status: controls.ciStatus,
            conclusion: 'success',
            runId: 15,
            attempt: 1,
          },
          artifact: {
            repository,
            name: packageName,
            version,
            sha,
            runId: 15,
            attempt: 1,
            id: 37,
            bytes,
            integrity,
          },
        };
      },
      readRegistry(name, requested) {
        assert.ok(locked);
        assert.equal(name, packageName);
        if (controls.staleRef) {
          return {
            versions: [...versions.keys(), '0.3.0'],
            distTags: { ...tags, latest: '0.3.0' },
            package: null,
          };
        }
        return {
          versions: [...versions.keys()],
          distTags: { ...tags },
          package: versions.has(requested)
            ? { version: requested, integrity: versions.get(requested) }
            : null,
        };
      },
      publishTarball(value) {
        assert.ok(locked);
        assert.deepEqual(value, { name: packageName, tag, version, bytes });
        assert.equal(
          reservations.get(version).integrity,
          `sha512-${digest(value.bytes, 'sha512', 'base64')}`,
        );
        assert.equal(versions.has(version), false);
        uploads++;
        versions.set(version, integrity);
        tags[tag] = version;
        if (controls.rejectAfterUpload) throw new Error('synthetic interruption after upload');
      },
    },
  };
}

for (const kind of ['main', 'develop']) {
  test(`${kind}: publishes the exact reserved tgz to the expected tag and does not upload again`, async (t) => {
    const f = fixture(t, kind);
    assert.equal((await releasePackage(f.ports)).action, 'published');
    assert.equal(f.tags[f.tag], f.version);
    assert.equal((await releasePackage(f.ports)).action, 'noop');
    assert.deepEqual(f.counts(), { uploads: 1, recorded: 1, artifactReads: 1 });
  });

  test(`${kind}: retries an interrupted publish by recording only and leaves advanced tags alone`, async (t) => {
    const f = fixture(t, kind);
    f.controls.rejectAfterUpload = true;
    await assert.rejects(releasePackage(f.ports), /synthetic interruption/);
    f.versions.set('0.2.0', 'later');
    f.tags.latest = '0.2.0';
    const result = await releasePackage(f.ports);
    assert.deepEqual(result, {
      action: 'record-only',
      record: { version: f.version, sha, integrity: f.integrity },
    });
    assert.equal(f.tags.latest, '0.2.0');
    assert.deepEqual(f.counts(), { uploads: 1, recorded: 1, artifactReads: 1 });
  });
}

test('unfinished CI, registry drift and an existing version with different bytes stop', async (t) => {
  const f = fixture(t, 'main');
  f.controls.ciStatus = 'in_progress';
  assert.deepEqual(await releasePackage(f.ports), {
    action: 'stop',
    reason: 'unverified-release-ci',
  });
  f.controls.ciStatus = 'completed';
  f.controls.staleRef = true;
  assert.deepEqual(await releasePackage(f.ports), {
    action: 'stop',
    reason: 'snapshot-changed-before-publish',
  });
  f.controls.staleRef = false;
  f.versions.set(f.version, `sha512-${'A'.repeat(86)}==`);
  assert.deepEqual(await releasePackage(f.ports), {
    action: 'stop',
    reason: 'published-package-mismatch',
  });
  assert.equal(f.counts().uploads, 0);
  assert.equal(f.counts().recorded, 0);
});

test('a version without its expected dist-tag stays unresolved on retry', async (t) => {
  const f = fixture(t, 'develop');
  f.controls.rejectAfterUpload = true;
  await assert.rejects(releasePackage(f.ports), /synthetic interruption/);
  f.tags.next = null;
  assert.deepEqual(await releasePackage(f.ports), {
    action: 'stop',
    reason: 'publish-result-unconfirmed',
  });
  assert.deepEqual(f.counts(), { uploads: 1, recorded: 0, artifactReads: 1 });
});

test('manual minor and major tags publish only through verified main CI', async (t) => {
  for (const version of ['0.2.0', '1.0.0']) {
    const f = fixture(t, 'tag', version);
    assert.equal((await releasePackage(f.ports)).action, 'published');
    assert.equal(f.tags.latest, version);
    assert.deepEqual(f.counts(), { uploads: 1, recorded: 1, artifactReads: 1 });
  }
});

test('the already-published stable baseline cannot be published from a manual tag', async (t) => {
  const f = fixture(t, 'tag', baseline.version);
  assert.deepEqual(await releasePackage(f.ports), {
    action: 'stop',
    reason: 'invalid-manual-version',
  });
  assert.deepEqual(f.counts(), { uploads: 0, recorded: 0, artifactReads: 0 });
});
