import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { ordinaryCiJobs, releaseCiJobs } from './ci/artifact-ci-jobs.mjs';
import { digest } from './packed-consumer/archive.mjs';
import { localReleaseLedger } from './release-local-ledger.mjs';
import { packageName } from './release-plan.mjs';
import { githubReleaseReader, npmReleaseReader } from './release-readers.mjs';
import { runReleaseWithReaders } from './release-with-readers.mjs';
import { prepareCiArtifact, verifyCompletedCiArtifact } from './sdk-ci-artifact.mjs';

const repository = 'NonEntropyJapan/vericerts-wallet-sdk-ts';
const api = `https://api.github.com/repos/${repository}`;
const registry = `https://registry.npmjs.org/${encodeURIComponent(packageName)}`;
const sha = 'a'.repeat(40);
const workflow = '.github/workflows/ci.yml';
const baseline = {
  version: '0.1.1',
  sha: '96e2e297cce2b3c5f810d73de566eb0e8290a249',
  fingerprint: 'b'.repeat(64),
};

function sdkZip(root, branch, version) {
  const source = join(root, 'source');
  const archive = join(root, 'upload');
  const packDirectory = join(root, 'pack');
  mkdirSync(source);
  mkdirSync(packDirectory);
  mkdirSync(join(source, 'dist'));
  mkdirSync(join(source, 'sbom'));
  writeFileSync(
    join(source, 'package.json'),
    JSON.stringify({
      name: packageName,
      version,
      license: 'Apache-2.0',
      engines: { node: '>=20.19.0' },
      exports: { '.': './dist/index.js', './fixture': './dist/index.js' },
      files: ['dist', 'sbom', 'NOTICE'],
    }),
  );
  writeFileSync(join(source, 'dist/index.js'), 'export const fixture = 1;');
  writeFileSync(join(source, 'LICENSE'), readFileSync(new URL('../LICENSE', import.meta.url)));
  writeFileSync(join(source, 'NOTICE'), 'Synthetic SDK package fixture.');
  writeFileSync(
    join(source, 'sbom/sdk.cdx.json'),
    JSON.stringify({
      bomFormat: 'CycloneDX',
      metadata: { component: { group: '@vericerts', name: 'vericerts-wallet-sdk', version } },
      components: [{ name: 'fixture' }],
      dependencies: [{ ref: 'fixture' }],
    }),
  );
  const [packed] = JSON.parse(
    execFileSync(
      'npm',
      [
        'pack',
        '--offline',
        '--ignore-scripts',
        '--no-update-notifier',
        '--logs-max=0',
        '--json',
        '--pack-destination',
        packDirectory,
        `--cache=${join(root, 'cache')}`,
      ],
      { cwd: source, encoding: 'utf8' },
    ),
  );
  const bytes = readFileSync(join(packDirectory, packed.filename));
  const receipt = prepareCiArtifact({
    inputDirectory: packDirectory,
    outputDirectory: archive,
    ref: `refs/heads/${branch}`,
    sha,
    runId: 23,
    attempt: 1,
  });
  assert.equal(receipt.integrity, packed.integrity);
  assert.deepEqual(readFileSync(join(archive, 'sdk.tgz')), bytes);
  execFileSync('zip', ['-q', 'artifact.zip', 'receipt.json', 'sdk.tgz'], { cwd: archive });
  return { bytes, zip: readFileSync(join(archive, 'artifact.zip')), integrity: packed.integrity };
}

function fixture(t, branch) {
  const root = mkdtempSync(join(tmpdir(), 'sdk-fixture-ports-'));
  t.after(() => rmSync(root, { force: true, recursive: true }));
  const ref = `refs/heads/${branch}`;
  const next = branch === 'develop';
  const version = next ? '0.1.2-next.1' : '0.1.2';
  const tag = next ? 'next' : 'latest';
  const { zip, bytes, integrity } = sdkZip(root, branch, version);
  const tags = { latest: baseline.version };
  const versions = {
    [baseline.version]: {
      name: packageName,
      version: baseline.version,
      dist: { integrity: `sha512-${'A'.repeat(86)}==` },
    },
  };
  const controls = {
    attempts: 0,
    downloads: 0,
    runAttempt: 1,
    requestFailure: false,
    corruptZip: false,
  };
  const runPath = `${api}/actions/runs/23`;
  const githubTransport = {
    selectRun: () => ({ runId: 23, attempt: 1 }),
    getJson(url) {
      for (const ref of ['main', 'develop']) {
        if (url === `${api}/git/ref/heads/${ref}`) {
          return { ref: `refs/heads/${ref}`, object: { sha, type: 'commit' } };
        }
      }
      if (url === runPath) {
        return {
          id: 23,
          run_attempt: controls.runAttempt,
          event: 'push',
          head_sha: sha,
          head_branch: branch,
          repository: { full_name: repository },
          head_repository: { full_name: repository },
          path: workflow,
          status: 'completed',
          conclusion: 'success',
        };
      }
      assert.equal(url, `${runPath}/artifacts?name=sdk-release-23-1&per_page=100`);
      return {
        total_count: 1,
        artifacts: [
          {
            name: 'sdk-release-23-1',
            id: 91,
            expired: false,
            digest: `sha256:${digest(zip)}`,
            size_in_bytes: zip.length,
          },
        ],
      };
    },
    getBytes(url, limit) {
      assert.equal(url, `${api}/actions/artifacts/91/zip`);
      assert.ok(limit >= zip.length);
      controls.downloads++;
      return controls.corruptZip ? Buffer.alloc(zip.length, 0) : zip;
    },
  };
  const github = githubReleaseReader(githubTransport);
  const npm = npmReleaseReader({
    getJson(url) {
      assert.equal(url, registry);
      if (controls.requestFailure) throw new Error('offline registry transport failure');
      return { name: packageName, versions, 'dist-tags': tags };
    },
  });
  return {
    root,
    githubTransport,
    tags,
    version,
    tag,
    controls,
    ports: {
      github,
      npm,
      request: { kind: branch, ref },
      baseline,
      ledger: localReleaseLedger(root),
      readSource: ({ sha }) => ({
        source: { name: packageName, version: baseline.version, sha, fingerprint: 'a'.repeat(64) },
        manualIntent: null,
      }),
      publishTarball(value) {
        assert.deepEqual(value, { bytes, name: packageName, version, tag });
        controls.attempts++;
        tags[tag] = version;
        versions[version] = { name: packageName, version, dist: { integrity } };
        throw new Error('fixture interrupted after upload');
      },
    },
  };
}

for (const branch of ['develop', 'main']) {
  test(`${branch}: reads a canonical CI zip and npm metadata, locks and recovers a durable reservation`, async (t) => {
    const f = fixture(t, branch);
    await assert.rejects(runReleaseWithReaders(f.ports), /fixture interrupted/);
    assert.equal(f.tags[f.tag], f.version);

    const reopened = { ...f.ports, ledger: localReleaseLedger(f.root) };
    assert.equal((await runReleaseWithReaders(reopened)).action, 'record-only');
    assert.equal((await runReleaseWithReaders(reopened)).action, 'noop');
    assert.equal(f.controls.downloads, 1);
    assert.equal(f.controls.attempts, 1);
    const persisted = JSON.parse(readFileSync(join(f.root, 'state.json'), 'utf8'));
    assert.equal(persisted.releases[0].version, f.version);
    assert.deepEqual(persisted.releases, persisted.reservations);
  });
}

test('lock contention, the wrong CI attempt, a damaged zip and a registry error prevent upload', async (t) => {
  const f = fixture(t, 'main');
  const ledger = f.ports.ledger;
  await ledger(packageName, async () => {
    await assert.rejects(runReleaseWithReaders(f.ports), { code: 'EEXIST' });
  });
  f.controls.runAttempt = 2;
  await assert.rejects(runReleaseWithReaders(f.ports), /Unverified canonical SDK CI run/);
  f.controls.runAttempt = 1;
  f.controls.corruptZip = true;
  await assert.rejects(runReleaseWithReaders(f.ports), /CI artifact archive digest mismatch/);
  f.controls.requestFailure = true;
  await assert.rejects(runReleaseWithReaders(f.ports), /offline registry transport failure/);
  assert.equal(f.controls.attempts, 0);
});

test('the completed-run reader recalls the exact inner and outer hashes without a planned version', async (t) => {
  const f = fixture(t, 'main');
  const repo = { id: 1481929386, full_name: repository, private: false };
  const iso = (offset) => new Date(Date.now() + offset * 1000).toISOString();
  const runPath = `${api}/actions/runs/23`;
  const event = {
    action: 'completed',
    repository: repo,
    workflow_run: {
      head_repository: repo,
      event: 'push',
      path: workflow,
      head_branch: 'main',
      status: 'completed',
      conclusion: 'success',
      head_sha: sha,
      id: 23,
      workflow_id: 8,
      run_started_at: iso(-60),
      run_attempt: 1,
    },
  };
  const transport = {
    ...f.githubTransport,
    getJson: () => ({ ...event.workflow_run, repository: repo }),
    async getPage(url) {
      const target = new URL(url);
      if (target.pathname.endsWith('/jobs')) {
        const page = Number(target.searchParams.get('page'));
        const names = [...ordinaryCiJobs, ...releaseCiJobs, 'Publish continuous SDK'];
        const jobs = names.map((name, index) => ({
          name,
          id: index + 1,
          run_id: 23,
          run_attempt: 1,
          head_sha: sha,
          status: 'completed',
          conclusion: index < ordinaryCiJobs.length ? 'success' : 'skipped',
          steps:
            name === 'SDK (validated candidate)'
              ? [
                  ['Require successful jobs and evidence for one SDK tarball', -50, -40],
                  ['Verify the packed SDK and write its CI receipt', -35, -25],
                  ['Save verified SDK tarball and receipt', -20, -10],
                ].map(([name, from, to]) => ({
                  name,
                  status: 'completed',
                  conclusion: 'success',
                  started_at: iso(from),
                  completed_at: iso(to),
                }))
              : [],
        }));
        target.searchParams.set('page', String(page + 1));
        return {
          data: { total_count: jobs.length, jobs: jobs.slice((page - 1) * 5, page * 5) },
          link: page * 5 < jobs.length ? `<${target}>; rel="next"` : null,
        };
      }
      const data = await f.githubTransport.getJson(
        `${runPath}/artifacts?name=sdk-release-23-1&per_page=100`,
      );
      Object.assign(data.artifacts[0], {
        created_at: iso(-15),
        expires_at: iso(60),
        workflow_run: {
          id: 23,
          head_sha: sha,
          head_branch: 'main',
          repository_id: repo.id,
          head_repository_id: repo.id,
        },
      });
      return { data, link: null };
    },
  };
  const result = await verifyCompletedCiArtifact(event, transport);
  const archive = readFileSync(join(f.root, 'upload', 'artifact.zip'));
  const tarball = readFileSync(join(f.root, 'upload', 'sdk.tgz'));
  assert.deepEqual(result, {
    runId: 23,
    attempt: 1,
    sha,
    version: '0.1.2',
    archiveSha256: digest(archive),
    tarballSha256: digest(tarball),
    integrity: `sha512-${digest(tarball, 'sha512', 'base64')}`,
  });
  event.workflow_run.event = 'pull_request';
  await assert.rejects(
    verifyCompletedCiArtifact(event, transport),
    /Not a completed canonical SDK branch run/,
  );
  assert.equal(f.controls.downloads, 1);
  event.workflow_run.event = 'push';
  const upload = join(f.root, 'upload');
  const receiptPath = join(upload, 'receipt.json');
  const receipt = JSON.parse(readFileSync(receiptPath, 'utf8'));
  receipt.sha256 = '0'.repeat(64);
  writeFileSync(receiptPath, JSON.stringify(receipt));
  execFileSync('zip', ['-q', 'altered.zip', 'receipt.json', 'sdk.tgz'], { cwd: upload });
  const altered = readFileSync(join(upload, 'altered.zip'));
  await assert.rejects(
    verifyCompletedCiArtifact(event, {
      ...transport,
      async getPage(url) {
        const original = await transport.getPage(url);
        if (original.data.artifacts) {
          original.data.artifacts[0].digest = `sha256:${digest(altered)}`;
          original.data.artifacts[0].size_in_bytes = altered.length;
        }
        return original;
      },
      getBytes: () => altered,
    }),
    /CI receipt and verified tarball mismatch/,
  );
});
