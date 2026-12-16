import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { execute } from './ci/environment.mjs';
import { digest } from './packed-consumer/archive.mjs';
import { fixture as packageFixture } from './packed-consumer/artifact-fixtures.mjs';
import { githubReleaseReader } from './release-readers.mjs';
import {
  githubArtifactTransport,
  prepareCiArtifact,
  verifyCompletedCiArtifact,
} from './sdk-ci-artifact.mjs';

test('the artifact redirect is downloaded without forwarding GitHub credentials', async () => {
  const artifact = 'https://api.github.com/repos/fixture/actions/artifacts/12/zip';
  const signed = 'https://storage.example/fixture.zip?fixture-signature=yes';
  const transport = githubArtifactTransport('fixture-token', (url, options) => {
    if (url === artifact) {
      assert.equal(options.headers.authorization, 'Bearer fixture-token');
      assert.equal(options.redirect, 'manual');
      return new Response(null, { status: 302, headers: { location: signed } });
    }
    assert.equal(url, signed);
    assert.equal(options.headers, undefined);
    assert.equal(options.redirect, 'error');
    return new Response('zip fixture');
  });
  assert.equal((await transport.getBytes(artifact, 12)).toString(), 'zip fixture');
  await assert.rejects(transport.getBytes(artifact, 4), /exceeded the size limit/);
});

const canonicalRepository = {
  id: 1481929386,
  full_name: 'NonEntropyJapan/vericerts-wallet-sdk-ts',
};
const completedPushEvent = (repo, patch = {}) => ({
  action: 'completed',
  repository: repo,
  workflow_run: {
    head_repository: repo,
    event: 'push',
    path: '.github/workflows/ci.yml',
    head_branch: 'develop',
    status: 'completed',
    conclusion: 'success',
    head_sha: 'a'.repeat(40),
    id: 23,
    workflow_id: 9,
    run_attempt: 1,
    ...patch,
  },
});

test('a canonical repository run is read for evidence whether it is public or private', async () => {
  for (const visibility of [false, true]) {
    const repo = { ...canonicalRepository, private: visibility };
    await assert.rejects(
      verifyCompletedCiArtifact(completedPushEvent(repo), {
        getJson: () => Promise.reject(new Error('evidence read reached')),
      }),
      /evidence read reached/,
    );
  }
});

test('fork, PR and cancelled workflow events are rejected before any GitHub read', async () => {
  const repo = { ...canonicalRepository, private: false };
  const fork = { id: 1, full_name: 'fork/sdk', private: false };
  const rejectRead = () => assert.fail('Untrusted event attempted an API request');
  for (const event of [
    completedPushEvent(repo, { head_repository: fork }),
    completedPushEvent(fork),
    completedPushEvent(repo, { event: 'pull_request' }),
    completedPushEvent(repo, { conclusion: 'cancelled' }),
    completedPushEvent(repo, { head_branch: 'v0.2.0' }),
  ]) {
    await assert.rejects(
      verifyCompletedCiArtifact(event, { getJson: rejectRead, getBytes: rejectRead }),
      /Not a completed canonical SDK branch run/,
    );
  }
});

test('only independently successful ordinary evidence is readable from a release-failed run', async (t) => {
  const sample = packageFixture();
  t.after(() => rmSync(sample.root, { force: true, recursive: true }));
  const version = '0.1.1';
  const manifestFile = join(sample.packageRoot, 'package.json');
  const sbomFile = join(sample.packageRoot, 'sbom/sdk.cdx.json');
  const manifest = JSON.parse(readFileSync(manifestFile));
  const sbom = JSON.parse(readFileSync(sbomFile));
  manifest.version = version;
  sbom.metadata.component.version = version;
  writeFileSync(manifestFile, JSON.stringify(manifest));
  writeFileSync(sbomFile, JSON.stringify(sbom));
  sample.repack();
  const repo = {
    id: 1481929386,
    full_name: 'NonEntropyJapan/vericerts-wallet-sdk-ts',
    private: false,
  };
  const sha = 'a'.repeat(40);
  const runId = 77;
  const attempt = 1;
  const base = `https://api.github.com/repos/${repo.full_name}/actions`;
  const runPath = `${base}/runs/${runId}`;
  const inputDirectory = join(sample.root, 'pack');
  const output = join(sample.root, 'bundle');
  mkdirSync(inputDirectory);
  copyFileSync(sample.tarball, join(inputDirectory, 'sdk.tgz'));
  const receipt = prepareCiArtifact({
    inputDirectory,
    outputDirectory: output,
    ref: 'refs/heads/main',
    sha,
    runId,
    attempt,
  });
  execute('zip', ['-q', 'archive.zip', 'receipt.json', 'sdk.tgz'], output);
  const zip = readFileSync(join(output, 'archive.zip'));
  const clock = Date.now();
  const iso = (offset) => new Date(clock + offset * 1000).toISOString();
  const run = {
    id: runId,
    run_attempt: attempt,
    workflow_id: 9,
    path: '.github/workflows/ci.yml',
    repository: repo,
    head_repository: repo,
    event: 'push',
    head_branch: 'main',
    head_sha: sha,
    status: 'completed',
    conclusion: 'failure',
    run_started_at: iso(-200),
  };
  const event = { action: 'completed', repository: repo, workflow_run: run };
  const ordinary = [
    'verify',
    'SDK (Bun)',
    'SDK (Bun static checks)',
    'SDK (Bun build)',
    'SDK (Node 20 LTS)',
    'SDK (Node 22)',
    'SDK (Node 24.7.0 Package Interop)',
    'SDK (validated candidate)',
  ];
  const release = [
    'Prepare continuous SDK plan',
    'Produce continuous SDK evidence',
    'Verify continuous SDK evidence',
  ];
  function mock({ fault, failed = 0, withPublisher = false } = {}) {
    const names = [...ordinary, ...release, ...(withPublisher ? ['Publish continuous SDK'] : [])];
    const jobs = names.map((name, index) => ({
      name,
      id: index + 1,
      run_id: runId,
      head_sha: sha,
      run_attempt: attempt,
      status: 'completed',
      conclusion:
        index < ordinary.length || index - ordinary.length < failed
          ? 'success'
          : index - ordinary.length === failed
            ? 'failure'
            : 'skipped',
      steps:
        name === 'SDK (validated candidate)'
          ? [
              ['Require successful jobs and evidence for one SDK tarball', -150, -140],
              ['Verify the packed SDK and write its CI receipt', -139, -120],
              ['Save verified SDK tarball and receipt', -119, -110],
            ].map(([name, from, to]) => ({
              name,
              status: 'completed',
              conclusion: 'success',
              started_at: iso(from),
              completed_at: iso(to),
            }))
          : [],
    }));
    if (fault === 'core failed') jobs[2].conclusion = 'failure';
    if (fault === 'producer failed') jobs[ordinary.length - 1].conclusion = 'failure';
    if (fault === 'skipped upload') jobs[ordinary.length - 1].steps[2].conclusion = 'skipped';
    if (fault === 'unexpected failure') jobs.at(-1).name = 'unreviewed job';
    if (fault === 'wrong job attempt') jobs[1].run_attempt = 2;
    if (fault === 'missing jobs') jobs.pop();
    if (fault === 'duplicate job') jobs[7].id = 1;
    if (fault === 'duplicate job name') jobs[7].name = jobs[0].name;
    let downloads = 0;
    let readLatest = 0;
    return {
      get downloads() {
        return downloads;
      },
      async getJson(url) {
        assert.ok([runPath, `${runPath}/attempts/1`].includes(url));
        if (url === runPath) readLatest++;
        return { ...run, ...(fault === 'new attempt' && readLatest > 1 && { run_attempt: 2 }) };
      },
      async getPage(url) {
        const target = new URL(url);
        if (target.pathname.endsWith('/jobs')) {
          const page = Number(target.searchParams.get('page'));
          target.searchParams.set('page', String(page + 1));
          return {
            data: { total_count: jobs.length, jobs: jobs.slice((page - 1) * 5, page * 5) },
            link:
              page * 5 < jobs.length && fault !== 'missing page' ? `<${target}>; rel="next"` : null,
          };
        }
        assert.equal(target.pathname, `/repos/${repo.full_name}/actions/runs/77/artifacts`);
        assert.equal(target.searchParams.get('name'), 'sdk-release-77-1');
        return {
          data: {
            total_count: 1,
            artifacts: [
              {
                id: 88,
                name: 'sdk-release-77-1',
                expired: false,
                digest: `sha256:${digest(zip)}`,
                size_in_bytes: zip.length,
                created_at: iso(fault === 'wrong upload window' ? -95 : -115),
                expires_at: iso(3600),
                workflow_run: {
                  id: runId,
                  head_sha: sha,
                  head_branch: 'main',
                  repository_id: repo.id,
                  head_repository_id: repo.id,
                },
              },
            ],
          },
          link: null,
        };
      },
      async getBytes(url) {
        assert.equal(url, `${base}/artifacts/88/zip`);
        downloads++;
        return fault === 'corrupt ZIP' ? Buffer.from('wrong bytes') : zip;
      },
    };
  }
  for (const failed of [0, 1, 2]) {
    const transport = mock({ failed });
    const result = await verifyCompletedCiArtifact(event, transport);
    assert.equal(result.producerRunConclusion, 'failure');
    assert.equal(result.scope, 'ordinary-sdk-ci');
    assert.deepEqual(result.releaseJobs[failed], { name: release[failed], conclusion: 'failure' });
    assert.equal(result.version, version);
    assert.equal(result.tarballSha256, receipt.sha256);
    assert.equal(result.archiveSha256, digest(zip));
    assert.equal(transport.downloads, 1);
  }
  const withPublisher = await verifyCompletedCiArtifact(
    event,
    mock({ failed: 3, withPublisher: true }),
  );
  assert.deepEqual(withPublisher.releaseJobs.at(-1), {
    name: 'Publish continuous SDK',
    conclusion: 'failure',
  });
  for (const [fault, message] of [
    ['core failed', /ordinary SDK CI job did not succeed/],
    ['producer failed', /ordinary SDK CI job did not succeed/],
    ['skipped upload', /Missing successful SDK artifact proof step/],
    ['missing jobs', /job names are incomplete/],
    ['wrong job attempt', /mixes jobs or attempts/],
    ['duplicate job', /Duplicate or missing/],
    ['missing page', /pagination links/],
    ['unexpected failure', /unreviewed job/],
    ['duplicate job name', /mixes jobs or attempts/],
    ['wrong upload window', /does not match its successful upload/],
  ]) {
    const transport = mock({ fault });
    await assert.rejects(verifyCompletedCiArtifact(event, transport), message);
    assert.equal(transport.downloads, 0);
  }
  await assert.rejects(
    verifyCompletedCiArtifact(event, mock({ fault: 'new attempt' })),
    /different workflow run or attempt/,
  );
  await assert.rejects(
    verifyCompletedCiArtifact(event, mock({ fault: 'corrupt ZIP' })),
    /archive digest mismatch/,
  );
  const transport = mock();
  const publisher = githubReleaseReader({ ...transport, selectRun: () => ({ runId, attempt }) });
  await assert.rejects(
    publisher.readVerifiedArtifact({
      repository: repo.full_name,
      workflow: run.path,
      ref: 'refs/heads/main',
      sha,
    }),
    /Unverified canonical SDK CI run/,
  );
  assert.equal(transport.downloads, 0);
});

test('the CI receipt is written for a public canonical push and not for a fork push', (t) => {
  const sample = packageFixture();
  t.after(() => rmSync(sample.root, { force: true, recursive: true }));
  const input = join(sample.root, 'cli-pack');
  mkdirSync(input);
  copyFileSync(sample.tarball, join(input, 'sdk.tgz'));
  const sha = 'b'.repeat(40);
  const script = new URL('./sdk-ci-artifact.mjs', import.meta.url).pathname;
  const run = (name, repo, repository = canonicalRepository.full_name) => {
    const eventPath = join(sample.root, `${name}-event.json`);
    writeFileSync(
      eventPath,
      JSON.stringify({ ref: 'refs/heads/main', after: sha, deleted: false, repository: repo }),
    );
    return spawnSync(process.execPath, [script, 'prepare', input, join(sample.root, name)], {
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH,
        GITHUB_EVENT_PATH: eventPath,
        GITHUB_EVENT_NAME: 'push',
        GITHUB_REPOSITORY: repository,
        GITHUB_REF: 'refs/heads/main',
        GITHUB_SHA: sha,
        GITHUB_RUN_ID: '77',
        GITHUB_RUN_ATTEMPT: '1',
      },
    });
  };
  const publicRun = run('public', { ...canonicalRepository, private: false });
  assert.equal(publicRun.status, 0, publicRun.stderr);
  assert.equal(JSON.parse(publicRun.stdout).sha, sha);
  const forkRun = run('fork', { id: 1, full_name: 'fork/sdk', private: false });
  assert.equal(forkRun.status, 1);
  assert.match(forkRun.stderr, /Unexpected SDK CI artifact command or GitHub context/);
});
