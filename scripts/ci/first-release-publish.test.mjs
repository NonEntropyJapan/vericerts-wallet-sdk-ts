import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { digest } from '../packed-consumer/archive.mjs';
import { fixture as packageFixture } from '../packed-consumer/artifact-fixtures.mjs';
import { packageName } from '../release-plan.mjs';
import { npmReleaseReader } from '../release-readers.mjs';
import { firstReleaseDispatch, npmTarballPublisher } from './first-release-publish.mjs';

const repository = 'NonEntropyJapan/vericerts-wallet-sdk-ts';
const api = `https://api.github.com/repos/${repository}`;
const workflow = '.github/workflows/sdk-publish.yml';
const publisherRef = 'refs/heads/main';
const version = '0.1.2';

function fixture(t) {
  const pack = packageFixture();
  t.after(() => rmSync(pack.root, { force: true, recursive: true }));
  const pkg = join(pack.packageRoot, 'package.json');
  writeFileSync(pkg, JSON.stringify({ ...JSON.parse(readFileSync(pkg)), version }));
  const bomPath = join(pack.packageRoot, 'sbom/sdk.cdx.json');
  const bom = JSON.parse(readFileSync(bomPath));
  bom.metadata.component.version = version;
  writeFileSync(bomPath, JSON.stringify(bom));
  pack.repack();
  const bytes = readFileSync(pack.tarball);
  const sha256 = digest(bytes);
  const integrity = `sha512-${digest(bytes, 'sha512', 'base64')}`;
  const workspace = join(pack.root, 'publisher');
  mkdirSync(join(workspace, '.github/workflows'), { recursive: true });
  const git = (...args) =>
    execFileSync(
      'git',
      [
        '-C',
        workspace,
        '-c',
        'user.name=SDK fixture',
        '-c',
        'user.email=fixture@example.invalid',
        ...args,
      ],
      { encoding: 'utf8' },
    ).trim();
  git('init', '-q', '-b', 'main');
  git('commit', '-qm', 'Approved SDK source', '--allow-empty');
  const sha = git('rev-parse', 'HEAD');
  writeFileSync(join(workspace, workflow), 'name: SDK Publish fixture\n');
  git('add', workflow);
  git('commit', '-qm', 'Add publisher workflow');
  const workflowSha = git('rev-parse', 'HEAD');

  const runId = 64;
  const attempt = 2;
  const readbackRunId = 65;
  const artifactId = 66;
  const repo = {
    full_name: repository,
    id: 12,
    private: true,
    default_branch: 'main',
  };
  const producer = '.github/workflows/ci.yml';
  writeFileSync(
    join(pack.root, 'receipt.json'),
    JSON.stringify({
      repository,
      workflow: producer,
      ref: publisherRef,
      sha,
      runId,
      attempt,
      version,
      sha256,
      integrity,
    }),
  );
  execFileSync('zip', ['-q', 'ci.zip', 'receipt.json', 'sdk.tgz'], {
    cwd: pack.root,
  });
  const archive = readFileSync(join(pack.root, 'ci.zip'));
  const approval = {
    repositoryId: repo.id,
    sha,
    runId,
    attempt,
    readbackRunId,
    artifactId,
    version,
    sha256,
    archiveSha256: digest(archive),
    integrity,
  };
  const event = { repository: repo, inputs: { 'approved-sha': sha } };
  const env = {
    GITHUB_EVENT_NAME: 'workflow_dispatch',
    GITHUB_REPOSITORY: repository,
    GITHUB_REPOSITORY_ID: '12',
    GITHUB_REF: publisherRef,
    GITHUB_REF_PROTECTED: 'true',
    GITHUB_WORKFLOW_REF: `${repository}/${workflow}@${publisherRef}`,
    GITHUB_SHA: workflowSha,
    GITHUB_WORKFLOW_SHA: workflowSha,
    GITHUB_RUN_ID: '91',
    GITHUB_RUN_NUMBER: '1',
    GITHUB_RUN_ATTEMPT: '1',
  };
  const controls = {
    main: workflowSha,
    protected: true,
    attempt,
    readbackConclusion: 'success',
    corrupt: false,
    uploadResult: 'ok',
    registryOffline: false,
    latest: '0.1.1',
    sourcePrivate: true,
  };
  const baseRun = {
    repository: repo,
    head_repository: repo,
    head_sha: sha,
    head_branch: 'main',
    status: 'completed',
    conclusion: 'success',
  };
  let uploads = 0;
  const getJson = (url) => {
    assert.ok(url.startsWith(api));
    const endpoint = url.slice(api.length);
    switch (endpoint) {
      case '/branches/main':
        return {
          name: 'main',
          protected: controls.protected,
          commit: { sha: controls.main },
        };
      case `/actions/runs/${runId}`:
        return {
          ...baseRun,
          id: runId,
          run_attempt: controls.attempt,
          path: producer,
          event: 'push',
          head_repository: { ...repo, private: controls.sourcePrivate },
        };
      case `/actions/runs/${readbackRunId}`:
        return {
          ...baseRun,
          id: readbackRunId,
          path: '.github/workflows/sdk-artifact-check.yml',
          event: 'workflow_run',
          conclusion: controls.readbackConclusion,
        };
      case `/actions/runs/${runId}/artifacts?name=sdk-release-${runId}-${attempt}&per_page=100`:
        return {
          total_count: 1,
          artifacts: [
            {
              name: `sdk-release-${runId}-${attempt}`,
              id: artifactId,
              expired: false,
              size_in_bytes: archive.length,
              digest: `sha256:${digest(archive)}`,
            },
          ],
        };
      default:
        return assert.fail(`Unexpected fixture endpoint: ${endpoint}`);
    }
  };
  const transport = {
    getJson,
    getBytes(url) {
      assert.equal(url, `${api}/actions/artifacts/${artifactId}/zip`);
      return controls.corrupt ? Buffer.alloc(archive.length) : archive;
    },
  };
  const registry = new Map([['0.1.1', { version: '0.1.1', integrity: 'fixture baseline' }]]);
  const release = {
    npm: npmReleaseReader({
      getJson(url) {
        assert.equal(url, `https://registry.npmjs.org/${encodeURIComponent(packageName)}`);
        if (controls.registryOffline) throw new Error('Registry unavailable');
        return {
          name: packageName,
          'dist-tags': { latest: controls.latest },
          versions: Object.fromEntries(
            Array.from(registry, ([version, item]) => [
              version,
              { name: packageName, version, dist: { integrity: item.integrity } },
            ]),
          ),
        };
      },
    }),
    publish(candidate) {
      assert.deepEqual(candidate, {
        name: packageName,
        version,
        tag: 'latest',
        bytes,
      });
      uploads++;
      if (controls.uploadResult === 'unknown') throw new Error('Mock connection lost');
      registry.set(version, { version, integrity });
      controls.latest = version;
      if (controls.uploadResult === 'ack-lost') throw new Error('Mock acknowledgement lost');
    },
  };
  return {
    ports: { workspace, env, event, transport, approval, release },
    git,
    controls,
    registry,
    get uploads() {
      return uploads;
    },
  };
}

test('exact CI attempt and registry are verified without an upload port', async (t) => {
  const f = fixture(t);
  const result = await firstReleaseDispatch({
    ...f.ports,
    release: { npm: f.ports.release.npm },
  });
  assert.deepEqual(result, { action: 'not-observed', version, sha256: f.ports.approval.sha256 });
  assert.equal(f.uploads, 0);
});

test('only the pinned bytes are sent and a later run only verifies published integrity', async (t) => {
  const f = fixture(t);
  assert.equal((await firstReleaseDispatch(f.ports)).action, 'published');
  assert.equal(
    (
      await firstReleaseDispatch({
        ...f.ports,
        env: { ...f.ports.env, GITHUB_RUN_NUMBER: '2' },
      })
    ).action,
    'already-verified',
  );
  assert.equal(f.uploads, 1);
});

test('a lost upload acknowledgement is resolved through registry readback', async (t) => {
  const f = fixture(t);
  f.controls.uploadResult = 'ack-lost';
  assert.equal((await firstReleaseDispatch(f.ports)).action, 'already-verified');
  assert.equal(f.uploads, 1);
});

test('an unknown result with no visible version never resends on rerun or fresh dispatch', async (t) => {
  const f = fixture(t);
  f.controls.uploadResult = 'unknown';
  await assert.rejects(firstReleaseDispatch(f.ports), /inspect registry without resending/);
  for (const patch of [{ GITHUB_RUN_ATTEMPT: '2' }, { GITHUB_RUN_NUMBER: '2' }]) {
    await assert.rejects(
      firstReleaseDispatch({
        ...f.ports,
        env: { ...f.ports.env, ...patch },
      }),
      /only reconcile/,
    );
  }
  assert.equal(f.uploads, 1);
});

test('reject a tag, wrong approval and any subsequent SDK change before external reads', async (t) => {
  const f = fixture(t);
  const { env, event } = f.ports;
  const transport = {
    getJson: () => assert.fail('Untrusted checkout reached GitHub'),
  };
  await assert.rejects(
    firstReleaseDispatch({
      ...f.ports,
      env: { ...env, GITHUB_REF: 'refs/tags/v0.1.2' },
      transport,
    }),
    /protected main dispatch/,
  );
  await assert.rejects(
    firstReleaseDispatch({
      ...f.ports,
      event: { ...event, inputs: { 'approved-sha': 'a'.repeat(40) } },
      transport,
    }),
    /protected main dispatch/,
  );
  writeFileSync(join(f.ports.workspace, 'SDK.ts'), 'export {};\n');
  f.git('add', 'SDK.ts');
  f.git('commit', '-qm', 'Unapproved SDK change', '--amend');
  const changed = f.git('rev-parse', 'HEAD');
  await assert.rejects(
    firstReleaseDispatch({
      ...f.ports,
      env: { ...env, GITHUB_SHA: changed, GITHUB_WORKFLOW_SHA: changed },
      transport,
    }),
    /reviewed release workflow/,
  );
});

test('producer change, wrong digest, lost protection and readback failure block release', async (t) => {
  const f = fixture(t);
  for (const [key, value, error] of [
    ['attempt', 3, /Unverified canonical SDK CI run/],
    ['sourcePrivate', false, /canonical private repository/],
    ['readbackConclusion', 'failure', /readback is not confirmed/],
    ['corrupt', true, /archive digest mismatch/],
    ['protected', false, /Protected SDK main moved/],
    ['main', 'f'.repeat(40), /Protected SDK main moved/],
  ]) {
    const original = f.controls[key];
    f.controls[key] = value;
    await assert.rejects(firstReleaseDispatch(f.ports), error);
    f.controls[key] = original;
  }
  assert.equal(f.uploads, 0);
});

test('a different digest, wrong latest or unreadable registry blocks the upload', async (t) => {
  const f = fixture(t);
  f.controls.registryOffline = true;
  await assert.rejects(firstReleaseDispatch(f.ports), /Registry unavailable/);
  f.controls.registryOffline = false;
  f.registry.set('0.1.0', { version: '0.1.0', integrity: 'fixture prior version' });
  f.controls.latest = '0.1.0';
  await assert.rejects(firstReleaseDispatch(f.ports), /differs from the first-release baseline/);
  const anotherDigest = `sha512-${digest('other bytes', 'sha512', 'base64')}`;
  f.registry.set(version, { version, integrity: anotherDigest });
  f.controls.latest = version;
  await assert.rejects(firstReleaseDispatch(f.ports), /different digest or latest tag/);
  f.registry.set(version, { version, integrity: f.ports.approval.integrity });
  f.controls.latest = '0.1.1';
  await assert.rejects(firstReleaseDispatch(f.ports), /different digest or latest tag/);
  assert.equal(f.uploads, 0);
});

test('any later stable or prerelease version blocks upload even if latest still points back', async (t) => {
  const f = fixture(t);
  for (const higher of ['0.1.3', '0.1.3-next.1', '1.0.0']) {
    f.registry.set(higher, { version: higher, integrity: 'irrelevant' });
    await assert.rejects(firstReleaseDispatch(f.ports), /higher SDK version/);
    f.registry.delete(higher);
  }
  assert.equal(f.uploads, 0);
});

test('npm upload passes only the approved tarball and isolated OIDC configuration', () => {
  const env = {
    SDK_FIRST_RELEASE_ENABLE_WRITES: 'false',
    GITHUB_ACTIONS: 'true',
    RUNNER_ENVIRONMENT: 'github-hosted',
    GITHUB_RUN_NUMBER: '1',
    GITHUB_RUN_ATTEMPT: '1',
    ACTIONS_ID_TOKEN_REQUEST_URL: 'https://fixture.invalid/id-token',
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'fixture-oidc-token',
    GH_TOKEN: 'fixture-github-token',
    NODE_AUTH_TOKEN: 'fixture-npm-token',
    NPM_CONFIG_REGISTRY: 'https://fixture.invalid/registry',
  };
  const bytes = Buffer.from('approved tarball byte fixture');
  const calls = [];
  const run = (command, args, options) => {
    assert.equal(command, 'npm');
    const scoped = options.env;
    assert.equal(scoped.GH_TOKEN, undefined);
    assert.equal(scoped.NODE_AUTH_TOKEN, undefined);
    assert.equal(scoped.NPM_CONFIG_REGISTRY, undefined);
    assert.equal(scoped.ACTIONS_ID_TOKEN_REQUEST_TOKEN, env.ACTIONS_ID_TOKEN_REQUEST_TOKEN);
    calls.push(args[0]);
    if (args[0] === '--version') return '11.12.1\n';
    assert.deepEqual(readFileSync(args[1]), bytes);
    assert.deepEqual(args.slice(2, 6), [
      '--tag',
      'latest',
      '--ignore-scripts',
      '--registry=https://registry.npmjs.org/',
    ]);
  };
  assert.throws(() => npmTarballPublisher(env, run), /explicitly enabled/);
  const enabled = { ...env, SDK_FIRST_RELEASE_ENABLE_WRITES: 'true' };
  assert.throws(
    () => npmTarballPublisher({ ...enabled, RUNNER_ENVIRONMENT: 'self-hosted' }, run),
    /GitHub-hosted/,
  );
  assert.throws(
    () => npmTarballPublisher({ ...enabled, GITHUB_RUN_ATTEMPT: '2' }, run),
    /first attempt/,
  );
  const npm = npmTarballPublisher(enabled, run);
  assert.throws(() => npm({ name: packageName, version, tag: 'next', bytes }), /Unexpected/);
  npm({ name: packageName, version, tag: 'latest', bytes });
  assert.deepEqual(calls, ['--version', 'publish']);
});
