import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { packageName } from '../release-plan.mjs';
import { npmReleaseReader } from '../release-readers.mjs';
import {
  changelogSection,
  npmPreflight,
  npmPublishDiagnostics,
  npmPublishFailure,
  parseVersion,
  publishRelease,
  publishTarball,
  readVerifiedCiTarball,
  releaseChannel,
  repository,
  requireMainDispatch,
  resolveDryRun,
  runReleaseChecks,
  supportsTrustedPublishing,
  verifyPublished,
} from './sdk-release.mjs';

const sha = 'a'.repeat(40);
const script = fileURLToPath(new URL('./sdk-release.mjs', import.meta.url));
const sri = (text) => `sha512-${createHash('sha512').update(text).digest('base64')}`;

const mainEnv = (version = '0.2.0', overrides = {}) => ({
  GITHUB_REPOSITORY: repository,
  GITHUB_EVENT_NAME: 'workflow_dispatch',
  GITHUB_REF: 'refs/heads/main',
  GITHUB_SHA: sha,
  SDK_RELEASE_VERSION: version,
  ...overrides,
});

const files = {
  'package.json': JSON.stringify({ name: packageName, version: '0.2.0' }),
  'CHANGELOG.md':
    '# Changelog\n\n## Unreleased\n\n- next\n\n## 0.2.0 - 2026-12-20\n\n- Added x.\n\n## 0.1.2 - 2026-12-04\n\n- Old.\n',
};

// A GitHub API double: main at `sha`, no tags unless listed.
function fakeGithub({ tags = [], mainSha = sha } = {}) {
  const calls = [];
  const github = async (method, path, body) => {
    calls.push({ method, path, body });
    if (method === 'GET' && path === '/git/ref/heads/main')
      return { status: 200, body: { object: { sha: mainSha } } };
    const tag = /^\/git\/ref\/tags\/(.+)$/.exec(path)?.[1];
    if (method === 'GET' && tag)
      return tags.includes(tag) ? { status: 200, body: {} } : { status: 404, body: null };
    if (method === 'POST' && path === '/git/tags')
      return { status: 201, body: { sha: 'b'.repeat(40) } };
    if (method === 'POST' && path === '/git/refs') return { status: 201, body: {} };
    if (method === 'POST' && path === '/releases') return { status: 201, body: {} };
    throw new Error(`Unexpected ${method} ${path}`);
  };
  github.calls = calls;
  return github;
}

// The real npm reader over a canned packument.
function fakeRegistry(versions) {
  return npmReleaseReader({
    async getJson() {
      return {
        name: packageName,
        versions: Object.fromEntries(
          versions.map((version) => [
            version,
            { name: packageName, version, dist: { integrity: sri(version) } },
          ]),
        ),
        'dist-tags': { latest: versions.at(-1) },
      };
    },
  }).readRegistry;
}

function ports(overrides = {}) {
  const tarball = Buffer.from('tarball');
  const state = { tarballReads: 0 };
  return {
    state,
    env: mainEnv(),
    readFile: (name) => files[name],
    github: fakeGithub(),
    readRegistry: fakeRegistry(['0.1.1', '0.1.2']),
    async readCiTarball() {
      state.tarballReads += 1;
      return {
        bytes: tarball,
        runId: 7,
        evidence: { version: '0.2.0', tarballSha256: 'c'.repeat(64), integrity: sri('0.2.0') },
      };
    },
    ...overrides,
  };
}

test('all checks pass for the main HEAD and return the verified tarball', async () => {
  const input = ports();
  const release = await runReleaseChecks(input);
  assert.equal(release.version, '0.2.0');
  assert.equal(release.sha, sha);
  assert.equal(release.channel, 'latest');
  assert.equal(release.notes, '- Added x.');
  assert.equal(release.tarball.toString(), 'tarball');
});

test('fails when package.json differs from the requested version', async () => {
  const input = ports({ env: mainEnv('0.2.1') });
  await assert.rejects(
    runReleaseChecks(input),
    /package\.json version 0\.2\.0 differs from the requested version 0\.2\.1/,
  );
  assert.equal(input.state.tarballReads, 0);
});

test('fails when the tag already exists', async () => {
  const input = ports({ github: fakeGithub({ tags: ['v0.2.0'] }) });
  await assert.rejects(runReleaseChecks(input), /Tag v0\.2\.0 already exists/);
  assert.equal(input.state.tarballReads, 0);
});

test('fails when npm already has the version (0.1.2)', async () => {
  const input = ports({
    env: mainEnv('0.1.2'),
    readFile: (name) =>
      name === 'package.json'
        ? JSON.stringify({ name: packageName, version: '0.1.2' })
        : files[name],
  });
  await assert.rejects(
    runReleaseChecks(input),
    new RegExp(`npm already has ${packageName}@0\\.1\\.2`),
  );
  assert.equal(input.state.tarballReads, 0);
});

test('fails from any ref other than main', () => {
  assert.throws(
    () =>
      requireMainDispatch(
        mainEnv('0.2.0', { GITHUB_REF: 'refs/heads/chore/98-sdk-release-workflow' }),
      ),
    /only from a workflow_dispatch on refs\/heads\/main/,
  );
  assert.throws(() => requireMainDispatch(mainEnv('0.2.0', { GITHUB_EVENT_NAME: 'push' })));
  assert.throws(() => requireMainDispatch(mainEnv('0.2.0', { GITHUB_REPOSITORY: 'other/repo' })));
});

test('the script itself exits non-zero on a branch before any network use', () => {
  const result = spawnSync(process.execPath, [script, 'check'], {
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH,
      ...mainEnv('0.2.0', { GITHUB_REF: 'refs/heads/feature' }),
      GH_TOKEN: 'unused',
    },
  });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /only from a workflow_dispatch on refs\/heads\/main/);
});

test('fails when the changelog has no heading for the version', async () => {
  const input = ports({
    readFile: (name) =>
      name === 'CHANGELOG.md' ? '# Changelog\n\n## Unreleased\n\n- x\n' : files[name],
  });
  await assert.rejects(runReleaseChecks(input), /no "## 0\.2\.0" heading/);
  assert.throws(() => changelogSection('## 0.2.0\n\n## 0.1.2\n- x\n', '0.2.0'), /empty/);
  assert.equal(
    changelogSection('## [0.2.0] - 2026-12-20\n- a\n- b\n## 0.1.2\n', '0.2.0'),
    '- a\n- b',
  );
  assert.throws(() => changelogSection('## 10.2.0\n- a\n', '0.2.0'), /no "## 0\.2\.0" heading/);
});

test('fails when main moved after the dispatch', async () => {
  const input = ports({ github: fakeGithub({ mainSha: 'd'.repeat(40) }) });
  await assert.rejects(runReleaseChecks(input), /main is now d{40}/);
});

test('fails when the CI tarball is another version', async () => {
  const input = ports({
    async readCiTarball() {
      return { bytes: Buffer.alloc(1), runId: 1, evidence: { version: '0.1.2' } };
    },
  });
  await assert.rejects(runReleaseChecks(input), /SDK CI tarball is 0\.1\.2, expected 0\.2\.0/);
});

test('version syntax and channel', () => {
  assert.equal(parseVersion('0.2.0'), '0.2.0');
  assert.equal(parseVersion('1.0.0-rc.1'), '1.0.0-rc.1');
  for (const bad of ['v0.2.0', '0.2', '01.2.3', '0.2.0 ', '0.2.0+build', '', undefined])
    assert.throws(() => parseVersion(bad), /Invalid version/);
  assert.equal(releaseChannel('0.2.0'), 'latest');
  assert.equal(releaseChannel('0.3.0-rc.1'), 'next');
});

function ciRuns(runs) {
  return async (method, path) => {
    assert.equal(method, 'GET');
    assert.match(path, new RegExp(`head_sha=${sha}&event=push&branch=main`));
    return { status: 200, body: { workflow_runs: runs } };
  };
}

test('the newest CI run for the SHA must have succeeded', async () => {
  const base = { head_sha: sha, status: 'completed', repository: {} };
  const run = (id, conclusion) => ({ ...base, id, conclusion });
  const verify = async () => assert.fail('artifact must not be read');
  await assert.rejects(
    readVerifiedCiTarball({ github: ciRuns([run(1, 'success'), run(2, 'failure')]), sha, verify }),
    /run 2 .* not success/,
  );
  await assert.rejects(
    readVerifiedCiTarball({
      github: ciRuns([{ ...run(3, null), status: 'in_progress' }]),
      sha,
      verify,
    }),
    /in_progress/,
  );
  await assert.rejects(readVerifiedCiTarball({ github: ciRuns([]), sha, verify }), /No SDK CI run/);
});

// The real preflight runs `npm --version`; tests inject their own.
const runPublish = (args) => publishRelease({ preflight: () => {}, warn: () => {}, ...args });

function recordingPublish() {
  const calls = [];
  return Object.assign((call) => calls.push(call), { calls });
}

const release = {
  version: '0.2.0',
  sha,
  channel: 'latest',
  notes: '- Added x.',
  tarball: '/tmp/sdk.tgz',
  integrity: sri('0.2.0'),
};

test('a dry run only runs npm publish --dry-run: no tag, no Release', async () => {
  for (const dryRun of [true, undefined, 'false', 'true']) {
    const github = fakeGithub();
    const publish = recordingPublish();
    const result = await runPublish({ release, dryRun, github, env: {}, publish });
    assert.equal(result.published, false);
    assert.equal(github.calls.length, 0);
    assert.deepEqual(publish.calls, [
      { tarball: '/tmp/sdk.tgz', tag: 'latest', dryRun: true, env: {} },
    ]);
  }
});

test('a real run tags, publishes, verifies, then creates the Release, in that order', async () => {
  const order = [];
  const github = async (method, path, body) => {
    order.push(`${method} ${path}`);
    return fakeGithub()(method, path, body);
  };
  const result = await runPublish({
    release,
    dryRun: false,
    github,
    env: {},
    publish: ({ dryRun, tag }) => order.push(`npm ${tag} dry=${dryRun}`),
    verify: async () => order.push('verify'),
  });
  assert.equal(result.published, true);
  assert.deepEqual(order, [
    'GET /git/ref/heads/main',
    'POST /git/tags',
    'POST /git/refs',
    'npm latest dry=false',
    'verify',
    'POST /releases',
  ]);
});

test('an unverified upload creates no Release; a CLI error after upload is accepted', async () => {
  const github = fakeGithub();
  await assert.rejects(
    runPublish({
      release,
      dryRun: false,
      github,
      env: {},
      publish: () => {
        throw new Error('boom');
      },
      verify: async () => {
        throw new Error('npm does not serve it');
      },
    }),
    /npm does not serve it; npm publish failed: boom/,
  );
  assert.equal(
    github.calls.some(({ path }) => path === '/releases'),
    false,
  );

  const accepted = fakeGithub();
  await runPublish({
    release,
    dryRun: false,
    github: accepted,
    env: {},
    publish: () => {
      throw new Error('timeout after upload');
    },
    verify: async () => {},
  });
  assert.equal(accepted.calls.at(-1).path, '/releases');
});

test('a pre-release is published to next and marked as a pre-release', async () => {
  const github = fakeGithub();
  const publish = recordingPublish();
  await runPublish({
    release: { ...release, version: '0.3.0-rc.1', channel: 'next' },
    dryRun: false,
    github,
    env: {},
    publish,
    verify: async () => {},
  });
  assert.equal(publish.calls[0].tag, 'next');
  const created = github.calls.find(({ path }) => path === '/releases').body;
  assert.equal(created.prerelease, true);
  assert.equal(created.make_latest, 'false');
});

test('a real run stops before tagging when main moved during the approval wait', async () => {
  const github = fakeGithub({ mainSha: 'e'.repeat(40) });
  const publish = recordingPublish();
  await assert.rejects(
    runPublish({ release, dryRun: false, github, env: {}, publish }),
    /main is now/,
  );
  assert.equal(publish.calls.length, 0);
  assert.equal(
    github.calls.some(({ method }) => method === 'POST'),
    false,
  );
});

test('npm CLI must support Trusted Publishing', () => {
  for (const [version, ok] of [
    ['11.5.1', true],
    ['11.6.0', true],
    ['12.0.0', true],
    ['11.5.0', false],
    ['10.9.2', false],
    ['garbage', false],
  ])
    assert.equal(supportsTrustedPublishing(version), ok, version);
});

test('npm dry run never receives the OIDC token; a real publish does', () => {
  const env = {
    PATH: process.env.PATH,
    GITHUB_ACTIONS: 'true',
    ACTIONS_ID_TOKEN_REQUEST_URL: 'https://token.invalid',
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'secret',
  };
  const seen = [];
  const run = (_command, args, options) => {
    seen.push({ args, env: options.env });
    return args[0] === '--version' ? '11.6.0\n' : '';
  };
  publishTarball({ tarball: 't.tgz', tag: 'latest', dryRun: true, env, run });
  const dry = seen.at(-1);
  assert.ok(dry.args.includes('--dry-run'));
  assert.ok(!dry.args.includes('--provenance'));
  assert.equal(dry.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN, undefined);

  publishTarball({ tarball: 't.tgz', tag: 'next', dryRun: false, env, run });
  const real = seen.at(-1);
  assert.ok(!real.args.includes('--dry-run'));
  assert.ok(real.args.includes('--provenance'));
  assert.deepEqual(real.args.slice(0, 4), ['publish', 't.tgz', '--tag', 'next']);
  assert.equal(real.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN, 'secret');
});

test('a real npm publish receives the provenance context; a dry run does not', () => {
  const names = [
    'GITHUB_SERVER_URL',
    'GITHUB_REPOSITORY',
    'GITHUB_REPOSITORY_ID',
    'GITHUB_REPOSITORY_OWNER_ID',
    'GITHUB_WORKFLOW_REF',
    'GITHUB_EVENT_NAME',
    'GITHUB_REF',
    'GITHUB_SHA',
    'GITHUB_RUN_ID',
    'GITHUB_RUN_ATTEMPT',
    'RUNNER_ENVIRONMENT',
  ];
  const env = {
    PATH: process.env.PATH,
    ACTIONS_ID_TOKEN_REQUEST_URL: 'https://token.invalid',
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'secret',
    GITHUB_TOKEN: 'unrelated',
    ...Object.fromEntries(names.map((name) => [name, `value-of-${name}`])),
    GITHUB_RUN_ID: '',
  };
  const seen = [];
  const run = (_command, args, options) => seen.push({ args, env: options.env });
  publishTarball({ tarball: 't.tgz', tag: 'latest', dryRun: true, env, run });
  for (const name of names) assert.equal(seen.at(-1).env[name], undefined, name);

  publishTarball({ tarball: 't.tgz', tag: 'latest', dryRun: false, env, run });
  const real = seen.at(-1).env;
  for (const name of names.filter((n) => n !== 'GITHUB_RUN_ID'))
    assert.equal(real[name], `value-of-${name}`, name);
  assert.equal('GITHUB_RUN_ID' in real, false);
  assert.equal(real.GITHUB_TOKEN, undefined);
});

test('a failed npm publish reports exit code and stderr without leaking any credential', async () => {
  const token = 'fixture-oidc-secret-value';
  const url = 'https://token.invalid/?audience=secret-audience';
  const jwt = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl';
  const env = {
    PATH: process.env.PATH,
    ACTIONS_ID_TOKEN_REQUEST_URL: url,
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: token,
  };
  const run = (_command, args, options) => {
    assert.deepEqual(options.stdio, ['ignore', 'inherit', 'pipe']);
    throw Object.assign(new Error(`Command failed: npm ${args.join(' ')} ${token}`), {
      status: 1,
      stderr: [
        'npm error code E422',
        `npm error OIDC ${url} answered ${token}`,
        `npm error Authorization: Bearer ${jwt}`,
        '::add-mask::injected',
      ].join('\n'),
    });
  };
  let message;
  try {
    publishTarball({ tarball: 't.tgz', tag: 'latest', dryRun: false, env, run });
  } catch (error) {
    message = error.message;
  }
  assert.match(message, /^npm publish failed \(exit code 1\); npm stderr:/);
  assert.match(message, /npm error code E422/);
  for (const secret of [token, jwt, 'secret-audience', 'Bearer eyJ'])
    assert.equal(message.includes(secret), false, secret);
  assert.equal(message.includes('Command failed'), false);
  assert.equal(/^::/m.test(message), false);

  // The same failure is logged even when the registry later shows the upload.
  const warnings = [];
  await runPublish({
    release,
    dryRun: false,
    github: fakeGithub(),
    env,
    publish: () => publishTarball({ tarball: 't.tgz', tag: 'latest', dryRun: false, env, run }),
    verify: async () => {},
    warn: (text) => warnings.push(text),
  });
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /exit code 1/);
  assert.equal(warnings[0].includes(token), false);

  const killed = Object.assign(new Error('timed out'), { signal: 'SIGTERM' });
  assert.throws(
    () =>
      publishTarball({
        tarball: 't.tgz',
        tag: 'latest',
        dryRun: false,
        env,
        run: () => {
          throw killed;
        },
      }),
    /\(signal SIGTERM\); npm wrote nothing to stderr/,
  );
});

test('a failed npm publish error and the diagnostics carry masked stdout and stderr', () => {
  const secret = 'fixture-oidc-secret-value';
  const answer = {
    status: 1,
    signal: null,
    stdout: `{"error":{"code":"E403","detail":"${secret}"}}\n::add-mask::injected`,
    stderr: 'npm error code E403',
  };
  const message = npmPublishFailure(answer, 'npm publish failed', [secret]).message;
  assert.match(
    message,
    /^npm publish failed \(exit code 1\); npm stderr:\n {4}npm error code E403/,
  );
  assert.match(message, /\nnpm stdout:\n {4}\{"error":\{"code":"E403"/);
  assert.equal(message.includes(secret), false);
  assert.equal(/^::/m.test(message), false);

  // stdout alone is not mistaken for stderr, and silence stays silent.
  assert.equal(
    npmPublishFailure({ status: 2 }, 'npm publish failed').message,
    'npm publish failed (exit code 2); npm wrote nothing to stderr',
  );

  const text = npmPublishDiagnostics(answer, [secret]);
  assert.match(text, /status 1, signal none, error none/);
  assert.equal(text.includes(secret), false);
  assert.match(
    npmPublishDiagnostics({ status: null, signal: 'SIGTERM', error: { code: 'ETIMEDOUT' } }),
    /status none, signal SIGTERM, error ETIMEDOUT\)\nnpm stdout:\n {4}\(empty\)\nnpm stderr:\n {4}\(empty\)/,
  );
});

test('read-back requires the integrity and the dist-tag, retrying until npm agrees', async () => {
  const integrity = sri('0.2.0');
  let reads = 0;
  const view = (args) => {
    if (args[1] === 'dist.integrity') return `${reads++ < 2 ? 'sha512-stale' : integrity}\n`;
    return JSON.stringify({ latest: '0.2.0' });
  };
  const sleep = async () => {};
  await verifyPublished({ version: '0.2.0', channel: 'latest', integrity, view, sleep });
  assert.ok(reads >= 3);
  await assert.rejects(
    verifyPublished({
      version: '0.2.0',
      channel: 'next',
      integrity,
      view: (args) =>
        args[1] === 'dist.integrity' ? integrity : JSON.stringify({ latest: '0.2.0' }),
      sleep,
      attempts: 2,
    }),
    /dist-tag next is undefined/,
  );
});

test('preflight rejects an old npm CLI or a missing OIDC context', () => {
  const oidc = {
    PATH: process.env.PATH,
    GITHUB_ACTIONS: 'true',
    ACTIONS_ID_TOKEN_REQUEST_URL: 'https://token.invalid',
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'secret',
  };
  const npm = (version) => () => version;
  npmPreflight({ env: oidc, dryRun: false, run: npm('11.5.1\n') });
  npmPreflight({ env: { PATH: oidc.PATH }, dryRun: true, run: npm('11.5.1') });
  assert.throws(
    () => npmPreflight({ env: oidc, dryRun: true, run: npm('11.5.0') }),
    /11\.5\.1 or later/,
  );
  assert.throws(
    () => npmPreflight({ env: { PATH: oidc.PATH }, dryRun: false, run: npm('11.6.0') }),
    /OIDC job/,
  );
});

test('a failed preflight stops before the tag is created', async () => {
  const github = fakeGithub();
  const publish = recordingPublish();
  const preflight = () => {
    throw new Error('SDK Trusted Publishing requires npm CLI 11.5.1 or later');
  };
  await assert.rejects(
    publishRelease({ release, dryRun: false, github, env: {}, preflight, publish }),
    /11\.5\.1/,
  );
  assert.equal(github.calls.length, 0);
  assert.equal(publish.calls.length, 0);
});

test('only the approved publish job of a non-dry run may publish', () => {
  const approved = { GITHUB_JOB: 'publish', SDK_RELEASE_DRY_RUN: 'false' };
  assert.equal(resolveDryRun('publish', approved), false);
  assert.equal(resolveDryRun('npm-dry-run', approved), true);
  assert.equal(resolveDryRun('npm-dry-run', {}), true);
  for (const env of [
    {},
    { GITHUB_JOB: 'publish' },
    { GITHUB_JOB: 'publish', SDK_RELEASE_DRY_RUN: 'true' },
    { GITHUB_JOB: 'publish', SDK_RELEASE_DRY_RUN: '' },
    { GITHUB_JOB: 'check', SDK_RELEASE_DRY_RUN: 'false' },
  ])
    assert.throws(() => resolveDryRun('publish', env), /approved publish job/, JSON.stringify(env));
  for (const env of [
    { GITHUB_JOB: 'publish', SDK_RELEASE_DRY_RUN: 'False' },
    { GITHUB_JOB: 'publish', SDK_RELEASE_DRY_RUN: ' false' },
    { GITHUB_JOB: 'Publish', SDK_RELEASE_DRY_RUN: 'false' },
  ])
    assert.throws(() => resolveDryRun('publish', env), /approved publish job/);
  assert.throws(() => resolveDryRun('check', approved), /approved publish job/);
});

test('each mode fails on its own condition and only check needs a GitHub token', () => {
  const temp = mkdtempSync(join(tmpdir(), 'sdk-release-test-'));
  try {
    const run = (mode, extra = {}) =>
      spawnSync(process.execPath, [script, mode], {
        encoding: 'utf8',
        env: {
          PATH: process.env.PATH,
          RUNNER_TEMP: temp,
          ...mainEnv('0.2.0', { GITHUB_REF: 'refs/heads/feature' }),
          ...extra,
        },
      });
    const expectations = {
      audit: /only from a workflow_dispatch on refs\/heads\/main/,
      'npm-dry-run': /release\.json/,
      publish: /release\.json/,
      check: /Missing GitHub token|only from a workflow_dispatch/,
    };
    for (const [mode, message] of Object.entries(expectations)) {
      const result = run(mode);
      assert.equal(result.status, 1, mode);
      assert.match(result.stderr, message, mode);
      if (mode !== 'check') assert.doesNotMatch(result.stderr, /Missing GitHub token/, mode);
    }
    // With release files present, publish still refuses outside the approved job.
    mkdirSync(join(temp, 'sdk-release'));
    writeFileSync(join(temp, 'sdk-release', 'sdk.tgz'), 'x');
    writeFileSync(
      join(temp, 'sdk-release', 'release.json'),
      JSON.stringify({ tarballSha256: createHash('sha256').update('x').digest('hex') }),
    );
    for (const extra of [{}, { SDK_RELEASE_DRY_RUN: 'true', GITHUB_JOB: 'publish' }]) {
      const result = run('publish', extra);
      assert.equal(result.status, 1);
      assert.match(result.stderr, /approved publish job/);
    }
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
});

test('the verified CI tarball is returned with its evidence', async () => {
  const tarball = Buffer.from('sdk');
  const archive = Buffer.from('zip');
  const run = { id: 7, head_sha: sha, status: 'completed', conclusion: 'success', repository: {} };
  const transport = {
    async getBytes() {
      return archive;
    },
  };
  const digestOf = (bytes) => createHash('sha256').update(bytes).digest('hex');
  const verify = async (event, capture) => {
    assert.equal(event.workflow_run, run);
    await capture.getBytes('https://api.github.com/artifact', 1);
    return { sha, runId: 7, archiveSha256: digestOf(archive), tarballSha256: digestOf(tarball) };
  };
  const result = await readVerifiedCiTarball({
    github: ciRuns([run, { ...run, id: 3, conclusion: 'failure' }]),
    transport,
    sha,
    verify,
    decode: () => ({ bytes: tarball }),
  });
  assert.equal(result.runId, 7);
  assert.equal(result.bytes, tarball);
  await assert.rejects(
    readVerifiedCiTarball({
      github: ciRuns([run]),
      transport,
      sha,
      verify: async (_event, capture) => {
        await capture.getBytes('https://api.github.com/artifact', 1);
        return { sha, runId: 7, archiveSha256: digestOf(archive), tarballSha256: 'f'.repeat(64) };
      },
      decode: () => ({ bytes: tarball }),
    }),
    /differs from its verified evidence/,
  );
});
