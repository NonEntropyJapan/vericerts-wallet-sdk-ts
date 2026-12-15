import { execFileSync } from 'node:child_process';
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isMainModule } from '../lib/is-main-module.mjs';
import { digest } from '../packed-consumer/archive.mjs';
import { packageName } from '../release-plan.mjs';
import { decodeArtifact, npmReleaseReader } from '../release-readers.mjs';
import { githubArtifactTransport, verifyCompletedCiArtifact } from '../sdk-ci-artifact.mjs';
import { captureProductionAudit, productionAuditHasBlockers } from './production-audit.mjs';

// Manual, approval-gated SDK release (.github/workflows/sdk-release.yml).
// Every check throws on the first failure; nothing here writes anything until
// `publish` is called with the real-run environment of the approved job.

export const repository = 'NonEntropyJapan/vericerts-wallet-sdk-ts';
const ciWorkflowFile = 'ci.yml';
const mainRef = 'refs/heads/main';
const versionPattern =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const shaPattern = /^[a-f0-9]{40}$/;

function ensure(condition, message) {
  if (!condition) throw new Error(message);
}

export function parseVersion(input) {
  ensure(
    typeof input === 'string' && versionPattern.test(input),
    `Invalid version "${input}": expected MAJOR.MINOR.PATCH with an optional -prerelease`,
  );
  return input;
}

// A pre-release (any `-`) goes to `next`; a plain version goes to `latest`.
export function releaseChannel(version) {
  return version.includes('-') ? 'next' : 'latest';
}

export function requireMainDispatch(env) {
  ensure(
    env.GITHUB_REPOSITORY === repository &&
      env.GITHUB_EVENT_NAME === 'workflow_dispatch' &&
      env.GITHUB_REF === mainRef &&
      shaPattern.test(env.GITHUB_SHA ?? ''),
    `The SDK release runs only from a workflow_dispatch on ${mainRef} (got ${env.GITHUB_REF})`,
  );
  return env.GITHUB_SHA;
}

export function requirePackageVersion(manifest, version) {
  ensure(
    manifest?.name === packageName,
    `package.json name is ${manifest?.name}, expected ${packageName}`,
  );
  ensure(
    manifest.version === version,
    `package.json version ${manifest.version} differs from the requested version ${version}`,
  );
}

const escapeRegExp = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// The section body under `## <version>` (optionally `## [<version>] - date`),
// up to the next `## ` heading.
export function changelogSection(changelog, version) {
  const heading = new RegExp(`^## \\[?${escapeRegExp(version)}\\]?(?: - .*)?\\s*$`);
  const lines = changelog.split(/\r?\n/);
  const start = lines.findIndex((line) => heading.test(line));
  ensure(start !== -1, `CHANGELOG.md has no "## ${version}" heading`);
  const length = lines.slice(start + 1).findIndex((line) => line.startsWith('## '));
  const body = lines
    .slice(start + 1, length === -1 ? undefined : start + 1 + length)
    .join('\n')
    .trim();
  ensure(body !== '', `CHANGELOG.md section for ${version} is empty`);
  return body;
}

export function createGithub(token, request = fetch, repo = repository) {
  ensure(token, 'Missing GitHub token');
  return async function github(method, path, body) {
    const response = await request(`https://api.github.com/repos/${repo}${path}`, {
      method,
      redirect: 'manual',
      signal: AbortSignal.timeout(30_000),
      headers: {
        authorization: `Bearer ${token}`,
        accept: 'application/vnd.github+json',
        ...(body && { 'content-type': 'application/json' }),
      },
      ...(body && { body: JSON.stringify(body) }),
    });
    const text = await response.text();
    return { status: response.status, body: text ? JSON.parse(text) : null };
  };
}

export async function requireMainHead(github, sha) {
  const { status, body } = await github('GET', '/git/ref/heads/main');
  ensure(status === 200, `Cannot read the main branch (status ${status})`);
  ensure(
    body?.object?.sha === sha,
    `main is now ${body?.object?.sha}, not ${sha}: dispatch again for the current HEAD`,
  );
}

export async function requireNoTag(github, version) {
  const { status } = await github('GET', `/git/ref/tags/v${version}`);
  ensure(status !== 200, `Tag v${version} already exists`);
  ensure(status === 404, `Cannot read tag v${version} (status ${status})`);
}

export async function requireNoNpmVersion(readRegistry, version) {
  const { package: existing } = await readRegistry(packageName, version);
  ensure(existing === null, `npm already has ${packageName}@${version}`);
}

// The newest ci.yml push run for the SHA must be complete and successful; its
// artifact is then verified the way SDK Artifact Check does and its tarball
// (the exact bytes CI tested) is returned.
export async function readVerifiedCiTarball({
  github,
  transport,
  sha,
  verify = verifyCompletedCiArtifact,
  decode = decodeArtifact,
}) {
  const { status, body } = await github(
    'GET',
    `/actions/workflows/${ciWorkflowFile}/runs?head_sha=${sha}&event=push&branch=main&per_page=100`,
  );
  ensure(status === 200, `Cannot list SDK CI runs (status ${status})`);
  const runs = (body?.workflow_runs ?? []).filter((run) => run.head_sha === sha);
  ensure(runs.length > 0, `No SDK CI run exists for ${sha}`);
  const run = runs.reduce((newest, candidate) => (candidate.id > newest.id ? candidate : newest));
  ensure(
    run.status === 'completed' && run.conclusion === 'success',
    `SDK CI run ${run.id} for ${sha} is ${run.status}/${run.conclusion}, not success`,
  );
  let archive;
  const capture = {
    ...transport,
    async getBytes(url, limit) {
      archive = await transport.getBytes(url, limit);
      return archive;
    },
  };
  const evidence = await verify(
    { action: 'completed', repository: run.repository, workflow_run: run },
    capture,
  );
  ensure(evidence.sha === sha && evidence.runId === run.id, 'SDK CI evidence is for another run');
  ensure(Buffer.isBuffer(archive), 'SDK CI artifact was not downloaded');
  const { bytes } = decode(archive);
  ensure(
    digest(archive) === evidence.archiveSha256 && digest(bytes) === evidence.tarballSha256,
    'SDK CI tarball differs from its verified evidence',
  );
  return { bytes, evidence, runId: run.id };
}

export async function runReleaseChecks({
  env,
  readFile = (name) => readFileSync(name, 'utf8'),
  github,
  readRegistry,
  readCiTarball,
}) {
  const sha = requireMainDispatch(env);
  const version = parseVersion(env.SDK_RELEASE_VERSION);
  requirePackageVersion(JSON.parse(readFile('package.json')), version);
  const notes = changelogSection(readFile('CHANGELOG.md'), version);
  await requireMainHead(github, sha);
  await requireNoTag(github, version);
  await requireNoNpmVersion(readRegistry, version);
  const { bytes, evidence, runId } = await readCiTarball({ sha, version });
  ensure(
    evidence.version === version,
    `SDK CI tarball is ${evidence.version}, expected ${version}`,
  );
  return {
    version,
    sha,
    channel: releaseChannel(version),
    notes,
    ciRunId: runId,
    tarball: bytes,
    tarballSha256: evidence.tarballSha256,
    integrity: evidence.integrity,
  };
}

const minimumNpm = [11, 5, 1];

export function supportsTrustedPublishing(npmVersion) {
  const match = /^(\d+)\.(\d+)\.(\d+)$/.exec(npmVersion.trim());
  if (!match) return false;
  const actual = match.slice(1).map(Number);
  for (const [index, minimum] of minimumNpm.entries()) {
    if (actual[index] !== minimum) return actual[index] > minimum;
  }
  return true;
}

// Run before the tag exists: a missing npm feature or OIDC context must not
// leave an orphan tag behind.
export function npmPreflight({ env, dryRun, run = execFileSync }) {
  const installed = run('npm', ['--version'], {
    env: { PATH: env.PATH, CI: 'true' },
    encoding: 'utf8',
    timeout: 10_000,
  });
  ensure(
    supportsTrustedPublishing(installed),
    'SDK Trusted Publishing requires npm CLI 11.5.1 or later',
  );
  if (!dryRun)
    ensure(
      env.GITHUB_ACTIONS === 'true' &&
        env.ACTIONS_ID_TOKEN_REQUEST_URL &&
        env.ACTIONS_ID_TOKEN_REQUEST_TOKEN,
      'SDK publication requires the GitHub-hosted OIDC job',
    );
}

// The publish job must be the approved non-dry-run one; the dry-run step never
// publishes. A missing or non-'false' SDK_RELEASE_DRY_RUN is not a publish.
export function resolveDryRun(mode, env) {
  if (mode === 'npm-dry-run') return true;
  ensure(
    mode === 'publish' && env.GITHUB_JOB === 'publish' && env.SDK_RELEASE_DRY_RUN === 'false',
    'Publishing requires the approved publish job of a non-dry run',
  );
  return false;
}

// `npm publish` of the verified tarball. The caller (`publishRelease`) has
// already run `npmPreflight`. `dryRun` never receives the OIDC token, so it
// cannot publish even if the flag were dropped.
export function publishTarball({ tarball, tag, dryRun, env, run = execFileSync }) {
  const directory = mkdtempSync(join(tmpdir(), 'sdk-release-npm-'));
  const clean = {
    PATH: env.PATH,
    HOME: directory,
    CI: 'true',
    NPM_CONFIG_USERCONFIG: join(directory, 'user.npmrc'),
    NPM_CONFIG_GLOBALCONFIG: join(directory, 'global.npmrc'),
    NPM_CONFIG_CACHE: join(directory, 'cache'),
  };
  try {
    const args = [
      'publish',
      tarball,
      '--tag',
      tag,
      '--ignore-scripts',
      '--registry=https://registry.npmjs.org/',
      '--fetch-retries=0',
      '--no-update-notifier',
    ];
    if (dryRun) {
      run('npm', [...args, '--dry-run'], { cwd: directory, env: clean, stdio: 'inherit' });
      return;
    }
    // --provenance needs the OIDC token, so only the real run passes it. npm
    // generates the attestation only when the source repository is public at
    // publish time; from a private repository the publish fails.
    run('npm', [...args, '--provenance'], {
      cwd: directory,
      env: {
        ...clean,
        GITHUB_ACTIONS: 'true',
        ACTIONS_ID_TOKEN_REQUEST_URL: env.ACTIONS_ID_TOKEN_REQUEST_URL,
        ACTIONS_ID_TOKEN_REQUEST_TOKEN: env.ACTIONS_ID_TOKEN_REQUEST_TOKEN,
      },
      stdio: 'inherit',
      timeout: 120_000,
    });
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

// `npm view` read-back of the version, its integrity and the dist-tag.
export async function verifyPublished({
  version,
  channel,
  integrity,
  view,
  sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  attempts = 12,
  delayMs = 10_000,
}) {
  let problem = 'not observed';
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    try {
      const observed = view([`${packageName}@${version}`, 'dist.integrity']).trim();
      const tags = JSON.parse(view([packageName, 'dist-tags', '--json']));
      if (observed !== integrity) problem = `integrity is ${observed || 'missing'}`;
      else if (tags?.[channel] !== version) problem = `dist-tag ${channel} is ${tags?.[channel]}`;
      else return;
    } catch (error) {
      problem = String(error?.message ?? error).split('\n')[0];
    }
    if (attempt < attempts) await sleep(delayMs);
  }
  throw new Error(`npm does not serve ${packageName}@${version} on ${channel}: ${problem}`);
}

export async function createAnnotatedTag({ github, version, sha, now = () => new Date() }) {
  const tag = `v${version}`;
  const object = await github('POST', '/git/tags', {
    tag,
    message: `${packageName} ${version}`,
    object: sha,
    type: 'commit',
    tagger: {
      name: 'github-actions[bot]',
      email: '41898282+github-actions[bot]@users.noreply.github.com',
      date: now().toISOString(),
    },
  });
  ensure(object.status === 201 && object.body?.sha, `Cannot create tag ${tag} (${object.status})`);
  const ref = await github('POST', '/git/refs', { ref: `refs/tags/${tag}`, sha: object.body.sha });
  ensure(ref.status === 201, `Cannot push tag ${tag} (${ref.status})`);
}

export async function createGithubRelease({ github, version, channel, notes }) {
  const tag = `v${version}`;
  const { status } = await github('POST', '/releases', {
    tag_name: tag,
    name: tag,
    body: notes,
    draft: false,
    prerelease: channel === 'next',
    make_latest: channel === 'latest' ? 'true' : 'false',
  });
  ensure(status === 201, `Cannot create GitHub Release ${tag} (${status})`);
}

// The only writing path: tag, npm, GitHub Release, in that order. `dryRun`
// must be exactly false; anything else stops after the npm dry run.
export async function publishRelease({
  release,
  dryRun,
  github,
  env,
  preflight = npmPreflight,
  publish = publishTarball,
  view,
  verify = verifyPublished,
  summary = () => {},
}) {
  const { version, sha, channel, notes, tarball, integrity } = release;
  preflight({ env, dryRun: dryRun !== false });
  if (dryRun !== false) {
    publish({ tarball, tag: channel, dryRun: true, env });
    summary(
      `npm publish --dry-run passed for ${version} (${channel}). Nothing was tagged, published or released.`,
    );
    return { published: false };
  }
  await requireMainHead(github, sha);
  await createAnnotatedTag({ github, version, sha });
  let uploadError;
  try {
    publish({ tarball, tag: channel, dryRun: false, env });
  } catch (error) {
    // The registry decides: the CLI may fail after npm accepted the package.
    uploadError = error;
  }
  try {
    await verify({ version, channel, integrity, view });
  } catch (error) {
    throw new Error(
      `${error.message}${uploadError ? `; npm publish failed: ${uploadError.message}` : ''}`,
      { cause: error },
    );
  }
  await createGithubRelease({ github, version, channel, notes });
  summary(
    [
      `Released ${version} (${channel})`,
      `- Tag: v${version}`,
      `- SHA: ${sha}`,
      `- npm: https://www.npmjs.com/package/${packageName}/v/${version}`,
    ].join('\n'),
  );
  return { published: true };
}

const registryReader = npmReleaseReader({
  async getJson(url) {
    const response = await fetch(url, {
      redirect: 'error',
      cache: 'no-store',
      signal: AbortSignal.timeout(15_000),
      headers: { accept: 'application/json', 'cache-control': 'no-cache' },
    });
    if (!response.ok) throw new Error(`Registry metadata read failed (${response.status})`);
    return response.json();
  },
});

function writeSummary(env) {
  return (text) => {
    console.log(text);
    if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, `${text}\n\n`);
  };
}

async function main(mode, env) {
  const workspace = fileURLToPath(new URL('../../', import.meta.url));
  const outputDirectory = join(env.RUNNER_TEMP ?? tmpdir(), 'sdk-release');
  const metadataFile = join(outputDirectory, 'release.json');
  const tarballFile = join(outputDirectory, 'sdk.tgz');
  // Only the modes that call the GitHub API need a token.
  let client;
  const github = (...args) => {
    client ??= createGithub(env.GH_TOKEN);
    return client(...args);
  };
  const summary = writeSummary(env);

  if (mode === 'check') {
    const release = await runReleaseChecks({
      env,
      readFile: (name) => readFileSync(join(workspace, name), 'utf8'),
      github,
      readRegistry: (name, version) => registryReader.readRegistry(name, version),
      readCiTarball: ({ sha }) =>
        readVerifiedCiTarball({ github, transport: githubArtifactTransport(env.GH_TOKEN), sha }),
    });
    mkdirSync(outputDirectory, { recursive: true, mode: 0o700 });
    const { tarball, ...metadata } = release;
    writeFileSync(tarballFile, tarball, { mode: 0o600 });
    writeFileSync(metadataFile, JSON.stringify({ ...metadata, tarballFile }), { mode: 0o600 });
    summary(
      `Checks passed for ${release.version} at ${release.sha} (CI run ${release.ciRunId}, channel ${release.channel}).`,
    );
    return;
  }
  if (mode === 'audit') {
    const sha = requireMainDispatch(env);
    const audit = captureProductionAudit({ source: workspace, sha });
    ensure(
      !productionAuditHasBlockers(audit.subject, audit),
      'The production audit found High or Critical advisories',
    );
    summary('Production audit: no High or Critical advisories.');
    return;
  }
  if (mode === 'npm-dry-run' || mode === 'publish') {
    const release = JSON.parse(readFileSync(metadataFile, 'utf8'));
    ensure(
      digest(readFileSync(tarballFile)) === release.tarballSha256,
      'The checked tarball changed after the checks',
    );
    const dryRun = resolveDryRun(mode, env);
    await publishRelease({
      release: { ...release, tarball: tarballFile },
      dryRun,
      github,
      env,
      view: (args) =>
        execFileSync('npm', ['view', ...args, '--registry=https://registry.npmjs.org/'], {
          encoding: 'utf8',
          env: { PATH: env.PATH, HOME: outputDirectory, CI: 'true' },
          timeout: 30_000,
        }),
      summary,
    });
    return;
  }
  throw new Error('Expected check, audit, npm-dry-run or publish');
}

if (isMainModule(import.meta.url)) {
  try {
    await main(process.argv[2], process.env);
  } catch (error) {
    console.error(`::error::${String(error.message).split('\n')[0]}`);
    console.error(error.message);
    process.exitCode = 1;
  }
}
