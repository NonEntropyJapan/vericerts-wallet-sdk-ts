import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isMainModule } from '../lib/is-main-module.mjs';
import { git } from '../lib/repo-files.mjs';
import { packageName, releaseTagAtOrAfter } from '../release-plan.mjs';
import { githubReleaseReader, npmReleaseReader } from '../release-readers.mjs';
import { githubArtifactTransport } from '../sdk-ci-artifact.mjs';

const repository = 'NonEntropyJapan/vericerts-wallet-sdk-ts';
const api = `https://api.github.com/repos/${repository}`;
const ref = 'refs/heads/main';
const workflow = '.github/workflows/sdk-publish.yml';
const producerWorkflow = '.github/workflows/ci.yml';
const baselineVersion = '0.1.1';
const firstVersion = '0.1.2';
const oid = /^[a-f0-9]{40}$/;
const positiveId = (value) => Number.isSafeInteger(value) && value > 0;
const releaseFiles = new Set([
  workflow,
  '.github/release-templates/sdk-publish.yml.example',
  'scripts/ci/first-release-publish.mjs',
  'scripts/ci/first-release-publish.test.mjs',
]);

// Reconciled against the first-release plan and the statement in the independent
// artifact check. These values belong to a single approved producer attempt.
const approved = {
  repositoryId: 1481929386,
  sha: '3f86c08af294c59c8e80215400c9a87901fe21f7',
  runId: 47314849867,
  attempt: 2,
  readbackRunId: 47320909679,
  artifactId: 15834160102,
  version: firstVersion,
  sha256: 'b909c187c62ffbb22bfaeff9a1675fd643deda3c5b3bc473ffe4be26edd3a945',
  archiveSha256: '38fec52176e6a420d105fdd88ffa26183739cd0923f4bda3568e237cf9d5171a',
  integrity:
    'sha512-f8kxQhG/20CuKgQ7qgZYfAN4kqccIFw6xS/4EdDHZct2PYfPuAiJlNfs3OK/Ol3S42KHzToQOW17o41m+LqpzA==',
};

function canonical(repo, approval) {
  return (
    repo?.full_name === repository && repo.id === approval.repositoryId && repo.private === true
  );
}

function verifyPublisher(workspace, env, event, approval) {
  const workflowSha = env.GITHUB_SHA;
  if (
    env.GITHUB_EVENT_NAME !== 'workflow_dispatch' ||
    env.GITHUB_REPOSITORY !== repository ||
    env.GITHUB_REPOSITORY_ID !== String(approval.repositoryId) ||
    env.GITHUB_REF !== ref ||
    env.GITHUB_REF_PROTECTED !== 'true' ||
    env.GITHUB_WORKFLOW_REF !== `${repository}/${workflow}@${ref}` ||
    !oid.test(workflowSha) ||
    env.GITHUB_WORKFLOW_SHA !== workflowSha ||
    !canonical(event?.repository, approval) ||
    event.repository.default_branch !== 'main' ||
    event.inputs?.['approved-sha'] !== approval.sha ||
    !positiveId(Number(env.GITHUB_RUN_ID)) ||
    !positiveId(Number(env.GITHUB_RUN_NUMBER)) ||
    !positiveId(Number(env.GITHUB_RUN_ATTEMPT))
  ) {
    throw new Error('First release requires the approved private protected main dispatch');
  }

  const parents = git(workspace, ['rev-list', '--parents', '-n1', 'HEAD']).trim().split(' ');
  const changed = git(workspace, [
    'diff',
    '--no-renames',
    '--name-only',
    '-z',
    approval.sha,
    'HEAD',
  ])
    .split('\0')
    .filter(Boolean);
  if (
    parents.length !== 2 ||
    parents[0] !== workflowSha ||
    parents[1] !== approval.sha ||
    !changed.includes(workflow) ||
    !changed.every((file) => releaseFiles.has(file)) ||
    git(workspace, ['status', '--porcelain', '--untracked-files=normal']).trim() !== ''
  ) {
    throw new Error(
      'Publisher checkout must only add the reviewed release workflow to the approved source',
    );
  }
  return workflowSha;
}

export async function firstReleaseDispatch({
  workspace,
  env,
  event,
  transport,
  approval = approved,
  release,
}) {
  const workflowSha = verifyPublisher(workspace, env, event, approval);
  const producerRunPath = `${api}/actions/runs/${approval.runId}`;
  const reader = githubReleaseReader({
    ...transport,
    async getJson(url) {
      const data = await transport.getJson(url);
      if (
        url === producerRunPath &&
        !(canonical(data?.repository, approval) && canonical(data.head_repository, approval))
      ) {
        throw new Error('First-release producer must be in the canonical private repository');
      }
      return data;
    },
    selectRun: () => ({ runId: approval.runId, attempt: approval.attempt }),
  });

  async function readApprovedMain() {
    const branch = await transport.getJson(`${api}/branches/main`);
    if (
      branch?.name !== 'main' ||
      branch.protected !== true ||
      branch.commit?.sha !== workflowSha
    ) {
      throw new Error('Protected SDK main moved after the approved publisher checkout');
    }
  }

  async function readVerifiedArtifact(request) {
    const result = await reader.readVerifiedArtifact(request);
    const { artifact } = result;
    if (
      artifact.id !== approval.artifactId ||
      artifact.version !== approval.version ||
      artifact.integrity !== approval.integrity ||
      artifact.sha256 !== approval.sha256 ||
      artifact.archiveSha256 !== approval.archiveSha256
    ) {
      throw new Error('First-release artifact differs from the approved readback');
    }
    return result;
  }

  await readApprovedMain();
  const readback = await transport.getJson(`${api}/actions/runs/${approval.readbackRunId}`);
  if (
    !canonical(readback?.repository, approval) ||
    !canonical(readback.head_repository, approval) ||
    readback.id !== approval.readbackRunId ||
    readback.event !== 'workflow_run' ||
    readback.path !== '.github/workflows/sdk-artifact-check.yml' ||
    readback.head_sha !== approval.sha ||
    readback.head_branch !== 'main' ||
    readback.status !== 'completed' ||
    readback.conclusion !== 'success'
  ) {
    throw new Error('Approved SDK artifact readback is not confirmed successful');
  }
  const request = {
    repository,
    workflow: producerWorkflow,
    ref,
    sha: approval.sha,
    version: firstVersion,
  };
  const { artifact } = await readVerifiedArtifact(request);
  const confirmed = { version: artifact.version, sha256: artifact.sha256 };

  if (release.publish && canUpload(env)) await readApprovedMain();
  const observe = async () =>
    classifyRegistry(await release.npm.readRegistry(packageName, firstVersion), artifact.integrity);
  const state = await observe();
  if (state === 'not-observed' && !canUpload(env))
    throw new Error('SDK publication is not confirmed; this run can only reconcile');
  if (state === 'already-verified' || !release.publish) return { action: state, ...confirmed };

  // This fixed workflow has only one opportunity to send. A new run or an
  // Actions rerun after interruption can only check public registry state.
  let uploadFailed = false;
  try {
    await release.publish({
      name: packageName,
      version: firstVersion,
      tag: 'latest',
      bytes: artifact.bytes,
    });
  } catch {
    uploadFailed = true;
  }
  try {
    if ((await observe()) === 'already-verified')
      return {
        action: uploadFailed ? 'already-verified' : 'published',
        ...confirmed,
      };
  } catch (error) {
    throw new Error('SDK upload is not confirmed; inspect registry without resending', {
      cause: error,
    });
  }
  throw new Error('SDK upload is not confirmed; inspect registry without resending');
}

function canUpload(env) {
  return env.GITHUB_RUN_NUMBER === '1' && env.GITHUB_RUN_ATTEMPT === '1';
}

const versionPattern =
  /^((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;

function classifyRegistry(observed, approvedIntegrity) {
  const { versions, distTags, package: current } = observed ?? {};
  if (
    !Array.isArray(versions) ||
    !versions.includes(distTags?.latest) ||
    versions.includes(firstVersion) !== (current != null) ||
    (current !== null && current?.version !== firstVersion)
  ) {
    throw new Error('Incomplete SDK npm observation');
  }
  for (const version of versions) {
    const match = typeof version === 'string' && versionPattern.exec(version);
    if (!match || match[0] !== version) throw new Error('Unknown SDK npm version');
    const [, core] = match;
    if (core !== firstVersion && releaseTagAtOrAfter('latest', core, firstVersion))
      throw new Error('A higher SDK version already exists');
  }

  if (current !== null) {
    if (current.integrity !== approvedIntegrity || distTags.latest !== firstVersion)
      throw new Error('Existing SDK version has a different digest or latest tag');
    return 'already-verified';
  }
  if (distTags.latest !== baselineVersion)
    throw new Error('The SDK latest tag differs from the first-release baseline');
  return 'not-observed';
}

// Build the upload port separately so the same command can be checked with an
// injected process that never contacts npm.
export function npmTarballPublisher(env, run = execFileSync) {
  if (
    env.SDK_FIRST_RELEASE_ENABLE_WRITES !== 'true' ||
    env.GITHUB_ACTIONS !== 'true' ||
    env.RUNNER_ENVIRONMENT !== 'github-hosted' ||
    !canUpload(env) ||
    !env.ACTIONS_ID_TOKEN_REQUEST_URL ||
    !env.ACTIONS_ID_TOKEN_REQUEST_TOKEN
  ) {
    throw new Error(
      'SDK publish requires the first attempt with explicitly enabled GitHub-hosted OIDC',
    );
  }

  return ({ name, version, tag, bytes }) => {
    if (
      name !== packageName ||
      version !== firstVersion ||
      tag !== 'latest' ||
      !Buffer.isBuffer(bytes) ||
      bytes.length === 0
    ) {
      throw new Error('Unexpected first-release npm upload');
    }
    const directory = mkdtempSync(join(tmpdir(), 'sdk-npm-publish-'));
    const tarball = join(directory, 'sdk.tgz');
    const confinedEnv = {
      PATH: env.PATH,
      GITHUB_ACTIONS: 'true',
      CI: 'true',
      ACTIONS_ID_TOKEN_REQUEST_URL: env.ACTIONS_ID_TOKEN_REQUEST_URL,
      ACTIONS_ID_TOKEN_REQUEST_TOKEN: env.ACTIONS_ID_TOKEN_REQUEST_TOKEN,
      NPM_CONFIG_USERCONFIG: join(directory, 'user.npmrc'),
      NPM_CONFIG_GLOBALCONFIG: join(directory, 'global.npmrc'),
      NPM_CONFIG_CACHE: join(directory, 'cache'),
    };
    try {
      const installed = run('npm', ['--version'], {
        cwd: directory,
        env: confinedEnv,
        encoding: 'utf8',
      });
      const [, major, minor, patch] = /^(\d+)\.(\d+)\.(\d+)$/.exec(installed.trim()) ?? [];
      if (
        !(
          Number(major) > 11 ||
          (major === '11' && (Number(minor) > 5 || (minor === '5' && Number(patch) >= 1)))
        )
      ) {
        throw new Error('SDK Trusted Publishing requires npm CLI 11.5.1 or later');
      }
      writeFileSync(tarball, bytes, { flag: 'wx', mode: 0o600 });
      try {
        run(
          'npm',
          [
            'publish',
            tarball,
            '--tag',
            'latest',
            '--ignore-scripts',
            '--registry=https://registry.npmjs.org/',
            '--fetch-retries=0',
            '--logs-max=0',
            '--no-update-notifier',
          ],
          { cwd: directory, env: confinedEnv, stdio: 'ignore', timeout: 120_000 },
        );
      } catch {
        throw new Error('npm did not confirm the upload');
      }
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  };
}

const npm = npmReleaseReader({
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

if (isMainModule(import.meta.url)) {
  const env = process.env;
  const mode = process.argv[2];
  if (!['verify', 'publish'].includes(mode) || process.argv.length !== 3) {
    throw new Error('Expected verify or publish');
  }
  const transport = githubArtifactTransport(env.GH_TOKEN);
  const publish = mode === 'publish' && canUpload(env) ? npmTarballPublisher(env) : undefined;
  const result = await firstReleaseDispatch({
    workspace: fileURLToPath(new URL('../../', import.meta.url)),
    env,
    event: JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, 'utf8')),
    transport,
    release: { npm, publish },
  });
  console.log(JSON.stringify(result));
}
