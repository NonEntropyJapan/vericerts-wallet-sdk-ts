import { appendFileSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isMainModule } from '../lib/is-main-module.mjs';
import { git } from '../lib/repo-files.mjs';
import { planRelease } from '../release-plan.mjs';
import { prepareFirstReleaseSource, verifyFirstReleaseCandidate } from '../sdk-first-release.mjs';
import { openContinuousPlan } from './continuous-artifact.mjs';
import { requireContinuousRun } from './continuous-release.mjs';
import { readFirstReleasePlan } from './first-release-plan.mjs';
import { projectSdk, snapshot, validRevision } from './git-projection.mjs';
import { projectReleaseVersion } from './release-version.mjs';

const sourceDirectory = fileURLToPath(new URL('../../', import.meta.url));
const repository = 'NonEntropyJapan/vericerts-wallet-sdk-ts';

function firstReleasePlan(source, env, { base, head }) {
  const input = readFirstReleasePlan({ source, env });
  if (!input) return null;
  const approvedSha = input.source.sha;
  if (base || (head !== undefined && head !== approvedSha)) {
    throw new Error('First-release projection requires the exact approved source');
  }
  const readSource = (file) => git(source, ['show', `${approvedSha}:${file}`]);
  return prepareFirstReleaseSource({
    approvedSha,
    input,
    manifest: JSON.parse(readSource('package.json')),
    indexSource: readSource('src/index.ts'),
    vectors: JSON.parse(readSource('schemas/conformance-vectors.json')),
  });
}

export function prepareWorkspace({
  source = sourceDirectory,
  output,
  base,
  head,
  env = process.env,
} = {}) {
  const firstRelease = firstReleasePlan(source, env, { base, head });
  if (env.SDK_CONTINUOUS_PLAN || env.SDK_CONTINUOUS_PLAN_SHA256) {
    if (firstRelease || base) throw new Error('Incompatible SDK release projection modes');
    const event = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, 'utf8'));
    const run = requireContinuousRun({ env, event, source });
    if (head !== undefined && head !== run.sha) throw new Error('Wrong projected release revision');
    const { input } = openContinuousPlan(
      env.SDK_CONTINUOUS_PLAN,
      env.SDK_CONTINUOUS_PLAN_SHA256,
      run,
    );
    const projection = preparePlannedReleaseWorkspace({ source, output, approval: run, input });
    if (!projection.workspace)
      throw new Error('Continuous release plan did not produce a workspace');
    return projection;
  }
  const result = projectSdk(
    source,
    output ?? mkdtempSync(path.join(tmpdir(), 'sdk-only-validation-')),
    { base, head },
  );
  if (!firstRelease) return result;

  return saveReleaseProjection(result, firstRelease, 'SDK first release version projection');
}

function saveReleaseProjection(result, versionFiles, message, releasePlan) {
  const { workspace, ...projection } = result;
  const writeJson = (name, value) =>
    writeFileSync(path.join(workspace, name), `${JSON.stringify(value, null, 2)}\n`);
  if (versionFiles) {
    writeJson('package.json', versionFiles.manifest);
    writeJson('schemas/conformance-vectors.json', versionFiles.vectors);
    writeFileSync(path.join(workspace, 'src/index.ts'), versionFiles.indexSource);
    projection.sdkProjectedSHA = snapshot(workspace, message);
    projection.sdkTree = git(workspace, ['rev-parse', 'HEAD^{tree}']).trim();
  }
  if (releasePlan) projection.releasePlan = releasePlan;
  writeFileSync(
    path.join(path.dirname(workspace), 'projection.qa.json'),
    `${JSON.stringify(projection, null, 2)}\n`,
  );
  return { ...projection, workspace };
}

// The continuous entry supplies its independently verified producer and plan.
// Keep the prepared bytes distinct from the first-release projection.
export function preparePlannedReleaseWorkspace({
  source = sourceDirectory,
  output,
  approval,
  input,
}) {
  const refs = { main: 'refs/heads/main', develop: 'refs/heads/develop' };
  const event = input?.event;
  const ref = event?.kind === 'tag' ? `refs/tags/${event.tag}` : refs[event?.kind];
  if (
    !ref ||
    approval?.repository !== repository ||
    approval.ref !== ref ||
    !validRevision(approval.sha) ||
    ![approval.runId, approval.attempt].every(
      (value) => Number.isSafeInteger(value) && value > 0,
    ) ||
    input.source?.sha !== approval.sha ||
    git(source, ['rev-parse', 'HEAD']).trim() !== approval.sha
  ) {
    throw new Error('Release projection requires the exact approved SDK producer');
  }

  const plan = planRelease(input);
  if (plan.action !== 'plan') return { plan };
  if (event.kind === 'tag' && plan.fingerprint === input.state.latestFingerprint) {
    return { plan: { action: 'noop', reason: 'unchanged-distribution' } };
  }
  const readSource = (file) => git(source, ['show', `${approval.sha}:${file}`]);
  const manifest = JSON.parse(readSource('package.json'));
  if (manifest.version !== input.source.version) {
    throw new Error('SDK source manifest does not match the planned input');
  }
  const versionFiles = projectReleaseVersion({
    manifest,
    vectors: JSON.parse(readSource('schemas/conformance-vectors.json')),
    indexSource: readSource('src/index.ts'),
    version: plan.version,
  });
  const { repository: canonicalRepo, sha, runId, attempt } = approval;
  const releasePlan = { producer: { repository: canonicalRepo, ref, sha, runId, attempt }, plan };
  const result = projectSdk(
    source,
    output ?? mkdtempSync(path.join(tmpdir(), 'sdk-planned-release-')),
    { head: sha },
  );
  return saveReleaseProjection(
    result,
    manifest.version === plan.version ? null : versionFiles,
    'SDK planned release version projection',
    releasePlan,
  );
}

export function exportWorkspace(result) {
  const pkg = JSON.parse(readFileSync(path.join(result.workspace, 'package.json'), 'utf8'));
  if (
    !/^[@a-z0-9._/-]+$/.test(pkg.name) ||
    !/^\d+\.\d+\.\d+(?:[-+][a-zA-Z0-9.-]+)?$/.test(pkg.version)
  )
    throw new Error('Invalid SDK package identity');
  const artifacts = path.join(path.dirname(result.workspace), 'artifact');
  const filename = `${pkg.name.replace(/^@/, '').replaceAll('/', '-')}-${pkg.version}.tgz`;
  if (process.env.GITHUB_ENV)
    appendFileSync(
      process.env.GITHUB_ENV,
      `SDK_CI_WORKSPACE=${result.workspace}\nSDK_CI_REVISION=${result.sdkProjectedSHA}\nSDK_CI_BASE=${result.sdkProjectedBase ?? ''}\n` +
        `SDK_CI_ARTIFACT_DIR=${artifacts}\nSDK_CI_RECEIPT=${path.join(artifacts, 'receipt.json')}\nSDK_CI_TARBALL=${path.join(artifacts, filename)}\nSDK_CI_PROJECTION=${path.join(path.dirname(result.workspace), 'projection.qa.json')}\n`,
    );
}

if (isMainModule(import.meta.url)) {
  if (process.argv[2] === 'verify-first-release' && process.argv.length === 3) {
    const result = prepareWorkspace();
    const evidence = await verifyFirstReleaseCandidate({
      directory: process.env.SDK_CI_ARTIFACT_DIR,
      suiteDirectory: process.env.SDK_SUITE_RESULTS_DIR,
      workspace: result.workspace,
      sourceWorkspace: sourceDirectory,
      producer: {
        repositoryId: Number(process.env.GITHUB_REPOSITORY_ID),
        workflowPath: process.env.SDK_PRODUCER_WORKFLOW,
        runId: Number(process.env.GITHUB_RUN_ID),
        runAttempt: Number(process.env.GITHUB_RUN_ATTEMPT),
        headSha: result.producerRevision,
      },
      approvedSha: process.env.SDK_FIRST_RELEASE_APPROVED_SHA,
    });
    console.log(JSON.stringify(evidence));
  } else {
    if (process.argv.length > 2)
      throw new Error('prepare-workspace takes configuration from SDK_BASE_REVISION');
    const base = process.env.SDK_BASE_REVISION || undefined;
    if (process.env.GITHUB_EVENT_NAME === 'pull_request' && !base)
      throw new Error('PR SDK base revision is required');
    const result = prepareWorkspace({ base });
    if (!process.env.GITHUB_ENV) throw new Error('GITHUB_ENV is required for workflow preparation');
    exportWorkspace(result);
    console.log(
      'Prepared an SDK-only Git workspace; private projection mapping retained outside source',
    );
  }
}
