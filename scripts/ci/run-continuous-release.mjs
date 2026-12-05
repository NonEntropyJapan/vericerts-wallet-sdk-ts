import { appendFileSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { git } from '../lib/repo-files.mjs';
import { digest } from '../packed-consumer/archive.mjs';
import { githubArtifactTransport } from '../sdk-ci-artifact.mjs';
import {
  openContinuousPlan,
  readCompletedContinuousPublish,
  readContinuousArtifact,
  saveContinuousArtifact,
} from './continuous-artifact.mjs';
import { continuousNpmPublisher, publishContinuousRelease } from './continuous-publish.mjs';
import {
  continuousEnvironmentAllowsRef,
  continuousPublishChannel,
  createActionsHistory,
  createContinuousPlan,
  createRegistryReader,
  finalizeContinuousPlan,
  registryHttpRead,
  requireCheckpoint,
  requireContinuousRun,
} from './continuous-release.mjs';
import { execute } from './environment.mjs';
import { captureProductionAudit } from './production-audit.mjs';
import {
  compareReleaseDependencyUpdate,
  compareReleaseDistribution,
} from './release-comparison.mjs';

const source = fileURLToPath(new URL('../../', import.meta.url));
const env = process.env;
const [mode] = process.argv.slice(2);
const token = env.GH_TOKEN;
delete env.GH_TOKEN;
if (mode === 'plan' && !continuousPublishChannel(env)) {
  console.log(JSON.stringify({ action: 'noop', reason: 'release-channel-disabled' }));
  process.exit(0);
}
const event = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, 'utf8'));
const run = requireContinuousRun({ env, event, source });
const output = (name, value) => appendFileSync(env.GITHUB_OUTPUT, `${name}=${value}\n`);

if (mode === 'save') {
  const prepared = openContinuousPlan(env.SDK_CONTINUOUS_PLAN, env.SDK_CONTINUOUS_PLAN_SHA256, run);
  const receipt = saveContinuousArtifact({
    source,
    prepared,
    inputDirectory: env.SDK_CI_ARTIFACT_DIR,
    outputDirectory: resolve(env.RUNNER_TEMP, 'sdk-continuous-artifact'),
  });
  output('receipt', receipt);
} else if (['plan', 'readback', 'publish'].includes(mode)) {
  const publishing = mode === 'publish';
  const publish = publishing ? continuousNpmPublisher(env) : undefined;
  // Evidence decoding invokes local tools. Only the eventual npm subprocess
  // should receive the OIDC request credential.
  delete env.ACTIONS_ID_TOKEN_REQUEST_URL;
  delete env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  const transport = githubArtifactTransport(token);
  if (!publishing && !(await continuousEnvironmentAllowsRef(transport, run.ref))) {
    console.log(
      JSON.stringify({ action: 'noop', reason: 'release-environment-denied-or-unavailable' }),
    );
    process.exit(0);
  }
  const checkpoint = JSON.parse(env.SDK_CONTINUOUS_RELEASE_CHECKPOINT);
  requireCheckpoint(checkpoint, source);
  const history = createActionsHistory({
    transport,
    checkpoint,
    source,
    run,
    readCompletedPublish: (row, retained) =>
      readCompletedContinuousPublish({ row, transport, source, retained }),
  });
  const readRegistry = (name, version, options) =>
    createRegistryReader(registryHttpRead, options)(name, version);
  let result;
  if (mode === 'plan') {
    result = await createContinuousPlan({
      run,
      checkpoint,
      ...history,
      readRegistry,
      manifest: JSON.parse(git(source, ['show', `${run.sha}:package.json`])),
      fingerprint: digest(git(source, ['rev-parse', `${run.sha}^{tree}`]).trim()),
      isAncestor: (low, high) => git(source, ['merge-base', low, high]).trim() === low,
      compare(baselineSha, candidateSha) {
        const args = { source, baselineSha, candidateSha };
        if (
          git(source, ['show', `${baselineSha}:bun.lock`]) ===
          git(source, ['show', `${candidateSha}:bun.lock`])
        )
          return compareReleaseDistribution(args);
        const expectedToolchain = Object.fromEntries(
          ['node', 'npm', 'bun'].map((tool) => [tool, execute(tool, ['--version'], source).trim()]),
        );
        return compareReleaseDependencyUpdate(args, {
          expectedToolchain,
          readProductionAudit: () => captureProductionAudit({ source, sha: candidateSha }),
        });
      },
    });
    if (result.plan) {
      const text = JSON.stringify(result);
      output('plan', text);
      output('plan_sha256', digest(text));
      console.log(
        JSON.stringify({
          action: 'planned',
          version: result.plan.version,
          channel: result.plan.channel,
        }),
      );
    } else {
      console.log(JSON.stringify(result));
      if (result.action !== 'noop' && result.reason !== 'manual-release-pending')
        process.exitCode = 1;
    }
  } else {
    const prepared = openContinuousPlan(
      env.SDK_CONTINUOUS_PLAN,
      env.SDK_CONTINUOUS_PLAN_SHA256,
      run,
    );
    const ports = {
      prepared,
      checkpoint,
      ...history,
      readRegistry,
      readHandoff: () =>
        readContinuousArtifact({
          prepared,
          transport,
          publishing,
          expected: {
            id: Number(env.SDK_CONTINUOUS_ARTIFACT_ID),
            zip: env.SDK_CONTINUOUS_ARCHIVE_DIGEST,
            receipt: env.SDK_CONTINUOUS_RECEIPT_DIGEST,
            lock: digest(git(source, ['show', `${run.sha}:bun.lock`])),
            bun: git(source, ['show', `${run.sha}:.bun-version`]).trim(),
          },
        }),
    };
    result = publishing
      ? await publishContinuousRelease({ ...ports, publish })
      : await finalizeContinuousPlan(ports);
    console.log(JSON.stringify(result));
    if (result.action !== (publishing ? 'published-and-verified' : 'eligible-for-review'))
      process.exitCode = 1;
    else if (!publishing) output('publish_ready', 'true');
  }
} else {
  throw new Error('Unknown continuous SDK CI entry');
}
