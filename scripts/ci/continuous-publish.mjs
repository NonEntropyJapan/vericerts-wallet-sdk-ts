import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { digest } from '../packed-consumer/archive.mjs';
import { packageName, releaseTagAtOrAfter } from '../release-plan.mjs';
import { continuousPublishChannel, finalizeContinuousPlan } from './continuous-release.mjs';
import { waitForHostedReleaseObservation } from './hosted-release-rehearsal.mjs';
import { npmPublishDiagnostics, npmPublishFailure, provenanceEnvironment } from './sdk-release.mjs';

export async function publishContinuousRelease({
  readHandoff,
  publish,
  observation,
  warn = (text) => console.error(text),
  ...ports
}) {
  let bytes;
  const verified = await finalizeContinuousPlan({
    ...ports,
    async readHandoff() {
      const handoff = await readHandoff();
      bytes = handoff?.bytes;
      return handoff;
    },
  });
  if (verified.action !== 'eligible-for-review') return verified;
  const { evidence } = verified;
  const { version, channel } = evidence;
  if (
    !Buffer.isBuffer(bytes) ||
    digest(bytes) !== evidence.tarballSha256 ||
    `sha512-${digest(bytes, 'sha512', 'base64')}` !== evidence.integrity
  )
    return { action: 'manual-review', reason: 'sdk-send-bytes-unverified' };

  // The Actions send step and pre-existing archive are the recovery record.
  // Even a normal CLI exit is only an attempt until the registry agrees.
  try {
    await publish({ name: packageName, version, tag: channel, bytes });
  } catch (error) {
    // A process or network error may occur after npm accepted the package, so
    // the registry observation below decides. The failure is still reported
    // (already free of credentials, see `continuousNpmPublisher`).
    warn(
      `${error?.message ?? 'SDK upload failed'}\nChecking the registry, which decides whether the package was accepted.`,
    );
  }
  const result = await waitForHostedReleaseObservation({
    ...observation,
    reservation: evidence,
    async readRegistry(name, selected, options) {
      const state = await ports.readRegistry(name, selected, options);
      const tag = state?.distTags?.[channel];
      if (tag !== version && releaseTagAtOrAfter(channel, tag, version))
        throw new Error('SDK dist-tag moved beyond the candidate after the submission');
      return state;
    },
  });
  return result.action === 'record-only' ? { action: 'published-and-verified', evidence } : result;
}

// `execute` runs the `npm --version` probe. `spawn` runs the publish itself and
// `warn` receives npm's answer after every publish, whatever its outcome.
export function continuousNpmPublisher(
  env,
  execute = execFileSync,
  { spawn = spawnSync, warn = (text) => console.error(text) } = {},
) {
  const channel = continuousPublishChannel(env);
  if (
    !channel ||
    env.GITHUB_ACTIONS !== 'true' ||
    env.RUNNER_ENVIRONMENT !== 'github-hosted' ||
    env.GITHUB_JOB !== 'continuous-publish' ||
    env.GITHUB_RUN_ATTEMPT !== '1' ||
    !env.ACTIONS_ID_TOKEN_REQUEST_URL ||
    !env.ACTIONS_ID_TOKEN_REQUEST_TOKEN
  )
    throw new Error('Continuous SDK publication requires the approved first-attempt OIDC job');

  const {
    ACTIONS_ID_TOKEN_REQUEST_URL: oidcUrl,
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: oidcToken,
    PATH: path,
  } = env;
  const provenance = provenanceEnvironment(env);
  let used = false;
  return ({ name, version, tag, bytes }) => {
    if (
      used ||
      name !== packageName ||
      tag !== channel ||
      !releaseTagAtOrAfter(tag, version, version) ||
      !Buffer.isBuffer(bytes) ||
      bytes.length === 0
    )
      throw new Error('Unexpected or repeated continuous SDK submission');
    used = true;

    const directory = mkdtempSync(join(tmpdir(), 'sdk-continuous-publish-'));
    const clean = {
      PATH: path,
      HOME: directory,
      CI: 'true',
      NPM_CONFIG_USERCONFIG: join(directory, 'user.npmrc'),
      NPM_CONFIG_GLOBALCONFIG: join(directory, 'global.npmrc'),
      NPM_CONFIG_CACHE: join(directory, 'cache'),
    };
    try {
      let installed;
      try {
        installed = execute('npm', ['--version'], {
          cwd: directory,
          env: clean,
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'ignore'],
          maxBuffer: 256,
          timeout: 5000,
        });
      } catch {
        throw new Error('Cannot verify the npm CLI for SDK Trusted Publishing');
      }
      const [, major, minor, patch] = /^(\d+)\.(\d+)\.(\d+)$/.exec(installed.trim()) ?? [];
      if (
        !(
          Number(major) > 11 ||
          (major === '11' && (Number(minor) > 5 || (minor === '5' && Number(patch) >= 1)))
        )
      )
        throw new Error('SDK Trusted Publishing requires npm CLI 11.5.1 or later');

      const tarball = join(directory, 'sdk.tgz');
      writeFileSync(tarball, bytes, { flag: 'wx', mode: 0o600 });
      const secrets = [oidcToken, oidcUrl];
      const result = spawn(
        'npm',
        [
          'publish',
          tarball,
          '--tag',
          tag,
          '--json',
          '--ignore-scripts',
          '--registry=https://registry.npmjs.org/',
          '--fetch-retries=0',
          '--logs-max=0',
          '--no-update-notifier',
        ],
        {
          cwd: directory,
          env: {
            ...clean,
            ...provenance,
            GITHUB_ACTIONS: 'true',
            ACTIONS_ID_TOKEN_REQUEST_URL: oidcUrl,
            ACTIONS_ID_TOKEN_REQUEST_TOKEN: oidcToken,
          },
          // Both streams are captured so npm's answer is logged with the secrets masked.
          stdio: ['ignore', 'pipe', 'pipe'],
          encoding: 'utf8',
          maxBuffer: 1024 * 1024,
          timeout: 120_000,
        },
      );
      warn(npmPublishDiagnostics(result, secrets));
      if (result.error || result.signal || result.status !== 0)
        throw npmPublishFailure(
          {
            status: result.status,
            signal: result.signal,
            code: result.error?.code,
            stdout: result.stdout,
            stderr: result.stderr,
          },
          'npm did not confirm the SDK upload',
          secrets,
        );
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  };
}
