import { createHash } from 'node:crypto';
import { appendFileSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { isMainModule } from '../lib/is-main-module.mjs';
import { git } from '../lib/repo-files.mjs';
import { packageName, planRelease } from '../release-plan.mjs';
import { npmReleaseReader } from '../release-readers.mjs';
import { firstVersion } from '../sdk-first-release.mjs';
import { buildFirstReleaseComparison } from './first-release-distribution.mjs';
import { validRevision } from './git-projection.mjs';

const repository = 'NonEntropyJapan/vericerts-wallet-sdk-ts';
const ref = 'refs/heads/main';
const workflow = '.github/workflows/ci.yml';
const maxProofBytes = 24 * 1024;
const positiveId = /^[1-9]\d*$/;
const sha256Pattern = /^[a-f0-9]{64}$/;
const integrityPattern = /^sha512-[A-Za-z0-9+/]{85}[AQgw]==$/;
const sha256 = (text) => createHash('sha256').update(text).digest('hex');

export const firstReleaseBaseline = {
  version: '0.1.1',
  sha: '96e2e297cce2b3c5f810d73de566eb0e8290a249',
  integrity:
    'sha512-DrQLEdbSpfqRtse3/OPjLuwIhjCsFDY7YtZHiNHnK611gyHBYqBVwXiQ4c35YxsLLWNkddNeOrdUXPAM23hT9w==',
};

function trustedProducer(source, env) {
  const approved = env.SDK_FIRST_RELEASE_APPROVED_SHA;
  if (
    !validRevision(approved) ||
    env.GITHUB_REPOSITORY !== repository ||
    !positiveId.test(env.GITHUB_REPOSITORY_ID ?? '') ||
    env.GITHUB_EVENT_NAME !== 'push' ||
    env.GITHUB_REF !== ref ||
    env.GITHUB_REF_PROTECTED !== 'true' ||
    env.GITHUB_SHA !== approved ||
    env.GITHUB_WORKFLOW_REF !== `${repository}/${workflow}@${ref}` ||
    env.GITHUB_WORKFLOW_SHA !== approved ||
    !positiveId.test(env.GITHUB_RUN_ID ?? '') ||
    !positiveId.test(env.GITHUB_RUN_ATTEMPT ?? '') ||
    git(source, ['rev-parse', 'HEAD']).trim() !== approved
  ) {
    throw new Error('First-release projection requires the approved protected SDK main');
  }

  const event = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, 'utf8'));
  if (
    event.ref !== ref ||
    event.after !== approved ||
    event.deleted !== false ||
    event.repository?.full_name !== repository ||
    String(event.repository.id) !== env.GITHUB_REPOSITORY_ID ||
    event.repository.private !== true ||
    event.repository.default_branch !== 'main'
  ) {
    throw new Error('First-release projection does not match the canonical SDK push');
  }

  return {
    repository,
    repositoryId: env.GITHUB_REPOSITORY_ID,
    ref,
    workflow,
    sha: approved,
    runId: env.GITHUB_RUN_ID,
    attempt: env.GITHUB_RUN_ATTEMPT,
  };
}

function requireBaseline(observed) {
  const { version, integrity } = firstReleaseBaseline;
  if (
    observed?.distTags?.latest !== version ||
    !Array.isArray(observed.versions) ||
    !observed.versions.includes(version) ||
    !isDeepStrictEqual(observed.package, { version, integrity })
  ) {
    throw new Error('Published 0.1.1 baseline does not match the approved npm package');
  }
}

function planInput(source, producer, observed, comparison) {
  requireBaseline(observed);
  const { version, sha, integrity } = firstReleaseBaseline;
  const evidence = [comparison?.published, comparison?.candidate];
  if (
    comparison?.version !== version ||
    comparison.published?.integrity !== integrity ||
    evidence.some(
      (entry) =>
        !integrityPattern.test(entry?.integrity) ||
        ![entry?.sha256, entry?.packedFilesSha256, entry?.distributionSha256].every((hash) =>
          sha256Pattern.test(hash),
        ),
    )
  ) {
    throw new Error('Missing or invalid tarball comparison evidence');
  }
  const fingerprint = comparison.published.distributionSha256;
  const manifest = JSON.parse(git(source, ['show', `${producer.sha}:package.json`]));
  const input = {
    event: { kind: 'main' },
    source: {
      name: manifest.name,
      version: manifest.version,
      sha: producer.sha,
      fingerprint: comparison.candidate.distributionSha256,
    },
    state: {
      name: packageName,
      heads: { main: producer.sha, develop: null },
      verifiedBaseline: { version, sha, fingerprint },
      latest: version,
      latestSha: sha,
      latestFingerprint: fingerprint,
      versions: observed.versions,
      distTags: observed.distTags,
      next: null,
      reservations: [],
      releases: [],
      manualIntent: null,
    },
  };
  const plan = planRelease(input);
  if (
    manifest.version !== version ||
    plan.action !== 'plan' ||
    plan.channel !== 'latest' ||
    plan.version !== firstVersion
  ) {
    throw new Error(
      `SDK first release planning did not select 0.1.2 (${plan.reason ?? plan.action})`,
    );
  }
  return input;
}

// This is a candidate plan. The publisher independently revalidates its
// current registry and durable ledger before making any release decision.
export async function writeFirstReleasePlan({
  source,
  env,
  readRegistry,
  compareDistribution = buildFirstReleaseComparison,
}) {
  if (!env.SDK_FIRST_RELEASE_APPROVED_SHA) return;
  const producer = trustedProducer(source, env);
  const observed = await readRegistry(packageName, firstReleaseBaseline.version);
  requireBaseline(observed);
  const comparison = await compareDistribution({
    source,
    sha: producer.sha,
    version: firstReleaseBaseline.version,
    integrity: firstReleaseBaseline.integrity,
  });
  planInput(source, producer, observed, comparison);

  const proof = JSON.stringify({ producer, observed, comparison });
  if (Buffer.byteLength(proof) > maxProofBytes) throw new Error('First-release plan is too large');
  appendFileSync(env.GITHUB_OUTPUT, `plan=${proof}\nsha256=${sha256(proof)}\n`);
  console.log(
    `Verified published tarball ${comparison.published.sha256} and candidate tarball ${comparison.candidate.sha256}`,
  );
}

export function readFirstReleasePlan({ source, env }) {
  const {
    SDK_FIRST_RELEASE_APPROVED_SHA: approved,
    SDK_FIRST_RELEASE_PLAN: proof,
    SDK_FIRST_RELEASE_PLAN_SHA256: expectedHash,
  } = env;
  if (!approved && !proof && !expectedHash) return null;
  const producer = trustedProducer(source, env);
  if (!proof || !expectedHash) throw new Error('Missing first-release plan output from verify');
  if (Buffer.byteLength(proof) > maxProofBytes || sha256(proof) !== expectedHash) {
    throw new Error('First-release plan digest mismatch');
  }
  const parsed = JSON.parse(proof);
  if (!isDeepStrictEqual(parsed?.producer, producer)) {
    throw new Error('First-release plan is for a different SDK workflow run or attempt');
  }
  return planInput(source, producer, parsed.observed, parsed.comparison);
}

if (isMainModule(import.meta.url)) {
  const { readRegistry } = npmReleaseReader({
    async getJson(url) {
      const response = await fetch(url, {
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
      });
      if (!response.ok) throw new Error(`Registry metadata read failed (${response.status})`);
      return response.json();
    },
  });
  await writeFirstReleasePlan({
    source: fileURLToPath(new URL('../../', import.meta.url)),
    env: process.env,
    readRegistry,
  });
}
