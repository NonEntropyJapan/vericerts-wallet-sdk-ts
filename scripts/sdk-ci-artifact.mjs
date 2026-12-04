import {
  constants,
  copyFileSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { verifyOrdinaryCiEvidence } from './ci/artifact-ci-jobs.mjs';
import { captureProductionAudit } from './ci/production-audit.mjs';
import { inspectArtifact } from './packed-consumer/archive.mjs';
import { githubReleaseReader } from './release-readers.mjs';

const repository = 'NonEntropyJapan/vericerts-wallet-sdk-ts';
const workflow = '.github/workflows/ci.yml';
const branches = ['main', 'develop'];
const gitSha = /^[a-f0-9]{40}$/;

export function prepareCiArtifact({
  inputDirectory,
  outputDirectory,
  ref,
  sha,
  runId,
  attempt,
  productionAudit,
}) {
  if (
    !branches.some((branch) => ref === `refs/heads/${branch}`) ||
    !gitSha.test(sha) ||
    ![runId, attempt].every((id) => Number.isSafeInteger(id) && id > 0)
  ) {
    throw new Error('Invalid SDK CI artifact identity');
  }
  const packs = readdirSync(inputDirectory, { withFileTypes: true });
  if (packs.length !== 1 || !packs[0].isFile() || !packs[0].name.endsWith('.tgz')) {
    throw new Error('Expected exactly one npm pack result');
  }
  mkdirSync(outputDirectory, { mode: 0o700 });
  const target = join(outputDirectory, 'sdk.tgz');
  copyFileSync(join(inputDirectory, packs[0].name), target, constants.COPYFILE_EXCL);
  const { artifact } = inspectArtifact(target);
  const { version, integrity, sha256 } = artifact;
  const receipt = { repository, workflow, ref, sha, runId, attempt, version, integrity, sha256 };
  if (productionAudit) {
    const audit = { ...productionAudit, runId, attempt };
    if (Buffer.byteLength(JSON.stringify({ ...receipt, productionAudit: audit })) <= 16 * 1024) {
      receipt.productionAudit = audit;
    }
  }
  writeFileSync(join(outputDirectory, 'receipt.json'), JSON.stringify(receipt), {
    flag: 'wx',
    mode: 0o600,
  });
  return receipt;
}

function canonicalPrivateRepository(repo) {
  return repo?.full_name === repository && repo.private === true;
}

export async function verifyCompletedCiArtifact(event, transport) {
  const run = event?.workflow_run;
  if (
    event?.action !== 'completed' ||
    !canonicalPrivateRepository(event.repository) ||
    !canonicalPrivateRepository(run?.head_repository) ||
    run.event !== 'push' ||
    run.path !== workflow ||
    !branches.includes(run.head_branch) ||
    run.status !== 'completed' ||
    !['success', 'failure'].includes(run.conclusion) ||
    !gitSha.test(run.head_sha)
  ) {
    throw new Error('Not a completed private SDK branch run');
  }
  if (run.conclusion === 'failure') return verifyOrdinaryCiEvidence(event, transport);
  const reader = githubReleaseReader({
    getJson: transport.getJson,
    getBytes: transport.getBytes,
    selectRun: () => ({ runId: run.id, attempt: run.run_attempt }),
  });
  const { ci, artifact } = await reader.readVerifiedArtifact({
    repository,
    workflow,
    ref: `refs/heads/${run.head_branch}`,
    sha: run.head_sha,
  });
  return {
    runId: ci.runId,
    attempt: ci.attempt,
    sha: ci.sha,
    version: artifact.version,
    archiveSha256: artifact.archiveSha256,
    tarballSha256: artifact.sha256,
    integrity: artifact.integrity,
  };
}

export function githubArtifactTransport(token, request = fetch) {
  if (!token) throw new Error('Missing read-only GitHub Actions token');
  async function requestApi(url) {
    if (new URL(url).origin !== 'https://api.github.com')
      throw new Error('Unexpected GitHub API host');
    return request(url, {
      redirect: 'manual',
      signal: AbortSignal.timeout(30_000),
      headers: { authorization: `Bearer ${token}`, accept: 'application/vnd.github+json' },
    });
  }
  async function getPage(url) {
    const response = await requestApi(url);
    if (!response.ok) throw new Error(`GitHub API failed with status ${response.status}`);
    return { data: await response.json(), link: response.headers.get('link') };
  }
  return {
    getPage,
    async getJson(url) {
      return (await getPage(url)).data;
    },
    async getBytes(url, limit) {
      const redirect = await requestApi(url);
      if (redirect.status !== 302 || !redirect.headers.get('location')) {
        throw new Error('Missing GitHub artifact download redirect');
      }
      const location = new URL(redirect.headers.get('location'));
      if (
        location.protocol !== 'https:' ||
        location.username ||
        location.password ||
        location.hash
      ) {
        throw new Error('Invalid GitHub artifact download redirect');
      }
      // The GitHub API token stays on the API origin. Only the HTTPS URL from
      // the API redirect is used for the bounded archive download.
      const response = await request(location.href, {
        redirect: 'error',
        signal: AbortSignal.timeout(60_000),
      });
      if (!response.ok || !response.body) throw new Error('GitHub artifact download failed');
      const chunks = [];
      let length = 0;
      for await (const chunk of response.body) {
        length += chunk.byteLength;
        if (length > limit) throw new Error('GitHub artifact download exceeded the size limit');
        chunks.push(chunk);
      }
      return Buffer.concat(chunks, length);
    },
  };
}

async function main([mode, inputDirectory, outputDirectory], env) {
  const event = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, 'utf8'));
  if (
    ['prepare', 'prepare-with-production-audit'].includes(mode) &&
    env.GITHUB_EVENT_NAME === 'push' &&
    canonicalPrivateRepository(event.repository) &&
    env.GITHUB_REPOSITORY === repository &&
    env.GITHUB_REF === event.ref &&
    env.GITHUB_SHA === event.after
  ) {
    let productionAudit;
    if (mode === 'prepare-with-production-audit') {
      if (
        env.GITHUB_WORKFLOW_REF !== `${repository}/${workflow}@${env.GITHUB_REF}` ||
        env.GITHUB_WORKFLOW_SHA !== env.GITHUB_SHA ||
        !branches.some((branch) => env.GITHUB_REF === `refs/heads/${branch}`) ||
        event.deleted !== false
      )
        throw new Error('Unexpected canonical SDK audit context');
      try {
        productionAudit = captureProductionAudit({
          source: fileURLToPath(new URL('../', import.meta.url)),
          sha: env.GITHUB_SHA,
        });
      } catch {
        console.warn('SDK production audit unavailable; release evidence will omit it');
      }
    }
    const receipt = prepareCiArtifact({
      inputDirectory,
      outputDirectory,
      ref: env.GITHUB_REF,
      sha: env.GITHUB_SHA,
      runId: Number(env.GITHUB_RUN_ID),
      attempt: Number(env.GITHUB_RUN_ATTEMPT),
      productionAudit,
    });
    const { productionAudit: checked, ...metadata } = receipt;
    return mode === 'prepare-with-production-audit'
      ? { ...metadata, productionAuditCaptured: Boolean(checked) }
      : metadata;
  }
  if (
    mode === 'verify' &&
    env.GITHUB_EVENT_NAME === 'workflow_run' &&
    env.GITHUB_REPOSITORY === repository
  ) {
    const token = env.GH_TOKEN;
    delete env.GH_TOKEN;
    return verifyCompletedCiArtifact(event, githubArtifactTransport(token));
  }
  throw new Error('Unexpected SDK CI artifact command or GitHub context');
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    console.log(JSON.stringify(await main(process.argv.slice(2), process.env)));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
