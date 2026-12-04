import { readSdkCiArchive } from '../release-readers.mjs';
import { readPages } from './rehearsal-actions-pages.mjs';

export const ordinaryCiJobs = [
  'verify',
  'SDK (Bun)',
  'SDK (Bun static checks)',
  'SDK (Bun build)',
  'SDK (Node 20 LTS)',
  'SDK (Node 22)',
  'SDK (validated candidate)',
];
export const releaseCiJobs = [
  'Prepare continuous SDK plan',
  'Produce continuous SDK evidence',
  'Verify continuous SDK evidence',
];
export const publisherCiJob = 'Publish continuous SDK';
const repoId = 1481929386;
const positive = (value) => Number.isSafeInteger(value) && value > 0;

function requireEvidence(condition, message) {
  if (!condition) throw new Error(message);
}

export function sdkJobsByName(jobs, { runId, attempt, sha }) {
  const names = new Set([...ordinaryCiJobs, ...releaseCiJobs, publisherCiJob]);
  const byName = new Map(jobs.map((job) => [job.name, job]));
  requireEvidence(
    byName.size === jobs.length &&
      jobs.every(
        (job) =>
          names.has(job.name) &&
          job.run_id === runId &&
          job.head_sha === sha &&
          (job.run_attempt === undefined || job.run_attempt === attempt),
      ),
    'SDK evidence mixes jobs or attempts or includes an unreviewed job',
  );
  requireEvidence(
    [...ordinaryCiJobs, ...releaseCiJobs].every((name) => byName.has(name)),
    'Required SDK CI job names are incomplete',
  );
  return byName;
}

export function successfulCiStep(job, name) {
  const matches = job?.steps?.filter((step) => step.name === name) ?? [];
  const [step] = matches;
  const from = Date.parse(step?.started_at);
  const to = Date.parse(step?.completed_at);
  requireEvidence(
    matches.length === 1 &&
      step.status === 'completed' &&
      step.conclusion === 'success' &&
      positive(from) &&
      positive(to) &&
      from <= to,
    'Missing successful SDK artifact proof step',
  );
  return { from, to };
}

function expectedOrdinaryRun(actual, eventRun) {
  const same = [
    'id',
    'workflow_id',
    'run_attempt',
    'event',
    'path',
    'head_sha',
    'head_branch',
    'status',
    'conclusion',
  ].every((key) => actual?.[key] === eventRun[key]);
  requireEvidence(
    same &&
      [actual.repository, actual.head_repository].every(
        (repo) =>
          repo?.id === repoId &&
          repo.full_name === eventRun.head_repository.full_name &&
          repo.private === true,
      ),
    'Ordinary SDK evidence has a different workflow run or attempt',
  );
  return actual;
}

// This outcome is usable only by the read-only SDK Artifact Check.
// Keep the failure on the run and require successful ordinary producers.
export async function verifyOrdinaryCiEvidence(event, { getJson, getPage, getBytes }) {
  const run = event.workflow_run;
  requireEvidence(
    event.repository.id === repoId &&
      run.head_repository.id === repoId &&
      positive(run.id) &&
      positive(run.workflow_id) &&
      positive(run.run_attempt) &&
      ['success', 'failure'].includes(run.conclusion),
    'Not a verifiable private SDK branch run',
  );
  const api = `https://api.github.com/repos/${event.repository.full_name}/actions`;
  const path = `${api}/runs/${run.id}`;
  const attempt = `${path}/attempts/${run.run_attempt}`;
  const selected = expectedOrdinaryRun(await getJson(attempt), run);
  expectedOrdinaryRun(await getJson(path), run);
  const jobs = await readPages({ getPage }, `${attempt}/jobs`, 'jobs', {
    perPage: 5,
  });
  const byName = sdkJobsByName(jobs, {
    runId: run.id,
    attempt: run.run_attempt,
    sha: run.head_sha,
  });
  requireEvidence(
    jobs.every((job) => job.status === 'completed') &&
      ordinaryCiJobs.every((name) => byName.get(name).conclusion === 'success'),
    'An ordinary SDK CI job did not succeed',
  );
  const releaseJobs = [
    ...releaseCiJobs,
    ...(byName.has(publisherCiJob) ? [publisherCiJob] : []),
  ].map((name) => ({ name, conclusion: byName.get(name).conclusion }));
  const failed = releaseJobs.some(({ conclusion }) =>
    ['failure', 'timed_out'].includes(conclusion),
  );
  requireEvidence(
    releaseJobs.every(({ conclusion }) =>
      ['success', 'skipped', 'failure', 'timed_out'].includes(conclusion),
    ) && failed === (run.conclusion === 'failure'),
    'SDK CI failure is not isolated to continuous release jobs',
  );
  const producer = byName.get('SDK (validated candidate)');
  const gate = successfulCiStep(
    producer,
    'Require successful jobs and evidence for one SDK tarball',
  );
  const receipt = successfulCiStep(producer, 'Verify the packed SDK and write its CI receipt');
  const upload = successfulCiStep(producer, 'Save verified SDK tarball and receipt');
  const start = Date.parse(selected.run_started_at);
  requireEvidence(
    positive(start) &&
      start <= gate.from &&
      gate.to <= receipt.from &&
      receipt.to <= upload.from &&
      upload.to <= Date.now(),
    'Unordered ordinary SDK artifact proof',
  );
  const [entry] = await readPages({ getPage }, `${path}/artifacts`, 'artifacts', {
    filters: { name: `sdk-release-${run.id}-${run.run_attempt}` },
    expectedTotal: 1,
  });
  const created = Date.parse(entry.created_at);
  requireEvidence(
    entry.workflow_run?.id === run.id &&
      entry.workflow_run.repository_id === repoId &&
      entry.workflow_run.head_repository_id === repoId &&
      entry.workflow_run.head_branch === run.head_branch &&
      entry.workflow_run.head_sha === run.head_sha &&
      created >= upload.from &&
      created <= upload.to &&
      Date.parse(entry.expires_at) > Date.now(),
    'Ordinary SDK artifact does not match its successful upload',
  );
  const { packageArtifact } = await readSdkCiArchive({
    entry,
    getBytes,
    ref: `refs/heads/${run.head_branch}`,
    sha: run.head_sha,
    runId: run.id,
    attempt: run.run_attempt,
  });
  expectedOrdinaryRun(await getJson(path), run);
  return {
    runId: run.id,
    attempt: run.run_attempt,
    sha: run.head_sha,
    version: packageArtifact.version,
    archiveSha256: entry.digest.slice('sha256:'.length),
    tarballSha256: packageArtifact.sha256,
    integrity: packageArtifact.integrity,
    ...(run.conclusion === 'failure' && {
      scope: 'ordinary-sdk-ci',
      producerRunConclusion: run.conclusion,
      releaseJobs,
    }),
  };
}
