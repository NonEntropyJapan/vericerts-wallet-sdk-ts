import { copyFileSync, mkdirSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { git } from '../lib/repo-files.mjs';
import { digest, inspectArtifact } from '../packed-consumer/archive.mjs';
import { packageName, planRelease } from '../release-plan.mjs';
import { decodeArtifact, maxArtifactSize } from '../release-readers.mjs';
import {
  ordinaryCiJobs,
  publisherCiJob,
  sdkJobsByName,
  successfulCiStep,
} from './artifact-ci-jobs.mjs';
import {
  actionsApi,
  canonical,
  classifyRef,
  positive,
  repositoryId,
  sha256,
  workflow,
} from './continuous-release.mjs';
import { describeNextWsException } from './next-ws-exception.mjs';
import { captureProductionAudit, productionAuditHasBlockers } from './production-audit.mjs';
import { readPages } from './rehearsal-actions-pages.mjs';

const maxAgeMs = 24 * 60 * 60 * 1000;
const purpose = 'sdk-continuous-release-audit-only';
const requiredJobs = [
  'Prepare continuous SDK plan',
  ...ordinaryCiJobs,
  'Produce continuous SDK evidence',
];
const within = (value, from, to) =>
  [value, from, to].every(positive) && from <= value && value <= to;
const nameList = (value) =>
  Array.isArray(value) && value.every((name) => typeof name === 'string' && name !== '');
// The producer audits bundled packages and the lock closure of dependencies and peers.
function validTargets(targets) {
  if (!targets) return false;
  const { audited, bundled, dependencies, peerDependencies } = targets;
  if (![audited, bundled, dependencies, peerDependencies].every(nameList)) return false;
  if (audited.length === 0 || bundled.length === 0) return false;
  const covered = new Set(audited);
  return [...bundled, ...dependencies, ...peerDependencies].every((name) => covered.has(name));
}
const readbackJob = 'Verify continuous SDK evidence';
const readbackStep = 'Verify same-attempt artifact and registry state';
const publishStep = 'Publish verified SDK tarball';
const artifactName = ({ runId, attempt }) => `sdk-continuous-artifact-${runId}-${attempt}`;

function requireEvidence(condition, message) {
  if (!condition) throw new Error(message);
}

export function openContinuousPlan(text, hash, run) {
  requireEvidence(
    sha256.test(hash) && digest(text) === hash,
    'Continuous SDK plan digest mismatch',
  );
  const result = JSON.parse(text);
  requireEvidence(
    isDeepStrictEqual(result.run, run) &&
      result.plan?.action === 'plan' &&
      result.input?.source?.sha === run.sha &&
      result.input.event?.kind === run.kind &&
      isDeepStrictEqual(planRelease(result.input), result.plan),
    'Continuous plan differs from its approved producer',
  );
  return result;
}

export function saveContinuousArtifact({
  source,
  prepared,
  inputDirectory,
  outputDirectory,
  captureAudit = captureProductionAudit,
}) {
  const { run, plan } = prepared;
  const packs = readdirSync(inputDirectory, { withFileTypes: true }).filter((entry) =>
    entry.name.endsWith('.tgz'),
  );
  requireEvidence(
    packs.length === 1 && packs[0].isFile(),
    'Continuous CI must supply the same tested tarball',
  );
  const tgz = join(inputDirectory, packs[0].name);
  const { artifact } = inspectArtifact(tgz);
  requireEvidence(
    artifact.name === packageName && artifact.version === plan.version,
    'Packed SDK version disagrees with the plan',
  );
  const productionAudit = captureAudit({ source, sha: run.sha });
  const receipt = JSON.stringify({
    purpose,
    run,
    version: artifact.version,
    tarballSha256: artifact.sha256,
    integrity: artifact.integrity,
    productionAudit: { ...productionAudit, runId: run.runId, attempt: run.attempt },
  });
  requireEvidence(
    Buffer.byteLength(receipt) <= 16 * 1024,
    'SDK production audit is too large for the existing receipt',
  );
  mkdirSync(outputDirectory, { mode: 0o700 });
  copyFileSync(tgz, join(outputDirectory, 'sdk.tgz'));
  writeFileSync(join(outputDirectory, 'receipt.json'), receipt, { flag: 'wx', mode: 0o600 });
  return digest(receipt);
}

function attemptIdentity(actual, run) {
  const branch = run.ref.split('/').at(-1);
  requireEvidence(
    actual?.id === run.runId &&
      actual.run_number === run.number &&
      actual.run_attempt === run.attempt &&
      actual.path === workflow &&
      canonical(actual.repository) &&
      canonical(actual.head_repository) &&
      actual.head_sha === run.sha &&
      actual.head_branch === branch &&
      actual.event === 'push' &&
      actual.status === 'in_progress',
    'Wrong active SDK CI attempt',
  );
}

export async function readContinuousArtifact({
  prepared,
  expected,
  transport,
  publishing = false,
  now = Date.now,
}) {
  const { run, plan } = prepared;
  requireEvidence(
    positive(expected.id) &&
      [expected.zip, expected.receipt, expected.lock].every((hash) => sha256.test(hash)),
    'Missing trusted SDK artifact digests',
  );
  const path = `${actionsApi}/runs/${run.runId}`;
  const attempt = `${path}/attempts/${run.attempt}`;
  const selected = await transport.getJson(attempt);
  attemptIdentity(selected, run);
  const jobs = await readPages(transport, `${attempt}/jobs`, 'jobs', { perPage: 5 });
  const byName = sdkJobsByName(jobs, run);
  const publisher = byName.get(publisherCiJob);
  const readback = byName.get(readbackJob);
  requireEvidence(
    requiredJobs.every(
      (name) =>
        byName.get(name).status === 'completed' && byName.get(name).conclusion === 'success',
    ),
    'Required SDK validation did not pass for the same run and attempt',
  );
  if (publishing) {
    const verified = successfulCiStep(readback, readbackStep);
    const sends = publisher?.steps?.filter((step) => step.name === publishStep) ?? [];
    requireEvidence(
      readback.status === 'completed' &&
        readback.conclusion === 'success' &&
        publisher?.status === 'in_progress' &&
        sends.length === 1 &&
        sends[0].status === 'in_progress' &&
        within(Date.parse(sends[0].started_at), verified.to, now()),
      'Current SDK publish step did not follow successful readback',
    );
  } else {
    requireEvidence(
      readback.status === 'in_progress' &&
        (!publisher ||
          ['queued', 'pending', 'waiting', 'requested'].includes(publisher.status) ||
          (publisher.status === 'completed' && publisher.conclusion === 'skipped')),
      'Required SDK validation did not pass for the same run and attempt',
    );
  }
  const aggregate = successfulCiStep(
    byName.get('SDK (validated candidate)'),
    'Require successful jobs and evidence for one SDK tarball',
  );
  const producer = byName.get('Produce continuous SDK evidence');
  const scan = successfulCiStep(producer, 'Write continuous SDK receipt');
  const upload = successfulCiStep(producer, 'Save continuous SDK artifact');
  requireEvidence(
    aggregate.to <= scan.from &&
      scan.to <= upload.from &&
      within(scan.from, Date.parse(selected.run_started_at), now()),
    'Unordered CI proof steps',
  );
  const { entry, receipt, packageArtifact, bytes } = await readContinuousArchive({
    run,
    transport,
    upload,
    expected,
    now,
  });
  requireEvidence(packageArtifact.version === plan.version, 'Wrong continuous SDK version');
  if (publishing) {
    const verified = successfulCiStep(readback, readbackStep);
    requireEvidence(upload.to <= verified.from, 'Readback preceded the SDK artifact upload');
  }
  const audit = receipt.productionAudit;
  const subject = audit?.subject;
  requireEvidence(
    audit?.runId === run.runId &&
      audit.attempt === run.attempt &&
      subject?.sha === run.sha &&
      subject.scope === 'production' &&
      subject.lockSha256 === expected.lock &&
      subject.platform === 'linux' &&
      subject.arch === 'x64' &&
      subject.toolchain?.bun === expected.bun &&
      sha256.test(subject.dependencyGraphSha256) &&
      validTargets(subject.targets) &&
      within(audit.checkedAt, scan.from, scan.to) &&
      within(audit.checkedAt, now() - maxAgeMs, now()) &&
      Date.parse(entry.expires_at) > now(),
    'Missing, expired or wrong production dependency audit',
  );
  attemptIdentity(await transport.getJson(path), run);
  const evidence = {
    ...run,
    artifactId: entry.id,
    version: plan.version,
    channel: plan.channel,
    archiveSha256: expected.zip,
    tarballSha256: packageArtifact.sha256,
    integrity: packageArtifact.integrity,
    auditReportSha256: audit.reportSha256,
    auditCheckedAt: audit.checkedAt,
    lockSha256: expected.lock,
  };
  if (productionAuditHasBlockers(subject, audit)) {
    const exception = describeNextWsException({
      plan,
      publishedLatest: prepared.input.state.latest,
      approval: evidence,
      subject,
      audit,
    });
    return {
      action: 'hold',
      reason: 'production-advisory-high-or-critical',
      ...(exception.action === 'exception-candidate-for-review' && { exception }),
    };
  }
  return { action: 'verified', evidence, ...(publishing && { bytes }) };
}

async function readContinuousArchive({ run, transport, upload, expected, now }) {
  const path = `${actionsApi}/runs/${run.runId}`;
  const name = artifactName(run);
  const [entry] = await readPages(transport, `${path}/artifacts`, 'artifacts', {
    filters: { name },
    expectedTotal: 1,
  });
  requireEvidence(
    (expected === undefined || entry.id === expected.id) &&
      entry.name === name &&
      entry.expired === false &&
      Date.parse(entry.expires_at) > now() &&
      /^sha256:[a-f0-9]{64}$/.test(entry.digest) &&
      (expected === undefined || entry.digest.slice(7) === expected.zip) &&
      positive(entry.size_in_bytes) &&
      entry.size_in_bytes <= maxArtifactSize &&
      entry.workflow_run?.id === run.runId &&
      entry.workflow_run.head_sha === run.sha &&
      entry.workflow_run.head_branch === run.ref.split('/').at(-1) &&
      entry.workflow_run.repository_id === repositoryId &&
      entry.workflow_run.head_repository_id === repositoryId &&
      within(Date.parse(entry.created_at), upload.from, upload.to) &&
      upload.to <= now(),
    'Wrong SDK artifact or upload window',
  );
  const bytes = await transport.getBytes(
    `${actionsApi}/artifacts/${entry.id}/zip`,
    maxArtifactSize,
  );
  requireEvidence(
    Buffer.isBuffer(bytes) &&
      bytes.length === entry.size_in_bytes &&
      digest(bytes) === entry.digest.slice(7),
    'Continuous SDK ZIP does not match CI',
  );
  const { receipt, receiptBytes, packageArtifact, bytes: tarball } = decodeArtifact(bytes);
  requireEvidence(
    (expected === undefined || digest(receiptBytes) === expected.receipt) &&
      receipt.purpose === purpose &&
      isDeepStrictEqual(receipt.run, run) &&
      packageArtifact.name === packageName &&
      receipt.version === packageArtifact.version &&
      receipt.tarballSha256 === packageArtifact.sha256 &&
      receipt.integrity === packageArtifact.integrity,
    'Continuous SDK receipt or tarball mismatch',
  );
  return { entry, receipt, packageArtifact, bytes: tarball };
}

// A completed workflow may have sent even if GitHub reports failure or
// cancellation. Only its actual step state and pre-send artifact can attest it.
export async function readCompletedContinuousPublish({
  row,
  transport,
  source,
  retained,
  now = Date.now,
}) {
  const path = `${actionsApi}/runs/${row.id}`;
  async function verifyAttempt(url) {
    const result = await transport.getJson(url);
    requireEvidence(
      [
        'id',
        'run_number',
        'run_attempt',
        'head_sha',
        'head_branch',
        'workflow_id',
        'event',
        'path',
        'status',
        'conclusion',
      ].every((key) => result?.[key] === row[key]) &&
        canonical(result.repository) &&
        canonical(result.head_repository),
      'Prior SDK publication attempt changed or was not canonical',
    );
    return result;
  }
  const selected = await verifyAttempt(`${path}/attempts/1`);
  const jobs = await readPages(transport, `${path}/attempts/1/jobs`, 'jobs', {});
  const byName = sdkJobsByName(jobs, { runId: row.id, attempt: 1, sha: row.head_sha });
  const publisher = byName.get(publisherCiJob);
  requireEvidence(
    row.status === 'completed' &&
      row.run_attempt === 1 &&
      publisher &&
      jobs.every((job) => job.status === 'completed'),
    'Prior SDK publication jobs are incomplete or use different inputs',
  );
  if (publisher.conclusion === 'skipped') {
    requireEvidence(!retained, 'Reviewed SDK checkpoint send is no longer in Actions');
    await verifyAttempt(path);
    return { send: 'not-started' };
  }
  const steps = publisher.steps?.filter((step) => step.name === publishStep);
  const send = steps?.[0];
  requireEvidence(
    steps?.length === 1 && send.status === 'completed',
    'Prior SDK submission step is unknown',
  );
  if (send.conclusion === 'skipped') {
    requireEvidence(!retained, 'Reviewed SDK checkpoint send is no longer in Actions');
    await verifyAttempt(path);
    return { send: 'not-started' };
  }

  const sentAt = Date.parse(send.started_at);
  const sendEndedAt = Date.parse(send.completed_at);
  const publisherReadback = byName.get(readbackJob);
  const verified = successfulCiStep(publisherReadback, readbackStep);
  const aggregate = successfulCiStep(
    byName.get('SDK (validated candidate)'),
    'Require successful jobs and evidence for one SDK tarball',
  );
  const producer = byName.get('Produce continuous SDK evidence');
  const receipt = successfulCiStep(producer, 'Write continuous SDK receipt');
  const upload = successfulCiStep(producer, 'Save continuous SDK artifact');
  const branch = row.head_branch;
  const ref = (['main', 'develop'].includes(branch) ? 'refs/heads/' : 'refs/tags/') + branch;
  const kind = classifyRef(ref);
  requireEvidence(
    row.event === 'push' &&
      kind &&
      positive(sentAt) &&
      Date.parse(selected.run_started_at) <= aggregate.from &&
      aggregate.to <= receipt.from &&
      receipt.to <= upload.from &&
      upload.to <= verified.from &&
      verified.to <= sentAt &&
      within(sendEndedAt, sentAt, now()) &&
      ['success', 'failure', 'cancelled', 'timed_out'].includes(send.conclusion) &&
      [...requiredJobs, readbackJob].every((name) => byName.get(name)?.conclusion === 'success'),
    'Prior SDK submission was not preceded by exact artifact validation',
  );
  const run = {
    repository: row.repository.full_name,
    ref,
    sha: row.head_sha,
    kind,
    runId: row.id,
    number: row.run_number,
    attempt: row.run_attempt,
  };
  const identity = {
    packageName,
    runId: run.runId,
    number: run.number,
    attempt: run.attempt,
    sha: run.sha,
    kind,
    ref,
    channel: kind === 'develop' ? 'next' : 'latest',
    fingerprint: digest(git(source, ['rev-parse', `${run.sha}^{tree}`]).trim()),
    ...(kind === 'tag' && { tagRef: ref }),
  };
  let proof = retained;
  if (proof) {
    requireEvidence(
      Object.entries(identity).every(([key, value]) => proof[key] === value),
      'Reviewed SDK checkpoint evidence belongs to another send',
    );
  } else {
    const { packageArtifact, entry } = await readContinuousArchive({ run, transport, upload, now });
    proof = {
      ...identity,
      version: packageArtifact.version,
      integrity: packageArtifact.integrity,
      artifactId: entry.id,
      archiveSha256: entry.digest.slice(7),
      tarballSha256: packageArtifact.sha256,
    };
  }
  await verifyAttempt(path);
  return {
    send: 'attempted',
    intent: { kind, ref, sha: run.sha },
    receipt: proof,
  };
}
