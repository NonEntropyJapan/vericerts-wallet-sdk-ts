import { copyFileSync, mkdirSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { digest, inspectArtifact } from '../packed-consumer/archive.mjs';
import { packageName, planRelease } from '../release-plan.mjs';
import { decodeArtifact, maxArtifactSize } from '../release-readers.mjs';
import {
  actionsApi,
  canonical,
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
const proofSteps = [
  'Require successful jobs and evidence for one SDK tarball',
  'Write continuous SDK receipt',
  'Save continuous SDK artifact',
];
const requiredJobs = [
  'Prepare continuous SDK plan',
  'verify',
  'SDK (Bun)',
  'SDK (Bun static checks)',
  'SDK (Bun build)',
  'SDK (Node 20 LTS)',
  'SDK (Node 22)',
  'SDK (validated candidate)',
];
const within = (value, from, to) =>
  [value, from, to].every(positive) && from <= value && value <= to;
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

function proofTimes(job) {
  const times = proofSteps.map((name) => {
    const matches = job.steps?.filter((step) => step.name === name) ?? [];
    const [step] = matches;
    const from = Date.parse(step?.started_at);
    const to = Date.parse(step?.completed_at);
    requireEvidence(
      matches.length === 1 &&
        step.status === 'completed' &&
        step.conclusion === 'success' &&
        within(from, 1, to),
      'Missing successful SDK artifact proof step',
    );
    return { from, to };
  });
  requireEvidence(
    times[0].to <= times[1].from && times[1].to <= times[2].from,
    'Unordered CI proof steps',
  );
  return times;
}

export async function readContinuousArtifact({ prepared, expected, transport, now = Date.now }) {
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
  const jobs = await readPages(transport, `${attempt}/jobs`, 'jobs', {
    perPage: 5,
    expectedTotal: requiredJobs.length + 1,
  });
  requireEvidence(
    jobs.every(
      (job) =>
        job.run_id === run.runId &&
        job.head_sha === run.sha &&
        (job.run_attempt === undefined || job.run_attempt === run.attempt),
    ) &&
      jobs.some((job) => job.name === 'Verify continuous SDK evidence') &&
      requiredJobs.every(
        (name) =>
          jobs.filter(
            (job) =>
              job.name === name && job.status === 'completed' && job.conclusion === 'success',
          ).length === 1,
      ),
    'Required SDK validation did not pass for the same run and attempt',
  );
  const [, scan, upload] = proofTimes(jobs.find((job) => job.name === 'SDK (validated candidate)'));
  const name = artifactName(run);
  const [entry] = await readPages(transport, `${path}/artifacts`, 'artifacts', {
    filters: { name },
    expectedTotal: 1,
  });
  requireEvidence(
    entry.id === expected.id &&
      entry.name === name &&
      entry.expired === false &&
      Date.parse(entry.expires_at) > now() &&
      entry.digest === `sha256:${expected.zip}` &&
      positive(entry.size_in_bytes) &&
      entry.size_in_bytes <= maxArtifactSize &&
      entry.workflow_run?.id === run.runId &&
      entry.workflow_run.head_sha === run.sha &&
      entry.workflow_run.head_branch === selected.head_branch &&
      entry.workflow_run.repository_id === repositoryId &&
      entry.workflow_run.head_repository_id === repositoryId &&
      within(scan.from, Date.parse(selected.run_started_at), now()) &&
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
      digest(bytes) === expected.zip,
    'Continuous SDK ZIP does not match CI',
  );
  const { receipt, receiptBytes, packageArtifact } = decodeArtifact(bytes);
  requireEvidence(
    digest(receiptBytes) === expected.receipt &&
      receipt.purpose === purpose &&
      isDeepStrictEqual(receipt.run, run) &&
      packageArtifact.name === packageName &&
      receipt.version === plan.version &&
      packageArtifact.version === plan.version &&
      receipt.tarballSha256 === packageArtifact.sha256 &&
      receipt.integrity === packageArtifact.integrity,
    'Continuous SDK receipt or tarball mismatch',
  );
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
  return { action: 'verified', evidence };
}
