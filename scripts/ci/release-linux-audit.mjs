import assert from 'node:assert/strict';
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isMainModule } from '../lib/is-main-module.mjs';
import { git } from '../lib/repo-files.mjs';
import { digest, inspectArtifact } from '../packed-consumer/archive.mjs';
import { packageName } from '../release-plan.mjs';
import { decodeArtifact, maxArtifactSize } from '../release-readers.mjs';
import { githubArtifactTransport } from '../sdk-ci-artifact.mjs';
import { parseAdvisories } from './audit.mjs';
import { execute } from './environment.mjs';
import { projectSdk, validRevision } from './git-projection.mjs';
import { captureProductionAudit, productionAuditHasBlockers } from './production-audit.mjs';
import { readPages } from './rehearsal-actions-pages.mjs';

const repository = 'NonEntropyJapan/vericerts-wallet-sdk-ts';
const repositoryId = 1481929386;
const branch = 'sdk-release-linux-rehearsal';
const ref = `refs/heads/${branch}`;
const workflow = '.github/workflows/sdk-release-linux-verify.yml';
const source = fileURLToPath(new URL('../../', import.meta.url));
const purpose = 'branch-audit-rehearsal-only';
const produceStep = 'Prepare actual SDK and production audit';
const uploadStep = 'Save audited rehearsal artifact';
const maxAgeMs = 24 * 60 * 60 * 1000;
const sha256 = /^[a-f0-9]{64}$/;
const knownWs = 'https://github.com/advisories/GHSA-37g9-w4hg-h9qr';
const positive = (value) => Number.isSafeInteger(value) && value > 0;
const canonical = (repo) =>
  repo?.full_name === repository && repo.id === repositoryId && repo.private === true;
const artifactName = ({ runId, attempt }) => `sdk-branch-audit-rehearsal-${runId}-${attempt}`;
const within = (time, from, to) =>
  positive(time) && positive(from) && positive(to) && time >= from && time <= to;

function approvedRun(env) {
  const event = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, 'utf8'));
  const { GITHUB_SHA: sha } = env;
  const runId = Number(env.GITHUB_RUN_ID);
  const attempt = Number(env.GITHUB_RUN_ATTEMPT);
  assert.ok(
    canonical(event.repository) &&
      event.ref === ref &&
      event.deleted === false &&
      env.GITHUB_REPOSITORY === repository &&
      env.GITHUB_EVENT_NAME === 'push' &&
      env.GITHUB_REF === ref &&
      env.GITHUB_WORKFLOW_REF === `${repository}/${workflow}@${ref}` &&
      validRevision(sha) &&
      event.after === sha &&
      env.GITHUB_WORKFLOW_SHA === sha &&
      git(source, ['rev-parse', 'HEAD']).trim() === sha &&
      positive(runId) &&
      attempt === 1,
    'Expected the first attempt of the exact private rehearsal branch push',
  );
  return { repository, workflow, ref, sha, runId, attempt };
}

export function prepareBranchArtifact(run, output, { offline = false, spawn } = {}) {
  const scratch = mkdtempSync(join(tmpdir(), 'sdk-branch-audit-'));
  try {
    const { workspace } = projectSdk(source, join(scratch, 'pack'), { head: run.sha });
    const cache = process.env.BUN_INSTALL_CACHE_DIR;
    const env = cache ? { BUN_INSTALL_CACHE_DIR: cache } : {};
    const installMode = offline ? '--offline' : '--prefer-offline';
    execute('bun', ['install', '--frozen-lockfile', installMode], workspace, { env });
    mkdirSync(output, { mode: 0o700 });
    execute('npm', ['pack', '--offline', '--logs-max=0', '--pack-destination', output], workspace, {
      env,
    });
    const packs = readdirSync(output, { withFileTypes: true });
    assert.ok(packs.length === 1 && packs[0].isFile() && packs[0].name.endsWith('.tgz'));
    const tgz = join(output, 'sdk.tgz');
    renameSync(join(output, packs[0].name), tgz);
    const { artifact } = inspectArtifact(tgz);
    assert.equal(artifact.name, packageName);
    assert.equal(git(workspace, ['status', '--porcelain']).trim(), '');
    const audit = captureProductionAudit({
      source,
      sha: run.sha,
      spawn,
      installFlags: ['--frozen-lockfile', '--backend=copyfile', installMode],
    });
    const receipt = JSON.stringify({
      purpose,
      run,
      version: artifact.version,
      tarballSha256: artifact.sha256,
      integrity: artifact.integrity,
      productionAudit: { ...audit, runId: run.runId, attempt: run.attempt },
    });
    assert.ok(
      Buffer.byteLength(receipt) <= 16 * 1024,
      'Audit does not fit the existing receipt bound',
    );
    writeFileSync(join(output, 'receipt.json'), receipt, { flag: 'wx', mode: 0o600 });
    return digest(receipt);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

function verifyRun(apiRun, run) {
  assert.ok(
    apiRun?.id === run.runId &&
      apiRun.run_attempt === run.attempt &&
      canonical(apiRun.repository) &&
      canonical(apiRun.head_repository) &&
      apiRun.path === workflow &&
      apiRun.event === 'push' &&
      apiRun.head_branch === branch &&
      apiRun.head_sha === run.sha &&
      apiRun.status === 'in_progress',
    'Wrong rehearsal run or attempt',
  );
}

function successfulStep(job, name) {
  const steps = job.steps?.filter((step) => step.name === name);
  assert.ok(
    steps?.length === 1 && steps[0].status === 'completed' && steps[0].conclusion === 'success',
    'Missing successful rehearsal step',
  );
  return { from: Date.parse(steps[0].started_at), to: Date.parse(steps[0].completed_at) };
}

export function auditControls(audit, subject) {
  assert.equal(
    productionAuditHasBlockers(subject, audit),
    true,
    'Expected live High/Critical to block',
  );
  assert.ok(
    parseAdvisories(audit.report).some(
      (entry) => entry.pkgName === 'ws' && entry.severity === 'high' && entry.url === knownWs,
    ),
    'Expected the known ws High in the live scan',
  );
  assert.equal(
    productionAuditHasBlockers(subject, { ...audit, report: '{}', reportSha256: digest('{}') }),
    false,
    'Synthetic clean control must pass the normal advisory gate',
  );
  return { liveAudit: 'blocked', syntheticCleanAudit: 'passed' };
}

export async function verifyBranchArtifact(run, expected, transport, now = Date.now) {
  assert.ok(
    positive(expected.id) &&
      sha256.test(expected.zip) &&
      sha256.test(expected.receipt) &&
      sha256.test(expected.lock),
    'Missing trusted rehearsal digests',
  );
  const api = `https://api.github.com/repos/${repository}/actions`;
  const path = `${api}/runs/${run.runId}`;
  const attempt = `${path}/attempts/${run.attempt}`;
  const canonicalAttempt = await transport.getJson(attempt);
  verifyRun(canonicalAttempt, run);
  const jobs = await readPages(transport, `${attempt}/jobs`, 'jobs', {
    expectedTotal: 2,
    perPage: 1,
  });
  assert.ok(
    jobs.every(
      (job) =>
        job.run_id === run.runId &&
        job.head_sha === run.sha &&
        (job.run_attempt === undefined || job.run_attempt === run.attempt),
    ),
    'Mixed rehearsal jobs',
  );
  const producer = jobs.find((job) => job.name === 'Prepare SDK audit evidence');
  assert.ok(
    producer?.status === 'completed' &&
      producer.conclusion === 'success' &&
      jobs.some((job) => job.name === 'Read same-attempt SDK audit evidence'),
    'Missing rehearsal jobs',
  );
  const scan = successfulStep(producer, produceStep);
  const upload = successfulStep(producer, uploadStep);
  const name = artifactName(run);
  const [entry] = await readPages(transport, `${path}/artifacts`, 'artifacts', {
    filters: { name },
    expectedTotal: 1,
  });
  const created = Date.parse(entry.created_at);
  const started = Date.parse(canonicalAttempt.run_started_at);
  const uploaded = now();
  assert.ok(
    entry.id === expected.id &&
      entry.name === name &&
      entry.expired === false &&
      Date.parse(entry.expires_at) > uploaded &&
      positive(entry.size_in_bytes) &&
      entry.size_in_bytes <= maxArtifactSize &&
      entry.digest === `sha256:${expected.zip}` &&
      entry.workflow_run?.id === run.runId &&
      entry.workflow_run.repository_id === repositoryId &&
      entry.workflow_run.head_repository_id === repositoryId &&
      entry.workflow_run.head_branch === branch &&
      entry.workflow_run.head_sha === run.sha &&
      within(scan.from, started, scan.to) &&
      scan.to <= upload.from &&
      within(created, upload.from, upload.to) &&
      upload.to <= uploaded,
    'Artifact metadata is outside the approved rehearsal upload',
  );
  const zip = await transport.getBytes(`${api}/artifacts/${entry.id}/zip`, maxArtifactSize);
  assert.ok(
    Buffer.isBuffer(zip) && zip.length === entry.size_in_bytes && digest(zip) === expected.zip,
    'Rehearsal ZIP bytes mismatch',
  );
  const { receipt, receiptBytes, packageArtifact } = decodeArtifact(zip);
  assert.ok(digest(receiptBytes) === expected.receipt && receipt?.purpose === purpose);
  assert.deepEqual(receipt.run, run);
  assert.ok(
    packageArtifact.name === packageName &&
      receipt.version === packageArtifact.version &&
      receipt.tarballSha256 === packageArtifact.sha256 &&
      receipt.integrity === packageArtifact.integrity,
    'Rehearsal SDK tarball is inconsistent with its receipt',
  );
  const audit = receipt.productionAudit;
  const subject = audit?.subject;
  const finishedAt = now();
  assert.ok(
    audit?.runId === run.runId &&
      audit.attempt === run.attempt &&
      subject?.sha === run.sha &&
      subject.scope === 'production' &&
      subject.lockSha256 === expected.lock &&
      sha256.test(subject.dependencyGraphSha256) &&
      within(audit.checkedAt, scan.from, scan.to) &&
      finishedAt >= uploaded &&
      finishedAt - audit.checkedAt <= maxAgeMs &&
      Date.parse(entry.expires_at) > finishedAt,
    'Wrong or stale production audit for the SDK package',
  );
  const controls = auditControls(audit, subject);
  verifyRun(await transport.getJson(path), run);
  return {
    purpose,
    runId: run.runId,
    attempt: run.attempt,
    sha: run.sha,
    artifactId: entry.id,
    archiveSha256: expected.zip,
    tarballSha256: receipt.tarballSha256,
    integrity: receipt.integrity,
    jobsPages: 2,
    ...controls,
  };
}

if (isMainModule(import.meta.url)) {
  const run = approvedRun(process.env);
  if (process.argv[2] === 'prepare') {
    const receipt = prepareBranchArtifact(run, join(process.env.RUNNER_TEMP, 'sdk-branch-audit'));
    appendFileSync(process.env.GITHUB_OUTPUT, `receipt=${receipt}\n`);
  } else if (process.argv[2] === 'read') {
    const token = process.env.GH_TOKEN;
    delete process.env.GH_TOKEN;
    const result = await verifyBranchArtifact(
      run,
      {
        id: Number(process.env.SDK_ARTIFACT_ID),
        zip: process.env.SDK_ARCHIVE_DIGEST,
        receipt: process.env.SDK_RECEIPT_DIGEST,
        lock: digest(git(source, ['show', `${run.sha}:bun.lock`])),
      },
      githubArtifactTransport(token),
    );
    console.log(JSON.stringify(result));
  } else {
    throw new Error('Expected audited rehearsal prepare or read');
  }
}
