import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { digest, inspectArtifact } from './packed-consumer/archive.mjs';
import { comparisonPackVersion, packageName } from './release-plan.mjs';

const repository = 'NonEntropyJapan/vericerts-wallet-sdk-ts';
const workflow = '.github/workflows/ci.yml';
const api = `https://api.github.com/repos/${repository}`;
const registry = `https://registry.npmjs.org/${encodeURIComponent(packageName)}`;
export const maxArtifactSize = 32 * 1024 * 1024;
const maxProductionAuditAgeMs = 24 * 60 * 60 * 1000;
const shaPattern = /^[a-f0-9]{40}$/;
const releaseRef = /^refs\/(?:heads\/(?:main|develop)|tags\/v\d+\.\d+\.\d+)$/;

function requireEvidence(condition, message) {
  if (!condition) throw new Error(message);
}

function isId(value) {
  return Number.isSafeInteger(value) && value > 0;
}

export function decodeArtifact(zipBytes) {
  const directory = mkdtempSync(join(tmpdir(), 'sdk-ci-archive-'));
  try {
    const zipPath = join(directory, 'artifact.zip');
    writeFileSync(zipPath, zipBytes, { flag: 'wx', mode: 0o600 });
    const readZip = (args, maxBuffer = maxArtifactSize) =>
      execFileSync('unzip', args, { cwd: directory, maxBuffer });
    const listing = readZip(['-Z1', zipPath], 4096).toString().trim().split('\n').sort();
    requireEvidence(
      listing.length === 2 && listing[0] === 'receipt.json' && listing[1] === 'sdk.tgz',
      'Unexpected CI artifact archive entries',
    );
    // Stream the two named entries to memory. No ZIP member is extracted to a path.
    const receiptBytes = readZip(['-p', zipPath, 'receipt.json'], 16 * 1024);
    const receipt = JSON.parse(receiptBytes);
    const bytes = readZip(['-p', zipPath, 'sdk.tgz']);
    const tarball = join(directory, 'sdk.tgz');
    writeFileSync(tarball, bytes, { flag: 'wx', mode: 0o600 });
    const { artifact: packageArtifact, pkg } = inspectArtifact(tarball);
    requireEvidence(
      pkg.private !== true && pkg.version !== comparisonPackVersion,
      'Private comparison tarball cannot be release evidence',
    );
    return { receipt, receiptBytes, bytes, packageArtifact };
  } finally {
    rmSync(directory, { force: true, recursive: true });
  }
}

// Callers verify the producer attempt before reading a declared CI bundle.
export async function readSdkCiArchive({ entry, getBytes, ref, sha, runId, attempt, version }) {
  const name = `sdk-release-${runId}-${attempt}`;
  requireEvidence(
    entry?.name === name &&
      isId(entry.id) &&
      entry.expired === false &&
      Number.isSafeInteger(entry.size_in_bytes) &&
      entry.size_in_bytes > 0 &&
      entry.size_in_bytes <= maxArtifactSize &&
      /^sha256:[a-f0-9]{64}$/.test(entry.digest),
    'Missing or ambiguous SDK CI artifact',
  );
  const archive = await getBytes(`${api}/actions/artifacts/${entry.id}/zip`, maxArtifactSize);
  requireEvidence(
    Buffer.isBuffer(archive) &&
      archive.length === entry.size_in_bytes &&
      entry.digest === `sha256:${digest(archive)}`,
    'CI artifact archive digest mismatch',
  );
  const { receipt, bytes, packageArtifact } = decodeArtifact(archive);
  requireEvidence(
    receipt?.repository === repository &&
      receipt.workflow === workflow &&
      receipt.ref === ref &&
      receipt.sha === sha &&
      receipt.runId === runId &&
      receipt.attempt === attempt &&
      packageArtifact.name === packageName &&
      receipt.version === packageArtifact.version &&
      (version === undefined || packageArtifact.version === version) &&
      receipt.sha256 === packageArtifact.sha256 &&
      receipt.integrity === packageArtifact.integrity,
    'CI receipt and verified tarball mismatch',
  );
  return { receipt, bytes, packageArtifact };
}

function verifyProductionAudit({ request, receipt, entry, run, now }) {
  const audit = receipt.productionAudit;
  const { id, run_attempt: attempt } = run;
  const approved = request.productionAudit;
  const startedAt = Date.parse(run.run_started_at);
  const uploadedAt = Date.parse(entry.created_at);
  requireEvidence(
    approved.runId === id &&
      approved.attempt === attempt &&
      approved.artifactId === entry.id &&
      `sha256:${approved.archiveSha256}` === entry.digest &&
      approved.tarballSha256 === receipt.sha256 &&
      approved.integrity === receipt.integrity,
    'SDK production audit artifact differs from its approval',
  );
  requireEvidence(
    audit?.status === 'completed' &&
      audit.runId === id &&
      audit.attempt === attempt &&
      audit.subject?.sha === receipt.sha &&
      audit.subject.scope === 'production' &&
      typeof audit.report === 'string' &&
      digest(audit.report) === audit.reportSha256,
    'Missing or incomplete SDK production audit',
  );
  requireEvidence(
    [audit.checkedAt, startedAt, uploadedAt, now].every(
      (time) => Number.isSafeInteger(time) && time > 0,
    ) &&
      audit.checkedAt >= startedAt &&
      audit.checkedAt <= uploadedAt &&
      uploadedAt <= now,
    'Stale or inconsistent SDK production audit',
  );
  requireEvidence(now - audit.checkedAt <= maxProductionAuditAgeMs, 'Expired SDK production audit');
  requireEvidence(
    approved.freshAfter === undefined ||
      (Number.isSafeInteger(approved.freshAfter) &&
        approved.freshAfter > 0 &&
        audit.checkedAt >= approved.freshAfter),
    'Stale or inconsistent SDK production audit',
  );
  return audit;
}

// Transports are supplied by the caller. Only the official repository's
// structured ref/run endpoints and the fixed artifact download endpoint are used.
export function githubReleaseReader({ getJson, getBytes, selectRun, now = Date.now }) {
  return {
    async readRef(ref) {
      requireEvidence(releaseRef.test(ref), 'Unexpected SDK release ref');
      const response = await getJson(`${api}/git/ref/${ref.slice('refs/'.length)}`);
      requireEvidence(
        response?.ref === ref && shaPattern.test(response.object?.sha),
        'Unconfirmed Git ref',
      );
      if (response.object.type === 'commit') return response.object.sha;
      requireEvidence(
        ref.startsWith('refs/tags/') && response.object.type === 'tag',
        'Unexpected Git ref object',
      );
      const tag = await getJson(`${api}/git/tags/${response.object.sha}`);
      requireEvidence(
        tag?.sha === response.object.sha &&
          tag.tag === ref.slice('refs/tags/'.length) &&
          tag.object?.type === 'commit' &&
          shaPattern.test(tag.object.sha),
        'Unconfirmed annotated Git tag',
      );
      return tag.object.sha;
    },
    async readVerifiedArtifact(request) {
      const { ref, sha, version } = request;
      requireEvidence(
        request.repository === repository &&
          request.workflow === workflow &&
          ['refs/heads/main', 'refs/heads/develop'].includes(ref) &&
          shaPattern.test(sha),
        'Untrusted SDK CI request',
      );
      const { runId, attempt } = (await selectRun(request)) ?? {};
      requireEvidence(isId(runId) && isId(attempt), 'Missing CI run identity');
      const runPath = `${api}/actions/runs/${runId}`;
      const run = await getJson(runPath);
      requireEvidence(
        run?.id === runId &&
          run.run_attempt === attempt &&
          run.repository?.full_name === repository &&
          run.head_repository?.full_name === repository &&
          (!(request.requirePrivate || request.productionAudit) ||
            (run.repository?.private === true && run.head_repository?.private === true)) &&
          run.path === workflow &&
          run.event === 'push' &&
          run.head_sha === sha &&
          run.head_branch === ref.slice('refs/heads/'.length) &&
          run.status === 'completed' &&
          run.conclusion === 'success',
        'Unverified canonical SDK CI run',
      );

      const name = `sdk-release-${runId}-${attempt}`;
      const list = await getJson(`${runPath}/artifacts?name=${name}&per_page=100`);
      const [entry] = list?.artifacts ?? [];
      requireEvidence(
        list?.total_count === 1 && list.artifacts.length === 1,
        'Missing or ambiguous SDK CI artifact',
      );
      const { receipt, bytes, packageArtifact } = await readSdkCiArchive({
        entry,
        getBytes,
        ref,
        sha,
        runId,
        attempt,
        version,
      });
      const productionAudit = request.productionAudit
        ? verifyProductionAudit({ request, receipt, entry, run, now: now() })
        : undefined;
      return {
        ci: {
          repository,
          workflow,
          event: 'push',
          ref,
          sha,
          status: run.status,
          conclusion: run.conclusion,
          runId,
          attempt,
        },
        artifact: {
          ...packageArtifact,
          repository,
          sha,
          runId,
          attempt,
          id: entry.id,
          bytes,
          archiveSha256: entry.digest.slice('sha256:'.length),
          ...(productionAudit && { productionAudit }),
        },
      };
    },
  };
}

export function npmReleaseReader({ getJson }) {
  async function readPackument() {
    const data = await getJson(registry);
    const entries = data?.versions;
    const tags = data?.['dist-tags'];
    requireEvidence(
      data?.name === packageName &&
        entries &&
        typeof entries === 'object' &&
        !Array.isArray(entries) &&
        tags &&
        typeof tags === 'object' &&
        !Array.isArray(tags) &&
        typeof tags.latest === 'string' &&
        Object.hasOwn(entries, tags.latest) &&
        (!Object.hasOwn(tags, 'next') ||
          (typeof tags.next === 'string' && Object.hasOwn(entries, tags.next))),
      'Unconfirmed npm package metadata',
    );
    return {
      entries,
      versions: Object.keys(entries),
      distTags: { latest: tags.latest, next: tags.next ?? null },
    };
  }

  return {
    async readRegistry(name, version) {
      requireEvidence(name === packageName, 'Unexpected npm package');
      const { entries, versions, distTags } = await readPackument();
      let observed = null;
      if (Object.hasOwn(entries, version)) {
        const entry = entries[version];
        requireEvidence(
          entry?.name === packageName &&
            entry.version === version &&
            /^sha512-[A-Za-z0-9+/]{85}[AQgw]==$/.test(entry.dist?.integrity),
          'Unconfirmed npm version integrity',
        );
        observed = { version, integrity: entry.dist.integrity };
      }
      return { versions, distTags, package: observed };
    },
  };
}
