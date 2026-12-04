import assert from 'node:assert/strict';
import { readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { digest, inspectArtifact } from '../packed-consumer/archive.mjs';
import { fixture } from '../packed-consumer/artifact-fixtures.mjs';
import { githubArtifactTransport } from '../sdk-ci-artifact.mjs';
import { execute } from './environment.mjs';
import { auditControls, verifyBranchArtifact } from './release-linux-audit.mjs';

const repository = 'NonEntropyJapan/vericerts-wallet-sdk-ts';
const repo = { full_name: repository, id: 1481929386, private: true };
const branch = 'sdk-release-linux-rehearsal';
const run = {
  repository,
  ref: `refs/heads/${branch}`,
  workflow: '.github/workflows/sdk-release-linux-verify.yml',
  sha: 'a'.repeat(40),
  runId: 1234,
  attempt: 1,
};
const now = Date.UTC(2026, 11, 4, 12);
const iso = (offset) => new Date(now + offset * 1000).toISOString();
const report = JSON.stringify({
  ws: [{ severity: 'high', url: 'https://github.com/advisories/GHSA-37g9-w4hg-h9qr' }],
});
const subject = {
  sha: run.sha,
  scope: 'production',
  lockSha256: 'b'.repeat(64),
  dependencyGraphSha256: 'c'.repeat(64),
};
const audit = {
  status: 'completed',
  runId: run.runId,
  attempt: run.attempt,
  subject,
  checkedAt: now - 25_000,
  report,
  reportSha256: digest(report),
};

test('audit controls distinguish a known High and a clean synthetic report', () => {
  assert.deepEqual(auditControls(audit, subject), {
    liveAudit: 'blocked',
    syntheticCleanAudit: 'passed',
  });
  assert.throws(
    () => auditControls({ ...audit, reportSha256: 'f'.repeat(64) }, subject),
    /does not match/,
  );
  const clean = '{}';
  assert.throws(
    () => auditControls({ ...audit, report: clean, reportSha256: digest(clean) }, subject),
    /Expected live High/,
  );
});

test('readback requires two actual job pages and a same-attempt digest-bound ZIP and audit', async (t) => {
  const { root, tarball } = fixture();
  t.after(() => rmSync(root, { force: true, recursive: true }));
  const { artifact } = inspectArtifact(tarball);
  const api = `https://api.github.com/repos/${repository}/actions`;
  const path = `${api}/runs/${run.runId}`;
  const zipUrl = `${api}/artifacts/55/zip`;
  const signed = 'https://storage.example/approved.zip';
  async function read(fault) {
    const receipt = JSON.stringify({
      purpose: 'branch-audit-rehearsal-only',
      run,
      version: artifact.version,
      tarballSha256: artifact.sha256,
      integrity: artifact.integrity,
      productionAudit: {
        ...audit,
        ...(fault === 'audit window' ? { checkedAt: now - 16_000 } : {}),
      },
    });
    writeFileSync(join(root, 'receipt.json'), receipt);
    const file = `archive-${fault ?? 'valid'}.zip`;
    execute('zip', ['-q', file, 'receipt.json', 'sdk.tgz'], root);
    const bytes = readFileSync(join(root, file));
    const zip = digest(bytes);
    const pages = [];
    let fetched = false;
    const transport = githubArtifactTransport('fixture-token', async (url, request) => {
      if (url === signed) {
        assert.equal(request.headers, undefined);
        fetched = true;
        return new Response(fault === 'invalid ZIP' ? Buffer.from('wrong bytes') : bytes);
      }
      assert.equal(request.headers.authorization, 'Bearer fixture-token');
      const { origin, pathname, searchParams } = new URL(url);
      const endpoint = origin + pathname;
      if ([path, `${path}/attempts/1`].includes(endpoint)) {
        return Response.json({
          id: run.runId,
          run_attempt: fault === 'different attempt' && endpoint === path ? 2 : 1,
          repository: repo,
          head_repository: repo,
          path: run.workflow,
          event: 'push',
          head_branch: branch,
          head_sha: run.sha,
          status: 'in_progress',
          run_started_at: iso(-60),
        });
      }
      if (endpoint === `${path}/attempts/1/jobs`) {
        const page = Number(searchParams.get('page'));
        pages.push(page);
        assert.equal(searchParams.get('per_page'), '1');
        const steps = [
          ['Prepare actual SDK and production audit', -30, -20],
          ['Save audited rehearsal artifact', -19, -10],
        ].map(([name, from, to]) => ({
          name,
          started_at: iso(from),
          completed_at: iso(to),
          status: 'completed',
          conclusion: 'success',
        }));
        const producer = page === 1 || fault === 'duplicate job';
        const job = {
          id: producer ? 1 : 2,
          head_sha: run.sha,
          run_id: run.runId,
          name: producer ? 'Prepare SDK audit evidence' : 'Read same-attempt SDK audit evidence',
          status: producer ? 'completed' : 'in_progress',
          conclusion: producer ? 'success' : null,
          steps,
        };
        const link =
          page === 1 && fault !== 'missing page'
            ? { link: `<${endpoint}?per_page=1&page=2>; rel="next"` }
            : {};
        return Response.json({ total_count: 2, jobs: [job] }, { headers: link });
      }
      if (endpoint === `${path}/artifacts`) {
        const name = `sdk-branch-audit-rehearsal-${run.runId}-1`;
        assert.equal(searchParams.get('name'), name);
        return Response.json({
          total_count: 1,
          artifacts: [
            {
              id: 55,
              name,
              expired: false,
              size_in_bytes: bytes.length,
              digest: `sha256:${zip}`,
              created_at: iso(-15),
              expires_at: iso(3600),
              workflow_run: {
                id: run.runId,
                repository_id: repo.id,
                head_repository_id: repo.id,
                head_branch: branch,
                head_sha: fault === 'wrong artifact SHA' ? 'f'.repeat(40) : run.sha,
              },
            },
          ],
        });
      }
      assert.equal(url, zipUrl);
      return new Response(null, { status: 302, headers: { location: signed } });
    });
    const result = await verifyBranchArtifact(
      run,
      { id: 55, zip, receipt: digest(receipt), lock: subject.lockSha256 },
      transport,
      () => now,
    );
    assert.deepEqual(pages, [1, 2]);
    assert.equal(fetched, true);
    assert.equal(result.tarballSha256, artifact.sha256);
    return result;
  }
  const result = await read();
  assert.equal(result.liveAudit, 'blocked');
  assert.equal(result.syntheticCleanAudit, 'passed');
  for (const [fault, error] of [
    ['different attempt', /Wrong rehearsal run or attempt/],
    ['missing page', /Incomplete GitHub Actions pagination links/],
    ['duplicate job', /Duplicate or missing/],
    ['wrong artifact SHA', /outside the approved rehearsal upload/],
    ['invalid ZIP', /ZIP bytes mismatch/],
    ['audit window', /Wrong or stale production audit/],
  ])
    await assert.rejects(read(fault), error);
});
