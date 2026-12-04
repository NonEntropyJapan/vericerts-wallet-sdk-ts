import assert from 'node:assert/strict';
import test from 'node:test';
import { githubArtifactTransport, verifyCompletedCiArtifact } from './sdk-ci-artifact.mjs';

test('the artifact redirect is downloaded without forwarding GitHub credentials', async () => {
  const artifact = 'https://api.github.com/repos/fixture/actions/artifacts/12/zip';
  const signed = 'https://storage.example/fixture.zip?fixture-signature=yes';
  const transport = githubArtifactTransport('fixture-token', (url, options) => {
    if (url === artifact) {
      assert.equal(options.headers.authorization, 'Bearer fixture-token');
      assert.equal(options.redirect, 'manual');
      return new Response(null, { status: 302, headers: { location: signed } });
    }
    assert.equal(url, signed);
    assert.equal(options.headers, undefined);
    assert.equal(options.redirect, 'error');
    return new Response('zip fixture');
  });
  assert.equal((await transport.getBytes(artifact, 12)).toString(), 'zip fixture');
  await assert.rejects(transport.getBytes(artifact, 4), /exceeded the size limit/);
});

test('fork, PR and unsuccessful workflow events are rejected before any GitHub read', async () => {
  const repo = { full_name: 'NonEntropyJapan/vericerts-wallet-sdk-ts', private: true };
  const event = {
    action: 'completed',
    repository: repo,
    workflow_run: {
      head_repository: repo,
      event: 'push',
      path: '.github/workflows/ci.yml',
      head_branch: 'develop',
      status: 'completed',
      conclusion: 'success',
      head_sha: 'a'.repeat(40),
      id: 23,
      run_attempt: 1,
    },
  };
  const rejectRead = () => assert.fail('Untrusted event attempted an API request');
  for (const patch of [
    { head_repository: { full_name: 'fork/sdk', private: true } },
    { event: 'pull_request' },
    { conclusion: 'failure' },
    { head_branch: 'v0.2.0' },
  ]) {
    await assert.rejects(
      verifyCompletedCiArtifact(
        { ...event, workflow_run: { ...event.workflow_run, ...patch } },
        {
          getJson: rejectRead,
          getBytes: rejectRead,
        },
      ),
      /Not a successful private SDK branch run/,
    );
  }
});
