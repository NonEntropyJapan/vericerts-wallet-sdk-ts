import { expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';

const workflowText = readFileSync(
  new URL('../../.github/workflows/sdk-release-linux-verify.yml', import.meta.url),
  'utf8',
);

test('SDK Linux rehearsal runs only on its private repository topic push with read-only checkout', () => {
  const workflow = Bun.YAML.parse(workflowText) as {
    on: unknown;
    permissions: unknown;
    jobs: Record<string, Record<string, unknown>>;
  };
  expect(workflow.on).toEqual({ push: { branches: ['sdk-release-linux-rehearsal'] } });
  expect(workflow.permissions).toEqual({ contents: 'read' });
  expect(Object.keys(workflow.jobs)).toEqual(['verify']);
  expect(Object.keys(workflow.jobs.verify).sort()).toEqual(['runs-on', 'steps', 'timeout-minutes']);
  expect(workflow.jobs.verify['runs-on']).toBe('ubuntu-24.04');
  expect(workflowText).toContain('persist-credentials: false');
  expect(workflowText).toContain('test "$SDK_PRIVATE_REPOSITORY" = true');
  expect(workflowText).toContain('test "$GITHUB_REF" = refs/heads/sdk-release-linux-rehearsal');
  expect(workflowText).not.toMatch(/\b(?:secrets|id-token|OIDC|upload-artifact)\b|npm\s+publish/);
});
