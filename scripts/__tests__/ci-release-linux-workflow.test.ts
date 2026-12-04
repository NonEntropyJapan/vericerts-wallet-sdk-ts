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
  expect(Object.keys(workflow.jobs)).toEqual(['verify', 'readback']);
  expect(workflow.jobs.verify.permissions).toBeUndefined();
  expect(workflow.jobs.readback.permissions).toEqual({ actions: 'read', contents: 'read' });
  expect(workflow.jobs.readback.needs).toBe('verify');
  expect(workflow.jobs.readback['runs-on']).toBe('ubuntu-24.04');
  expect(workflow.jobs.readback.environment).toBeUndefined();
  expect(Object.keys(workflow.jobs.verify).sort()).toEqual([
    'name',
    'outputs',
    'runs-on',
    'steps',
    'timeout-minutes',
  ]);
  expect(workflow.jobs.verify['runs-on']).toBe('ubuntu-24.04');
  expect(workflowText).toContain('persist-credentials: false');
  expect(workflowText).toContain('test "$SDK_PRIVATE_REPOSITORY" = true');
  expect(workflowText).toContain('test "$GITHUB_REF" = refs/heads/sdk-release-linux-rehearsal');
  expect(workflowText).toContain('test "$GITHUB_RUN_ATTEMPT" = 1');
  expect(workflowText).toContain('sdk-branch-audit-rehearsal-');
  expect(workflowText.match(/github\.token/g)).toHaveLength(1);
  expect(workflowText.match(/actions\/upload-artifact@/g)).toHaveLength(1);
  expect(workflowText).not.toMatch(/\b(?:secrets|id-token|OIDC|write)\b|npm\s+publish/);
});
