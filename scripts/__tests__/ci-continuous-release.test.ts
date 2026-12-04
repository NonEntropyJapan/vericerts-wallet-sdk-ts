import { expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';

test('the normal SDK workflow contains only the opt-in read-only continuous path', () => {
  const text = readFileSync(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const wf = Bun.YAML.parse(text) as {
    concurrency: Record<string, unknown>;
    jobs: Record<string, Record<string, unknown>>;
  };
  expect(wf.concurrency).toMatchObject({ 'cancel-in-progress': false, queue: 'max' });
  expect(wf.concurrency.group).toContain('sdk-publish-vericerts-wallet');
  expect(wf.jobs['continuous-plan'].if).toContain('github.event.repository.private');
  expect(wf.jobs['continuous-plan'].if).toContain("github.event_name == 'push'");
  expect(wf.jobs['continuous-plan'].if).toContain('github.ref_protected');
  expect(wf.jobs['continuous-plan'].if).toContain("vars.SDK_CONTINUOUS_RELEASE_CHECKPOINT != ''");
  expect(wf.jobs['continuous-readback'].needs).toEqual(['verify', 'sdk-candidate']);
  expect(wf.jobs['continuous-readback'].if).toContain("continuous_plan != ''");
  expect(wf.jobs.verify.if).toContain("needs.continuous-plan.result == 'skipped'");
  for (const job of ['continuous-plan', 'continuous-readback']) {
    expect(wf.jobs[job].permissions).toEqual({ actions: 'read', contents: 'read' });
    expect(wf.jobs[job]['runs-on']).toBe('ubuntu-24.04');
    expect(wf.jobs[job].environment).toBeUndefined();
  }
  expect(text.match(/github\.token/g)).toHaveLength(2);
  expect(text).not.toMatch(/\b(?:secrets|id-token)\b|(?:actions|contents):\s*write|npm\s+publish/);
});
