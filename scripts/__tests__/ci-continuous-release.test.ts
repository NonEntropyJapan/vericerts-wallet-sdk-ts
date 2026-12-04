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
  for (const job of ['continuous-plan', 'continuous-readback']) {
    expect(wf.jobs[job].permissions).toEqual({ actions: 'read', contents: 'read' });
    expect(wf.jobs[job]['runs-on']).toBe('ubuntu-24.04');
    expect(wf.jobs[job].environment).toBeUndefined();
  }
  expect(text.match(/github\.token/g)).toHaveLength(2);
  expect(text).not.toMatch(/\b(?:secrets|id-token)\b|(?:actions|contents):\s*write|npm\s+publish/);
});

test('a blocked plan cannot skip normal validation or supply release evidence', () => {
  const text = readFileSync(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  type Job = {
    needs?: string[];
    if?: string;
    env?: Record<string, string>;
    outputs?: Record<string, string>;
    steps: { name?: string; if?: string }[];
  };
  const expression = (body: string) => `\${{ ${body} }}`;
  const normalize = (value: string | undefined) => value?.replace(/\s+/g, ' ');
  const verifiedPlan = "needs.continuous-plan.result == 'success'";
  const { jobs } = Bun.YAML.parse(text) as { jobs: Record<string, Job> };
  expect(jobs.verify.needs).toBeUndefined();
  expect(jobs.verify.if).toBeUndefined();
  expect(jobs.verify.outputs?.continuous_plan).toBeUndefined();
  for (const key of ['ci-bun-static', 'ci-bun-build', 'ci-node-20-lts', 'ci-node-22']) {
    expect(jobs[key].needs).toEqual(['verify', 'continuous-plan']);
    expect(jobs[key].if).toBe(expression("!cancelled() && needs.verify.result == 'success'"));
    expect(normalize(jobs[key].env?.SDK_CONTINUOUS_PLAN)).toBe(
      expression(
        `${verifiedPlan} && needs.continuous-plan.outputs.plan_sha256 != '' && needs.continuous-plan.outputs.plan || ''`,
      ),
    );
    expect(normalize(jobs[key].env?.SDK_CONTINUOUS_PLAN_SHA256)).toBe(
      expression(
        `${verifiedPlan} && needs.continuous-plan.outputs.plan != '' && needs.continuous-plan.outputs.plan_sha256 || ''`,
      ),
    );
  }
  expect(jobs['ci-bun'].needs).toEqual(['verify', 'ci-bun-build']);
  expect(jobs['ci-bun'].if).toBe(
    expression(
      "!cancelled() && needs.verify.result == 'success' && needs.ci-bun-build.result == 'success'",
    ),
  );
  expect(jobs['ci-bun-build'].outputs).toMatchObject({
    continuous_plan: expression('env.SDK_CONTINUOUS_PLAN'),
    continuous_plan_sha256: expression('env.SDK_CONTINUOUS_PLAN_SHA256'),
  });
  expect(jobs['sdk-candidate'].needs).toEqual([
    'verify',
    'ci-bun',
    'ci-bun-static',
    'ci-bun-build',
    'ci-node-20-lts',
    'ci-node-22',
  ]);
  for (const job of ['ci-bun', 'sdk-candidate']) {
    expect(jobs[job].env?.SDK_CONTINUOUS_PLAN).toBe(
      expression('needs.ci-bun-build.outputs.continuous_plan'),
    );
    expect(jobs[job].env?.SDK_CONTINUOUS_PLAN_SHA256).toBe(
      expression('needs.ci-bun-build.outputs.continuous_plan_sha256'),
    );
  }
  for (const step of ['Write continuous SDK receipt', 'Save continuous SDK artifact']) {
    expect(jobs['sdk-candidate'].steps.find(({ name }) => name === step)?.if).toBe(
      expression("env.SDK_CONTINUOUS_PLAN != ''"),
    );
  }
  expect(jobs['continuous-readback'].needs).toEqual(['ci-bun-build', 'sdk-candidate']);
  expect(jobs['continuous-readback'].if).toBe(
    [
      "needs.ci-bun-build.outputs.continuous_plan != ''",
      "needs.ci-bun-build.outputs.continuous_plan_sha256 != ''",
      "needs.sdk-candidate.outputs.continuous_artifact != ''",
      "needs.sdk-candidate.outputs.continuous_archive_digest != ''",
      "needs.sdk-candidate.outputs.continuous_receipt_digest != ''",
    ].join(' && '),
  );
});
