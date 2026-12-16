import { expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';

test('only the gated continuous publisher has SDK OIDC permission', () => {
  const text = readFileSync(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const wf = Bun.YAML.parse(text) as {
    concurrency: Record<string, unknown>;
    permissions: Record<string, unknown>;
    jobs: Record<string, Record<string, unknown>>;
  };
  expect(wf.concurrency).toMatchObject({ 'cancel-in-progress': false, queue: 'max' });
  expect(wf.concurrency.group).toContain('sdk-publish-vericerts-wallet');
  expect(wf.jobs['continuous-plan'].if).not.toContain('private');
  expect(wf.jobs['continuous-plan'].if).toContain("github.event_name == 'push'");
  expect(wf.jobs['continuous-plan'].if).toContain('github.ref_protected');
  expect(wf.jobs['continuous-plan'].if).toContain("vars.SDK_CONTINUOUS_RELEASE_CHECKPOINT != ''");
  for (const job of ['continuous-plan', 'continuous-readback']) {
    expect(wf.jobs[job].permissions).toEqual({ actions: 'read', contents: 'read' });
    expect(wf.jobs[job]['runs-on']).toBe('ubuntu-24.04');
    expect(wf.jobs[job].environment).toBeUndefined();
  }
  expect(wf.permissions).toEqual({ contents: 'read' });
  const publisher = wf.jobs['continuous-publish'];
  expect(publisher.permissions).toEqual({
    actions: 'read',
    contents: 'read',
    'id-token': 'write',
  });
  expect(publisher['runs-on']).toBe('ubuntu-24.04');
  expect(publisher.environment).toBe('sdk-continuous-publish');
  expect(publisher.needs).toEqual(['ci-bun-build', 'continuous-artifact', 'continuous-readback']);
  expect(publisher.if).not.toContain('private');
  for (const guard of [
    "github.repository == 'NonEntropyJapan/vericerts-wallet-sdk-ts'",
    'github.event.repository.id == 1481929386',
    "github.event_name == 'push'",
    'github.ref_protected',
    "github.run_attempt == '1'",
    "vars.SDK_CONTINUOUS_PUBLISH_ENABLED == 'true'",
    "vars.SDK_CONTINUOUS_PUBLISH_MAIN_ENABLED == 'true'",
    "vars.SDK_CONTINUOUS_PUBLISH_TAG_ENABLED == 'true'",
    "vars.SDK_CONTINUOUS_RELEASE_CHECKPOINT != ''",
    "needs.continuous-readback.result == 'success'",
  ])
    expect(publisher.if).toContain(guard);
  expect(publisher.steps).toEqual(
    expect.arrayContaining([
      expect.objectContaining({
        name: 'Publish verified SDK tarball',
        run: 'node scripts/ci/run-continuous-release.mjs publish',
      }),
    ]),
  );
  expect(text.match(/id-token:\s*write/g)).toHaveLength(1);
  expect(text.match(/github\.token/g)).toHaveLength(3);
  expect(text).not.toMatch(/\bsecrets\b|(?:actions|contents):\s*write|npm\s+publish/);
  expect(text).toMatch(
    /name: sdk-continuous-artifact-[^\n]+\n\s*if-no-files-found: error\n\s*retention-days: 30/,
  );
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
  expect(jobs['ci-node-24-7-interop'].needs).toEqual(['verify', 'ci-bun-build']);
  expect(jobs['ci-node-24-7-interop'].if).toBe(jobs['ci-bun'].if);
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
    'ci-node-24-7-interop',
  ]);
  for (const job of ['ci-bun', 'continuous-artifact']) {
    expect(jobs[job].env?.SDK_CONTINUOUS_PLAN).toBe(
      expression('needs.ci-bun-build.outputs.continuous_plan'),
    );
    expect(jobs[job].env?.SDK_CONTINUOUS_PLAN_SHA256).toBe(
      expression('needs.ci-bun-build.outputs.continuous_plan_sha256'),
    );
  }
  expect(jobs['continuous-artifact'].needs).toEqual(['ci-bun-build', 'sdk-candidate']);
  expect(jobs['continuous-artifact'].if).toBe(
    "needs.ci-bun-build.outputs.continuous_plan != '' && needs.ci-bun-build.outputs.continuous_plan_sha256 != '' && needs.ci-bun-build.outputs.artifact_id != ''",
  );
  expect(jobs['continuous-artifact'].steps.map(({ name }) => name)).toContain(
    'Download the package validated by SDK CI',
  );
  for (const step of ['Write continuous SDK receipt', 'Save continuous SDK artifact']) {
    expect(jobs['sdk-candidate'].steps.some(({ name }) => name === step)).toBe(false);
    expect(jobs['continuous-artifact'].steps.some(({ name }) => name === step)).toBe(true);
  }
  expect(jobs['continuous-readback'].needs).toEqual(['ci-bun-build', 'continuous-artifact']);
  expect(jobs['continuous-readback'].if).toBe(
    [
      "needs.ci-bun-build.outputs.continuous_plan != ''",
      "needs.ci-bun-build.outputs.continuous_plan_sha256 != ''",
      "needs.continuous-artifact.outputs.continuous_artifact != ''",
      "needs.continuous-artifact.outputs.continuous_archive_digest != ''",
      "needs.continuous-artifact.outputs.continuous_receipt_digest != ''",
    ].join(' && '),
  );
});

test('Artifact Check reads completed success or failure with the default-branch verifier', () => {
  const text = readFileSync(
    new URL('../../.github/workflows/sdk-artifact-check.yml', import.meta.url),
    'utf8',
  );
  const config = Bun.YAML.parse(text) as {
    on: unknown;
    permissions: unknown;
    jobs: Record<string, { if: string; permissions: unknown; steps: { with?: { ref: string } }[] }>;
  };
  expect(config.on).toEqual({
    workflow_run: { workflows: ['SDK CI'], types: ['completed'], branches: ['main', 'develop'] },
  });
  expect(config.permissions).toEqual({});
  expect(config.jobs.verify.permissions).toEqual({ actions: 'read', contents: 'read' });
  // The check must not depend on repository visibility; these guards keep forks and PRs out.
  expect(config.jobs.verify.if).toContain(
    "github.repository == 'NonEntropyJapan/vericerts-wallet-sdk-ts'",
  );
  expect(config.jobs.verify.if).toContain(
    'github.event.workflow_run.head_repository.full_name == github.repository',
  );
  expect(config.jobs.verify.if).toContain("github.event.workflow_run.event == 'push'");
  expect(config.jobs.verify.if).not.toContain('private');
  expect(config.jobs.verify.if).toContain("github.event.workflow_run.conclusion == 'failure'");
  expect(config.jobs.verify.if).toContain("github.event.workflow_run.conclusion == 'success'");
  expect(config.jobs.verify.steps[0].with?.ref).toBe(`\${{ github.sha }}`);
  expect(text).not.toMatch(/\b(?:secrets|id-token)\b|(?:actions|contents):\s*write|npm\s+publish/);
});

test('the SDK CI receipt steps run only for canonical branch pushes, in a public or private repository', () => {
  const text = readFileSync(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const wf = Bun.YAML.parse(text) as {
    jobs: Record<string, { steps: { name?: string; if?: string }[] }>;
  };
  const names = [
    'Verify the packed SDK and write its CI receipt',
    'Save verified SDK tarball and receipt',
  ];
  const steps = Object.values(wf.jobs).flatMap((job) =>
    job.steps.filter((step) => step.name && names.includes(step.name)),
  );
  expect(steps).toHaveLength(names.length);
  for (const step of steps) {
    expect(step.if).toContain("github.repository == 'NonEntropyJapan/vericerts-wallet-sdk-ts'");
    expect(step.if).toContain("github.event_name == 'push'");
    expect(step.if).toContain(
      "github.ref == 'refs/heads/main' || github.ref == 'refs/heads/develop'",
    );
    expect(step.if).not.toContain('private');
  }
});

// A small evaluator for the subset of the Actions expression language used by
// the `if:` of the publishing jobs, so the gate is tested by evaluation.
type Context = Record<string, unknown>;
const truthy = (value: unknown) =>
  !(value == null || value === '' || value === 0 || value === false);
function evaluateIf(source: string, context: Context): unknown {
  const tokens = source.match(/'(?:[^']|'')*'|&&|\|\||==|!=|[()!,]|[\w.-]+/g) ?? [];
  let position = 0;
  const peek = () => tokens[position];
  const take = () => tokens[position++];
  // A missing context property is null, as in Actions.
  const lookup = (path: string) =>
    path
      .split('.')
      .reduce<unknown>(
        (value, key) => (value as Context | null | undefined)?.[key] ?? null,
        context,
      );
  function primary(): unknown {
    const token = take();
    if (token === '(') {
      const value = or();
      take();
      return value;
    }
    if (token.startsWith("'")) return token.slice(1, -1).replaceAll("''", "'");
    if (/^\d+$/.test(token)) return Number(token);
    if (token === 'true' || token === 'false') return token === 'true';
    if (peek() === '(') {
      take();
      const args: unknown[] = [];
      while (peek() !== ')') {
        args.push(or());
        if (peek() === ',') take();
      }
      take();
      if (token === 'startsWith')
        return String(args[0]).toLowerCase().startsWith(String(args[1]).toLowerCase());
      throw new Error(`Unsupported function ${token}`);
    }
    return lookup(token);
  }
  function equality(): unknown {
    let value = primary();
    while (peek() === '==' || peek() === '!=') {
      const operator = take();
      const right = primary();
      // Actions compares strings without regard to case, and null equals ''.
      const text = (item: unknown) => (item === null ? '' : item);
      const [left, other] = [text(value), text(right)];
      const same =
        typeof left === 'string' && typeof other === 'string'
          ? left.toLowerCase() === other.toLowerCase()
          : left === other;
      value = operator === '==' ? same : !same;
    }
    return value;
  }
  function and(): unknown {
    let value = equality();
    while (peek() === '&&') {
      take();
      const right = equality();
      value = truthy(value) ? right : value;
    }
    return value;
  }
  function or(): unknown {
    let value = and();
    while (peek() === '||') {
      take();
      const right = and();
      value = truthy(value) ? value : right;
    }
    return value;
  }
  const result = or();
  if (position !== tokens.length) throw new Error(`Unparsed expression near ${peek()}`);
  return result;
}

test('with the enable gate off, every publishing job is skipped on a public repository push', () => {
  const text = readFileSync(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const { jobs } = Bun.YAML.parse(text) as { jobs: Record<string, { if?: string }> };
  const publishing = [
    'continuous-plan',
    'continuous-artifact',
    'continuous-readback',
    'continuous-publish',
  ];
  const enabled = {
    SDK_CONTINUOUS_PUBLISH_ENABLED: 'true',
    SDK_CONTINUOUS_PUBLISH_MAIN_ENABLED: 'true',
    SDK_CONTINUOUS_PUBLISH_TAG_ENABLED: 'true',
    SDK_CONTINUOUS_RELEASE_CHECKPOINT: '{"checkpoint":true}',
  };
  const run = (
    ref: string,
    vars: Record<string, string>,
    over: { repository?: string; event?: string; protectedRef?: boolean; planned?: boolean } = {},
  ) => {
    // The plan reaches the later jobs only through the planning job's output.
    const planned = over.planned ?? false;
    const needs = {
      'ci-bun-build': {
        result: 'success',
        outputs: {
          continuous_plan: planned ? 'plan' : '',
          continuous_plan_sha256: planned ? 'digest' : '',
          artifact_id: '1',
        },
      },
      'continuous-artifact': {
        result: planned ? 'success' : 'skipped',
        outputs: planned
          ? {
              continuous_artifact: '2',
              continuous_archive_digest: 'a',
              continuous_receipt_digest: 'b',
            }
          : {},
      },
      'continuous-readback': {
        result: planned ? 'success' : 'skipped',
        outputs: { publish_ready: planned ? 'true' : '' },
      },
    };
    const context: Context = {
      github: {
        repository: over.repository ?? 'NonEntropyJapan/vericerts-wallet-sdk-ts',
        event: { repository: { id: 1481929386, private: false } },
        event_name: over.event ?? 'push',
        ref,
        ref_protected: over.protectedRef ?? true,
        run_attempt: '1',
      },
      vars,
      needs,
    };
    return Object.fromEntries(
      publishing.map((job) => [job, truthy(evaluateIf(jobs[job].if as string, context))]),
    );
  };
  const off = Object.fromEntries(publishing.map((job) => [job, false]));
  const refs = ['refs/heads/develop', 'refs/heads/main', 'refs/tags/v0.2.0'];

  // Every off case, whether the planning job produced a plan or not. A plan that reached the
  // publisher must still be stopped by the publisher's own variable and context gates.
  for (const planned of [false, true]) {
    const expectOff = (result: Record<string, boolean>) => {
      expect(result['continuous-plan']).toBe(false);
      expect(result['continuous-publish']).toBe(false);
      if (!planned) expect(result).toEqual(off);
    };
    // The state at merge time: no repository variable is set.
    for (const ref of refs) expectOff(run(ref, {}, { planned }));
    // Each variable is required.
    const { SDK_CONTINUOUS_RELEASE_CHECKPOINT: _unset, ...noCheckpoint } = enabled;
    for (const ref of refs) {
      expectOff(run(ref, { ...enabled, SDK_CONTINUOUS_RELEASE_CHECKPOINT: '' }, { planned }));
      expectOff(run(ref, { ...enabled, SDK_CONTINUOUS_PUBLISH_ENABLED: 'false' }, { planned }));
      // A variable that is not set at all is null, which equals ''.
      expectOff(run(ref, noCheckpoint, { planned }));
    }
    // Main and tag need their own flag; develop needs only the global gate.
    expectOff(
      run('refs/heads/main', { ...enabled, SDK_CONTINUOUS_PUBLISH_MAIN_ENABLED: '' }, { planned }),
    );
    expectOff(
      run('refs/tags/v0.2.0', { ...enabled, SDK_CONTINUOUS_PUBLISH_TAG_ENABLED: '' }, { planned }),
    );
    // Forks, pull requests, unprotected refs and other refs never publish.
    expectOff(
      run('refs/heads/main', enabled, { repository: 'someone/vericerts-wallet-sdk-ts', planned }),
    );
    expectOff(run('refs/pull/1/merge', enabled, { event: 'pull_request', planned }));
    expectOff(run('refs/heads/develop', enabled, { protectedRef: false, planned }));
    expectOff(run('refs/heads/feature', enabled, { planned }));
  }
  // With every gate on, the same evaluation starts the jobs, so the checks above are not vacuous.
  for (const ref of refs) expect(run(ref, enabled)['continuous-plan']).toBe(true);
  expect(run('refs/heads/develop', enabled, { planned: true })).toEqual({
    'continuous-plan': true,
    'continuous-artifact': true,
    'continuous-readback': true,
    'continuous-publish': true,
  });
});
