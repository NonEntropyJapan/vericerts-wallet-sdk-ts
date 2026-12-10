import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { readProductionAuditReport } from '../ci/audit.mjs';
import { execute } from '../ci/environment.mjs';
import { snapshot } from '../ci/git-projection.mjs';
import {
  bundledPackages,
  lockClosure,
  productionAuditHasBlockers,
  productionAuditTargets,
  withProductionDependencies,
} from '../ci/production-audit.mjs';
import { digest } from '../packed-consumer/archive.mjs';

const metafile = (inputs) => ({ outputs: { 'dist/index.js': { inputs } } });

const lockPackages = {
  '@noble/curves': ['@noble/curves@2.2.0', '', { dependencies: { '@noble/hashes': '2.2.0' } }, ''],
  '@noble/hashes': ['@noble/hashes@2.2.0', '', {}, ''],
  'cbor-x': ['cbor-x@1.6.6', '', { optionalDependencies: { 'cbor-extract': '^2.2.2' } }, ''],
  'cbor-extract': ['cbor-extract@2.2.2', '', {}, ''],
  ethers: ['ethers@6.17.0', '', { dependencies: { '@noble/curves': '1.2.0', ws: '8.21.0' } }, ''],
  'ethers/@noble/curves': ['@noble/curves@1.2.0', '', {}, ''],
  ws: [
    'ws@8.21.0',
    '',
    {
      peerDependencies: { bufferutil: '^4.0.1', 'utf-8-validate': '>=5.0.2' },
      optionalPeers: ['bufferutil', 'utf-8-validate'],
    },
    '',
  ],
  bufferutil: ['bufferutil@4.0.9', '', {}, ''],
  '@opentelemetry/api': ['@opentelemetry/api@1.9.1', '', {}, ''],
  viem: ['viem@2.54.2', '', { dependencies: { ox: '0.14.29' } }, ''],
  ox: ['ox@0.14.29', '', {}, ''],
  typescript: ['typescript@5.9.3', '', {}, ''],
};

const manifest = {
  dependencies: { 'cbor-x': '^1.6.6', '@noble/curves': '^2.2.0' },
  devDependencies: { viem: '^2', typescript: '^5' },
  peerDependencies: { ethers: '^6.17.0', '@opentelemetry/api': '^1.9.1' },
  peerDependenciesMeta: { ethers: { optional: true }, '@opentelemetry/api': { optional: true } },
};

test('bundledPackages names packages that contributed bytes, including scoped and nested ones', () => {
  assert.deepEqual(
    bundledPackages([
      metafile({
        'src/index.ts': { bytesInOutput: 10 },
        'node_modules/@scure/base/index.js': { bytesInOutput: 5 },
        'node_modules/viem/node_modules/ox/core/Hex.js': { bytesInOutput: 3 },
        'node_modules/.bun/viem@2.54.2/node_modules/viem/_esm/index.js': { bytesInOutput: 7 },
        'node_modules\\jsonpath-plus\\dist\\index.js': { bytesInOutput: 1 },
        'node_modules/unused/index.js': { bytesInOutput: 0 },
      }),
      metafile({ 'node_modules/@scure/base/lib.js': { bytesInOutput: 2 } }),
    ]),
    ['@scure/base', 'jsonpath-plus', 'ox', 'viem'],
  );
});

test('lockClosure follows dependencies and optional dependencies but not optional peers', () => {
  // Every locked @noble/curves is followed, so the 2.2.0 dependency on @noble/hashes counts.
  assert.deepEqual(lockClosure(lockPackages, ['ethers', 'cbor-x']), [
    '@noble/curves',
    '@noble/hashes',
    'cbor-extract',
    'cbor-x',
    'ethers',
    'ws',
  ]);
  assert.throws(() => lockClosure(lockPackages, ['missing']), /not locked: missing/);
});

test('productionAuditTargets combines dependencies, optional peers and bundled packages', () => {
  const targets = productionAuditTargets({
    manifest,
    lockPackages,
    metafiles: [metafile({ 'node_modules/viem/index.js': { bytesInOutput: 1 } })],
  });
  assert.deepEqual(targets, {
    dependencies: ['@noble/curves', 'cbor-x'],
    peerDependencies: ['@opentelemetry/api', 'ethers'],
    bundled: ['viem'],
    audited: [
      '@noble/curves',
      '@noble/hashes',
      '@opentelemetry/api',
      'cbor-extract',
      'cbor-x',
      'ethers',
      'viem',
      'ws',
    ],
  });
  assert.ok(Object.isFrozen(targets) && Object.isFrozen(targets.audited));
  assert.throws(
    () => productionAuditTargets({ manifest, lockPackages, metafiles: [] }),
    /build metadata is missing/,
  );
  assert.throws(
    () => productionAuditTargets({ manifest, lockPackages, metafiles: [metafile({})] }),
    /no bundled packages/,
  );
});

test('a newly bundled package is audited without a handwritten list', async () => {
  assert.ok(globalThis.Bun, 'this acceptance test builds with Bun');
  const dir = mkdtempSync(join(tmpdir(), 'sdk-production-audit-test-'));
  try {
    for (const name of ['new-pkg', 'ext-pkg']) {
      mkdirSync(join(dir, 'node_modules', name), { recursive: true });
      writeFileSync(
        join(dir, 'node_modules', name, 'package.json'),
        JSON.stringify({ name, version: '1.0.0', main: 'index.js' }),
      );
      writeFileSync(join(dir, 'node_modules', name, 'index.js'), `export const id = '${name}';\n`);
    }
    const entry = join(dir, 'entry.js');
    writeFileSync(
      entry,
      "import { id as a } from 'new-pkg';\nimport { id as b } from 'ext-pkg';\nconsole.log(a, b);\n",
    );
    const result = await Bun.build({
      entrypoints: [entry],
      external: ['ext-pkg'],
      metafile: true,
      outdir: join(dir, 'out'),
    });
    assert.ok(result.success);
    const targets = productionAuditTargets({
      manifest: { dependencies: { 'cbor-x': '^1' } },
      lockPackages: { ...lockPackages, 'new-pkg': ['new-pkg@1.0.0', '', {}, ''] },
      metafiles: [result.metafile],
    });
    assert.deepEqual(targets.bundled, ['new-pkg']);
    assert.ok(targets.audited.includes('new-pkg'));
    assert.ok(!targets.audited.includes('ext-pkg'));
    assert.throws(
      () =>
        productionAuditTargets({
          manifest: { dependencies: { 'cbor-x': '^1' } },
          lockPackages,
          metafiles: [result.metafile],
        }),
      /not locked: new-pkg/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

const advisory = (severity) => ({
  id: 1,
  url: 'https://example.test/advisory',
  title: 'example',
  severity,
  vulnerable_versions: '<1',
});

function fakeAudit(status, findings) {
  const calls = [];
  const spawn = (command, args) => {
    calls.push([command, ...args]);
    return { status, stdout: JSON.stringify(findings), stderr: 'bun audit v1.4.4 (abcdef12)' };
  };
  return { calls, spawn };
}

test('a High advisory in a bundled package fails the production audit', () => {
  const { calls, spawn } = fakeAudit(1, {
    viem: [advisory('high')],
    typescript: [advisory('critical')],
  });
  const subject = Object.freeze({ sha: 'a'.repeat(40), scope: 'production' });
  const check = (metafiles) => {
    const { audited } = productionAuditTargets({ manifest, lockPackages, metafiles });
    const report = readProductionAuditReport('/sdk', audited, spawn);
    return {
      report,
      blocked: productionAuditHasBlockers(subject, {
        status: 'completed',
        subject,
        report,
        reportSha256: digest(report),
      }),
    };
  };

  // viem is only a devDependency of the manifest: it is audited because it is bundled.
  const bundled = check([metafile({ 'node_modules/viem/_esm/index.js': { bytesInOutput: 1 } })]);
  assert.deepEqual(JSON.parse(bundled.report), { viem: [advisory('high')] });
  assert.equal(bundled.blocked, true);
  // typescript is development only and never bundled, so its Critical finding is dropped.
  assert.equal(
    check([metafile({ 'node_modules/@noble/hashes/index.js': { bytesInOutput: 1 } })]).blocked,
    false,
  );
  for (const call of calls) {
    assert.deepEqual(call.slice(0, 3), ['bun', 'audit', '--json']);
    assert.ok(!call.includes('--production'));
  }
});

test('the production audit report is still validated before filtering', () => {
  assert.throws(
    () => readProductionAuditReport('/sdk', ['x'], fakeAudit(0, { viem: [advisory('low')] }).spawn),
    /Inconsistent SDK production audit result/,
  );
  for (const audited of [undefined, []]) {
    assert.throws(
      () => readProductionAuditReport('/sdk', audited, fakeAudit(0, {}).spawn),
      /targets are missing/,
    );
  }
});

const viemMeta = { 'node_modules/viem/index.js': { bytesInOutput: 1 } };
const writeMeta = (cwd, inputs, build = 'esm') =>
  writeFileSync(join(cwd, `.build-meta-${build}.json`), JSON.stringify(metafile(inputs)));

function withFixture(body) {
  const source = mkdtempSync(join(tmpdir(), 'sdk-production-audit-source-'));
  try {
    execute('git', ['init', '-q'], source);
    writeFileSync(join(source, 'package.json'), JSON.stringify(manifest));
    writeFileSync(join(source, 'bun.lock'), '{}\n');
    writeFileSync(join(source, '.bun-version'), '1.4.4\n');
    writeFileSync(join(source, '.gitignore'), '/.build-meta-*.json\n');
    const sha = snapshot(source, 'fixture');
    const counts = { lockReads: 0 };
    const run = (tool, args, cwd) => {
      if (args[0] === '--version') return '1.4.4\n';
      if (args[0] === 'install') return '';
      if (args[0] === 'run' && args[1] === 'build') {
        for (const build of ['esm', 'cjs', 'otel']) writeMeta(cwd, viemMeta, build);
        return '';
      }
      if (args[0] === '-e') {
        counts.lockReads++;
        return JSON.stringify(lockPackages);
      }
      if (args.join(' ') === 'pm ls --all') return `${cwd} node_modules\n└── viem@2.54.2\n`;
      throw new Error(`unexpected ${tool} ${args.join(' ')}`);
    };
    const options = {
      source,
      sha,
      run,
      toolchain: { node: '1.4.4', bun: '1.4.4', npm: '1.4.4' },
      installFlags: [],
    };
    return body(options, counts);
  } finally {
    rmSync(source, { recursive: true, force: true });
  }
}

test('a bundled package that changes during the audit fails the post-check', () => {
  withFixture((options, counts) => {
    const subject = withProductionDependencies(options, (subject) => subject);
    assert.deepEqual(subject.targets.bundled, ['viem']);
    // The lock is read once; the post-check relies on its digest instead of a second read.
    assert.equal(counts.lockReads, 1);
    assert.throws(
      () =>
        withProductionDependencies(options, (_subject, workspace) =>
          writeMeta(workspace, {
            'node_modules/viem/index.js': { bytesInOutput: 1 },
            'node_modules/ox/index.js': { bytesInOutput: 1 },
          }),
        ),
      /inputs changed/,
    );
  });
});

for (const build of ['esm', 'cjs', 'otel']) {
  test(`a missing ${build} build metafile fails the audit`, () => {
    withFixture((options) => {
      assert.throws(
        () =>
          withProductionDependencies(options, (_subject, workspace) =>
            rmSync(join(workspace, `.build-meta-${build}.json`)),
          ),
        /build metadata is incomplete/,
      );
    });
  });
}

test('a build that fails reports the tail of its stderr as the cause', () => {
  withFixture((options) => {
    const run = (tool, args, cwd) => {
      if (args[0] === 'run' && args[1] === 'build') {
        throw new Error(`bun failed (1): \nerror: cannot resolve ${'x'.repeat(3000)}TAIL`);
      }
      return options.run(tool, args, cwd);
    };
    assert.throws(
      () => withProductionDependencies({ ...options, run }, (subject) => subject),
      (error) =>
        error.message.startsWith('SDK production audit build failed\n') &&
        error.message.endsWith('TAIL') &&
        error.message.length < 2100 &&
        error.cause instanceof Error,
    );
  });
});
