import { afterAll, describe, expect, test } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { audit } from '../ci/audit.mjs';
import { cleanEnvironment } from '../ci/environment.mjs';
import { projectSdk } from '../ci/git-projection.mjs';
import { preparePlannedReleaseWorkspace } from '../ci/prepare-workspace.mjs';
import { packageName } from '../release-plan.mjs';
import { fixture } from './gates-fixture';

const f = fixture();
const outputs: string[] = [];
afterAll(() => {
  f.close();
  for (const name of outputs) rmSync(name, { recursive: true, force: true });
});
const out = () => {
  const name = mkdtempSync(path.join(tmpdir(), 'SDK projected 空白-'));
  outputs.push(name);
  return name;
};
describe('SDK-only projection and boundaries', () => {
  test('projects exactly the SDK tree and diff without parent history or remote', () => {
    rmSync(path.join(f.root, '.git'), { recursive: true });
    f.run('git', ['init', '-q'], f.parent);
    f.git('config', 'user.name', 'SDK fixture');
    f.git('config', 'user.email', 'fixture@example.invalid');
    f.git('config', '--local', 'core.abbrev', '12');
    f.git('remote', 'add', 'origin', 'https://private.invalid/source.git');
    f.write('src/value.ts', 'export const value = 1;\n');
    const base = f.commit();
    f.write('src/value.ts', 'export const value = 2;\n');
    const head = f.commit();
    const a = projectSdk(f.root, out(), { base, head });
    const b = projectSdk(f.root, out(), { base, head });
    expect(a.sdkProjectedSHA).toBe(b.sdkProjectedSHA);
    expect(a.sdkTree).toBe(f.git('rev-parse', `${head}: sdk `));
    expect(readFileSync(path.join(a.workspace, '.git/config'), 'utf8')).not.toContain(
      'private.invalid',
    );
    expect(readFileSync(path.join(a.workspace, 'src/value.ts'), 'utf8')).toContain('value = 2');
    f.write('src/dirty.ts', 'export const dirty = 1;\n');
    expect(() => projectSdk(f.root, out(), { base })).toThrow('clean');
    rmSync(path.join(f.root, 'src/dirty.ts'));
    expect(() => projectSdk(f.root, out(), { base: '--help' })).toThrow('SHA');
  });
  test('rejects external relative/dynamic/alias and nonregistry dependencies', () => {
    try {
      f.write(
        'src/unsafe.ts',
        "import '../../private.js';\nexport const load = (target) => import(target);\n",
      );
      f.write('tsconfig.json', '{"compilerOptions":{"paths":{"external":["../outside.ts"]}}}');
      f.write('nested/package.json', '{"dependencies":{"unsafe":"file:../outside"}}');
      // One scan reports every violation without restarting Node and TypeScript per fixture.
      const result = f.node('scripts/ci/source-boundary.mjs');
      expect(result.status).toBe(1);
      expect(result.output).toContain('src/unsafe.ts:1: module path escapes SDK');
      expect(result.output).toContain('src/unsafe.ts:2: unresolved dynamic module boundary');
      expect(result.output).toMatch(/^tsconfig\.json:[^\r\n]*config path escapes SDK/m);
      expect(result.output).toContain(
        'nested/package.json: nonregistry or unsupported dependency dependencies.unsafe',
      );
    } finally {
      rmSync(path.join(f.root, 'src/unsafe.ts'));
      rmSync(path.join(f.root, 'tsconfig.json'));
      rmSync(path.join(f.root, 'nested'), { recursive: true });
    }
  });
  test('own parser cannot fallback to producer symlink or NODE_PATH', () => {
    for (const [dependency, gate] of [
      ['typescript', 'skipped-tests'],
      ['fast-xml-parser', 'test-results'],
      ['semver', 'source-boundary'],
    ]) {
      const own = path.join(f.root, 'node_modules', dependency);
      const saved = path.join(f.parent, 'foreign-node_modules', dependency);
      mkdirSync(path.dirname(saved), { recursive: true });
      f.run('mv', [own, saved]);
      symlinkSync(saved, own, 'dir');
      const command =
        gate === 'source-boundary' ? 'scripts/ci/source-boundary.mjs' : `scripts/check-${gate}.mjs`;
      expect(f.node(command).output).toContain('inside this SDK');
      rmSync(own);
      const fallbackEnv = { ...process.env, NODE_PATH: path.dirname(saved) };
      const control = spawnSync(
        'node',
        ['-e', 'console.log(require.resolve(process.argv[1]))', dependency],
        { cwd: f.root, env: fallbackEnv, encoding: 'utf8' },
      );
      expect(control.status).toBe(0);
      const result = spawnSync('node', [path.join(f.root, command)], {
        cwd: f.root,
        env: fallbackEnv,
        encoding: 'utf8',
      });
      expect(result.status).toBe(1);
      f.run('mv', [saved, own]);
    }
  });
});
describe('SDK Critical-only audit policy', () => {
  test('preserves lower severity and rejects Critical, network and invalid JSON', () => {
    const spawn =
      (stdout: string, status = 1) =>
      () => ({ stdout, status });
    expect(() => audit('.', spawn('{"pkg":[{"severity":"high"}]}'))).not.toThrow();
    expect(() =>
      audit(
        '.',
        spawn('{"pkg":[{"severity":"critical","url":"https://example.invalid/advisory"}]}'),
      ),
    ).toThrow('Critical');
    expect(() => audit('.', spawn(''))).toThrow('no report');
    expect(() => audit('.', spawn('invalid'))).toThrow();
    expect(() => audit('.', spawn('{"pkg":[{}]}'))).toThrow('severity');
    expect(() => audit('.', spawn('{}', 2))).toThrow('failed');
  });
});

describe('SDK offline version projection before packing', () => {
  test('packs the planned patch, preview or manual version from the exact approved source', () => {
    for (const [kind, declared, version] of [
      ['main', '0.1.1', '0.1.3'],
      ['develop', '0.1.1', '0.1.3-next.1'],
      ['tag', '0.2.0', '0.2.0'],
    ] as const) {
      const release = fixture();
      try {
        release.write('package.json', JSON.stringify({ name: packageName, version: declared }));
        release.write('src/index.ts', `export const SDK_VERSION = '${declared}' as const;\n`);
        release.write(
          'schemas/conformance-vectors.json',
          JSON.stringify({ generatedFrom: `${packageName}@${declared}`, cases: ['fixture'] }),
        );
        const sha = release.commit();
        const baseline = {
          version: '0.1.1',
          sha: '96e2e297cce2b3c5f810d73de566eb0e8290a249',
          fingerprint: 'a'.repeat(64),
        };
        const stable = {
          version: '0.1.2',
          sha: 'b'.repeat(40),
          fingerprint: 'b'.repeat(64),
          channel: 'latest',
        };
        const event =
          kind === 'tag'
            ? {
                kind,
                tag: `v${version}`,
                targetSha: sha,
                verifiedMainSha: sha,
                passedCiSha: sha,
                orderProof: {
                  sourceSha: sha,
                  mainSha: sha,
                  latestVersion: stable.version,
                  latestSha: stable.sha,
                  relativeToLatest: 'strict-descendant',
                  onMainHistory: true,
                },
              }
            : { kind };
        const input = {
          event,
          source: { name: packageName, version: declared, sha, fingerprint: 'f'.repeat(64) },
          state: {
            name: packageName,
            heads: { main: sha, develop: kind === 'develop' ? sha : null },
            verifiedBaseline: baseline,
            latest: stable.version,
            latestSha: stable.sha,
            latestFingerprint: stable.fingerprint,
            versions: [baseline.version, stable.version],
            distTags: { latest: stable.version, next: null },
            next: null,
            reservations: [],
            releases: [stable],
            manualIntent: kind === 'tag' ? { version, sha } : null,
          },
        };
        const approval = {
          repository: 'NonEntropyJapan/vericerts-wallet-sdk-ts',
          ref: kind === 'tag' ? `refs/tags/v${version}` : `refs/heads/${kind}`,
          sha,
          runId: 42,
          attempt: 2,
        };
        const output = out();
        const args = { source: release.root, output, input, approval };
        expect(() =>
          preparePlannedReleaseWorkspace({
            ...args,
            approval: { ...approval, sha: 'c'.repeat(40) },
          }),
        ).toThrow('exact approved SDK producer');
        expect(() =>
          preparePlannedReleaseWorkspace({ ...args, approval: { ...approval, attempt: 0 } }),
        ).toThrow('exact approved SDK producer');
        expect(
          preparePlannedReleaseWorkspace({
            ...args,
            input: { ...input, source: { ...input.source, fingerprint: stable.fingerprint } },
          }),
        ).toEqual({ plan: { action: 'noop', reason: 'unchanged-distribution' } });
        const projected = preparePlannedReleaseWorkspace(args);
        if (!('workspace' in projected)) throw new Error('Release candidate was not projected');
        expect(projected.releasePlan).toMatchObject({
          producer: approval,
          plan: { sha, version, channel: kind === 'develop' ? 'next' : 'latest' },
        });
        expect(projected.producerRevision).toBe(sha);
        const receipt = JSON.parse(readFileSync(path.join(output, 'projection.qa.json'), 'utf8'));
        expect(receipt.releasePlan).toEqual(projected.releasePlan);
        expect(readFileSync(path.join(projected.workspace, 'src/index.ts'), 'utf8')).toContain(
          `SDK_VERSION = '${version}'`,
        );
        const vectors = JSON.parse(
          readFileSync(path.join(projected.workspace, 'schemas/conformance-vectors.json'), 'utf8'),
        );
        expect(vectors.generatedFrom).toBe(`${packageName}@${version}`);
        expect(JSON.parse(release.read('package.json')).version).toBe(declared);
        if (kind === 'tag') expect(projected.sdkTree).toBe(release.git('rev-parse', 'HEAD^{tree}'));
        const changed = release.run(
          'git',
          ['diff', '--name-only', 'HEAD^', 'HEAD'],
          projected.workspace,
        );
        expect(changed.status).toBe(0);
        expect(changed.output.trim().split('\n').filter(Boolean)).toEqual(
          kind === 'tag'
            ? []
            : ['package.json', 'schemas/conformance-vectors.json', 'src/index.ts'],
        );
        const packed = spawnSync(
          'npm',
          [
            'pack',
            '--offline',
            '--ignore-scripts',
            '--no-update-notifier',
            '--logs-max=0',
            '--json',
            '--pack-destination',
            output,
            '--cache',
            path.join(output, 'npm-cache'),
          ],
          { cwd: projected.workspace, encoding: 'utf8', env: cleanEnvironment() },
        );
        expect(packed.status).toBe(0);
        expect(JSON.parse(packed.stdout)[0]).toMatchObject({ name: packageName, version });
      } finally {
        release.close();
      }
    }
  });
});
