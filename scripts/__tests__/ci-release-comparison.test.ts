import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { compareReleaseDependencyUpdate } from '../ci/release-comparison.mjs';
import { packageName } from '../release-plan.mjs';
import { fixture } from './gates-fixture';

const BUN_VERSION = '1.4.4';
const f = fixture();
const tools = mkdtempSync(path.join(tmpdir(), 'SDK fake bun-'));
const installLog = path.join(tools, 'install.log');
const originalPath = process.env.PATH;

beforeAll(() => {
  // A Bun stand-in that records `install` arguments and fails it, so no real install runs.
  const bun = path.join(tools, 'bun');
  writeFileSync(
    bun,
    `#!/bin/sh\nif [ "$1" = "--version" ]; then echo ${BUN_VERSION}; exit 0; fi\necho "$@" >> '${installLog}'\nexit 1\n`,
  );
  chmodSync(bun, 0o755);
  process.env.PATH = `${tools}${path.delimiter}${originalPath}`;
});
afterAll(() => {
  process.env.PATH = originalPath;
  f.close();
  rmSync(tools, { recursive: true, force: true });
});

const version = (command: string) =>
  spawnSync(command, ['--version'], { encoding: 'utf8' }).stdout.trim();

describe('SDK dependency update comparison install', () => {
  test('installs the pinned lock with --prefer-offline, never --offline', () => {
    const version0 = '0.1.1';
    f.write('package.json', JSON.stringify({ name: packageName, version: version0 }));
    f.write('src/index.ts', `export const SDK_VERSION = '${version0}' as const;\n`);
    f.write(
      'schemas/conformance-vectors.json',
      JSON.stringify({ generatedFrom: `${packageName}@${version0}`, cases: ['fixture'] }),
    );
    f.write('.bun-version', `${BUN_VERSION}\n`);
    f.write('bun.lock', '{"lockfileVersion":1,"packages":{}}\n');
    const baselineSha = f.commit();
    f.write('bun.lock', '{"lockfileVersion":1,"packages":{"changed":[]}}\n');
    const candidateSha = f.commit();

    const result = compareReleaseDependencyUpdate(
      { source: f.root, baselineSha, candidateSha },
      {
        expectedToolchain: {
          node: version('node'),
          bun: BUN_VERSION,
          npm: version('npm'),
        },
        readProductionAudit: () => {
          throw new Error('unreachable: the install fails first');
        },
      },
    );

    expect(result).toEqual({ action: 'hold', reason: 'production-dependency-install-failed' });
    expect(readFileSync(installLog, 'utf8').trim().split('\n')).toEqual([
      'install --frozen-lockfile --backend=copyfile --prefer-offline',
    ]);
  });
});
