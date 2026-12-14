import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CommandTimeoutError } from '../lib/bounded-process.mjs';
import { run } from './process.mjs';

export const isAllowedPackFile = (name) =>
  /^(package\.json|README\.md|LICENSE|NOTICE|sbom\/sdk\.cdx\.json|dist\/.+)$/.test(name);

export function readPackMetadata(tarball, staging, bytes, integrity, timeout = 30_000) {
  // Read the existing archive through npm, without running lifecycle scripts or
  // writing another tgz. This sees metadata entries hidden by BSD tar's listing.
  // npm stays alive until background writes to a shared cache/log or an update-check
  // lookup drain, even after printing the JSON. Use a throwaway cache, no log
  // file, no update check and no network.
  // On the CI runner npm intermittently prints the complete JSON and then never exits
  // (issue #102). The size and integrity asserts below still bind the output to the
  // archive bytes, so complete JSON from a killed npm is accepted and the hang reported.
  const cache = mkdtempSync(join(tmpdir(), 'sdk-artifact-npm-cache-'));
  const quiet = ['--offline', '--no-update-notifier', '--logs-max=0', `--cache=${cache}`];
  let result;
  try {
    const args = ['pack', tarball, '--dry-run', '--json', '--ignore-scripts', ...quiet];
    const npmArgs = [...args, '--pack-destination', staging];
    try {
      result = JSON.parse(run('npm', npmArgs, staging, {}, { timeout }));
    } catch (error) {
      if (!(error instanceof CommandTimeoutError)) throw error;
      try {
        result = JSON.parse(error.stdout);
      } catch {
        throw error;
      }
      console.warn(`npm did not exit after printing its result:\n${error.message}`);
    }
  } finally {
    rmSync(cache, { recursive: true, force: true });
  }
  assert.ok(Array.isArray(result) && result.length === 1, 'Expected one artifact metadata result');
  assert.deepEqual(readdirSync(staging), [], 'Metadata inspection wrote another artifact');
  const metadata = result[0];
  assert.equal(metadata.size, bytes, 'npm inspected a different archive size');
  assert.equal(metadata.integrity, integrity, 'npm inspected different archive bytes');
  assert.ok(Array.isArray(metadata.files) && metadata.files.length > 0, 'Empty packlist');
  const names = metadata.files.map((entry) => entry.path);
  assert.equal(new Set(names).size, names.length, 'Duplicate packlist paths');
  for (const name of names.filter((name) => name && !name.endsWith('/'))) {
    assert.ok(isAllowedPackFile(name), `Unexpected packed file: ${name}`);
    assert.ok(!name.split('/').some((part) => part === '..' || part === '.'), 'Unsafe packed path');
    assert.ok(!name.includes('\\'), 'Unsafe packed path');
  }
  return metadata;
}
