import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { digest } from '../packed-consumer/archive.mjs';
import { fixture } from '../packed-consumer/artifact-fixtures.mjs';
import { readPackMetadata } from '../packed-consumer/metadata.mjs';
import { boundedExecFileSync, boundedSpawnSync } from './bounded-process.mjs';

const hang =
  "process.stdout.write('out-marker'); process.stderr.write('err-marker'); setTimeout(() => {}, 600000)";

test('a hung child is killed and the error names the command and its output tails', () => {
  const started = Date.now();
  assert.throws(
    () => boundedSpawnSync('node', ['-e', hang], { encoding: 'utf8', timeout: 1500 }),
    (error) =>
      /Timed out after 1500ms/.test(error.message) &&
      error.message.includes('node -e') &&
      error.message.includes('out-marker') &&
      error.message.includes('err-marker'),
  );
  assert.ok(Date.now() - started < 30_000, 'the child was not killed by the timeout');
});

test('execFileSync-style callers get the same timeout and a failing status keeps stderr', () => {
  assert.throws(() => boundedExecFileSync('node', ['-e', hang], { timeout: 1500 }), /Timed out/);
  assert.throws(
    () =>
      boundedExecFileSync('node', ['-e', "console.error('boom'); process.exit(3)"], {
        encoding: 'utf8',
      }),
    /failed \(3\)\nboom/,
  );
  assert.equal(
    boundedExecFileSync('node', ['-e', "process.stdout.write('ok')"], { encoding: 'utf8' }),
    'ok',
  );
});

function fakeHangingNpm(t) {
  const dir = mkdtempSync(join(tmpdir(), 'sdk-fake-npm-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const realNpm = execFileSync('which', ['npm'], { encoding: 'utf8' }).trim();
  // exec so the SIGKILL reaches the sleeping process itself, not a shell parent.
  writeFileSync(join(dir, 'npm'), `#!/bin/sh\n'${realNpm}' "$@"\nexec sleep 600\n`, {
    mode: 0o755,
  });
  const path = process.env.PATH;
  process.env.PATH = `${dir}:${path}`;
  t.after(() => {
    process.env.PATH = path;
  });
}

test('npm that prints the full pack JSON and then never exits is bounded, and its complete output is used', (t) => {
  const f = fixture();
  t.after(() => rmSync(f.root, { recursive: true, force: true }));
  const bytes = readFileSync(f.tarball);
  const integrity = `sha512-${digest(bytes, 'sha512', 'base64')}`;
  const inspect = () => mkdtempSync(join(tmpdir(), 'sdk-artifact-inspect-'));
  const staging = inspect();
  t.after(() => rmSync(staging, { recursive: true, force: true }));
  fakeHangingNpm(t);
  const warn = t.mock.method(console, 'warn', () => {});
  const metadata = readPackMetadata(f.tarball, staging, bytes.length, integrity, 1500);
  assert.equal(metadata.integrity, integrity);
  assert.match(warn.mock.calls[0].arguments[0], /npm did not exit.*npm pack /s);
});
