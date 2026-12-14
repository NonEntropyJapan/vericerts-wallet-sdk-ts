import assert from 'node:assert/strict';
import test from 'node:test';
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
