import path from 'node:path';
import { boundedSpawnSync } from '../packed-consumer/bounded-process.mjs';
import { isolatedEnv } from '../packed-consumer/process.mjs';

// Node versions the complete SDK suite (source tests and package Interop) is verified on.
export const FULL_SUITE_NODE_VERSION = /^(?:24|26)\.\d+\.\d+$/;

export function cleanEnvironment(extra = {}) {
  const env = isolatedEnv();
  delete env.PWD;
  delete env.INIT_CWD;
  if (env.PATH)
    env.PATH = env.PATH.split(path.delimiter)
      .filter((part) => !part.replace(/\\/g, '/').endsWith('/node_modules/.bin'))
      .join(path.delimiter);
  return { ...env, ...extra };
}

// Callers run whole profiles and installs, so the bound sits just under the 30 minute
// job limit: a hang still reports the command and its output tails before the job is cancelled.
const executeTimeoutMs = 25 * 60_000;

export function execute(command, args, cwd, options = {}) {
  const result = boundedSpawnSync(command, args, {
    cwd,
    encoding: 'utf8',
    maxBuffer: 128 * 1024 * 1024,
    timeout: executeTimeoutMs,
    ...options,
    env: { ...cleanEnvironment(), ...options.env, PWD: cwd, INIT_CWD: cwd },
  });
  if (result.error || result.status !== 0)
    throw new Error(
      `${command} failed (${result.status}): ${result.error ?? ''}\n${result.stderr ?? ''}`,
    );
  return result.stdout;
}
