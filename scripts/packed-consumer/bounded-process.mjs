import { spawnSync } from 'node:child_process';

// Every synchronous child must be killed rather than hang a CI step. A timeout names
// the command and the tail of its output so the stuck step can be identified.
export const commandTimeoutMs = 120_000;
const tailLength = 4096;

export class CommandTimeoutError extends Error {
  constructor(message, result) {
    super(message);
    this.name = 'CommandTimeoutError';
    this.stdout = result.stdout;
  }
}

const tail = (output) => {
  const text = output == null ? '' : String(output);
  return text.length > tailLength ? `...${text.slice(-tailLength)}` : text;
};

export function boundedSpawnSync(command, args, options = {}) {
  const result = spawnSync(command, args, {
    timeout: commandTimeoutMs,
    killSignal: 'SIGKILL',
    ...options,
  });
  if (result.error?.code === 'ETIMEDOUT') {
    const limit = options.timeout ?? commandTimeoutMs;
    throw new CommandTimeoutError(
      [
        `Timed out after ${limit}ms (${result.signal ?? 'no signal'}): ${command} ${args.join(' ')}`,
        `cwd: ${options.cwd ?? process.cwd()}`,
        `stdout tail:\n${tail(result.stdout)}`,
        `stderr tail:\n${tail(result.stderr)}`,
      ].join('\n'),
      result,
    );
  }
  return result;
}

// Drop-in for execFileSync that adds the timeout and the diagnostics above.
export function boundedExecFileSync(command, args, options = {}) {
  const result = boundedSpawnSync(command, args, options);
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(
      `${command} ${args.join(' ')} failed (${result.status ?? result.signal})\n${tail(result.stderr)}`,
    );
  }
  return result.stdout;
}
