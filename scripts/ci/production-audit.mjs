import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { git } from '../lib/repo-files.mjs';
import { digest } from '../packed-consumer/archive.mjs';
import { parseAdvisories, readProductionAuditReport } from './audit.mjs';
import { execute } from './environment.mjs';
import { projectSdk } from './git-projection.mjs';

export const productionInstallFlags = ['--frozen-lockfile', '--backend=copyfile'];
export class ProductionDependencyInstallError extends Error {}

export function productionAuditHasBlockers(subject, audit) {
  if (
    audit?.status !== 'completed' ||
    !isDeepStrictEqual(audit.subject, subject) ||
    typeof audit.report !== 'string' ||
    digest(audit.report) !== audit.reportSha256
  )
    throw new Error('SDK production audit does not match the checked dependency inputs');
  return parseAdvisories(audit.report).some(
    ({ severity }) => severity === 'high' || severity === 'critical',
  );
}

function toolVersions(run, cwd) {
  return Object.fromEntries(
    ['node', 'bun', 'npm'].map((tool) => [tool, run(tool, ['--version'], cwd).trim()]),
  );
}

export function withProductionDependencies({ source, sha, run, toolchain, installFlags }, check) {
  const scratch = mkdtempSync(join(tmpdir(), 'sdk-ci-production-audit-'));
  try {
    const { workspace, sdkProjectedSHA } = projectSdk(source, scratch, { head: sha });
    const lock = join(workspace, 'bun.lock');
    const lockSha256 = digest(readFileSync(lock));
    if (toolchain.bun !== readFileSync(join(workspace, '.bun-version'), 'utf8').trim()) {
      throw new Error('SDK production audit Bun version differs from its pin');
    }
    try {
      run('bun', ['install', ...installFlags, '--production'], workspace);
    } catch {
      throw new ProductionDependencyInstallError('SDK production dependency install failed');
    }
    const graph = () => {
      const lines = run('bun', ['pm', 'ls', '--all'], workspace).trim().split('\n');
      if (!lines.shift()?.endsWith(' node_modules')) {
        throw new Error('SDK production dependency inventory is unavailable');
      }
      return digest(lines.join('\n'));
    };
    const subject = Object.freeze({
      sha,
      lockSha256,
      scope: 'production',
      dependencyGraphSha256: graph(),
      toolchain: Object.freeze({ ...toolchain }),
      platform: process.platform,
      arch: process.arch,
    });
    const result = check(subject, workspace);
    if (
      !isDeepStrictEqual(toolchain, toolVersions(run, workspace)) ||
      digest(readFileSync(lock)) !== lockSha256 ||
      graph() !== subject.dependencyGraphSha256 ||
      git(workspace, ['rev-parse', 'HEAD']).trim() !== sdkProjectedSHA ||
      git(workspace, ['status', '--porcelain']).trim() !== ''
    ) {
      throw new Error('SDK production audit inputs changed');
    }
    return result;
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

// Uses the existing Bun advisory source when run in canonical CI.
export function captureProductionAudit({
  source,
  sha,
  spawn,
  now = Date.now,
  installFlags = [...productionInstallFlags, '--prefer-offline'],
}) {
  if (git(source, ['rev-parse', 'HEAD']).trim() !== sha) {
    throw new Error('SDK production audit requires the checked-out producer SHA');
  }
  const run = (tool, args, cwd) =>
    execute(tool, args, cwd, {
      timeout: 120_000,
      env: {
        TZ: 'UTC',
        LC_ALL: 'C',
        NO_COLOR: '1',
        ...(process.env.BUN_INSTALL_CACHE_DIR && {
          BUN_INSTALL_CACHE_DIR: process.env.BUN_INSTALL_CACHE_DIR,
        }),
      },
    });
  return withProductionDependencies(
    { source, sha, run, toolchain: toolVersions(run, source), installFlags },
    (subject, workspace) => {
      const report = readProductionAuditReport(workspace, spawn);
      return {
        status: 'completed',
        checkedAt: Math.floor(now() / 1000) * 1000,
        subject,
        report,
        reportSha256: digest(report),
      };
    },
  );
}
