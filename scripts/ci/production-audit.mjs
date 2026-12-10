import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { packageNameFromInput } from '../lib/bundle-input.mjs';
import { git } from '../lib/repo-files.mjs';
import { digest } from '../packed-consumer/archive.mjs';
import { parseAdvisories, readProductionAuditReport } from './audit.mjs';
import { execute } from './environment.mjs';
import { projectSdk } from './git-projection.mjs';

export const productionInstallFlags = ['--frozen-lockfile', '--backend=copyfile'];
export class ProductionDependencyInstallError extends Error {}

// Packages that contributed bytes to the bundles, named from each metafile input.
export function bundledPackages(metafiles) {
  const names = new Set();
  for (const { outputs } of metafiles) {
    for (const output of Object.values(outputs)) {
      for (const [file, { bytesInOutput }] of Object.entries(output.inputs)) {
        const name = bytesInOutput > 0 && packageNameFromInput(file);
        if (name) names.add(name);
      }
    }
  }
  return [...names].sort();
}

const lockedName = (ident) => ident.slice(0, ident.lastIndexOf('@'));

// Names reachable from roots in the bun.lock packages map. Every locked version of a name is
// followed; optional peers are not installed by consumers on their own, so they are skipped.
export function lockClosure(packages, roots) {
  const byName = new Map();
  for (const [ident, , meta] of Object.values(packages)) {
    const name = lockedName(ident);
    byName.set(name, [...(byName.get(name) ?? []), meta ?? {}]);
  }
  const seen = new Set();
  const queue = [...roots];
  while (queue.length) {
    const name = queue.shift();
    if (seen.has(name)) continue;
    if (!byName.has(name)) throw new Error(`SDK production audit target is not locked: ${name}`);
    seen.add(name);
    for (const meta of byName.get(name)) {
      const optionalPeers = new Set(meta.optionalPeers ?? []);
      queue.push(
        ...Object.keys(meta.dependencies ?? {}),
        ...Object.keys(meta.optionalDependencies ?? {}),
        ...Object.keys(meta.peerDependencies ?? {}).filter((peer) => !optionalPeers.has(peer)),
      );
    }
  }
  return [...seen].sort();
}

export function productionAuditTargets({ manifest, lockPackages, metafiles }) {
  if (!metafiles?.length) throw new Error('SDK production audit build metadata is missing');
  const bundled = bundledPackages(metafiles);
  if (!bundled.length) throw new Error('SDK production audit found no bundled packages');
  const dependencies = Object.keys(manifest.dependencies ?? {}).sort();
  const peerDependencies = Object.keys(manifest.peerDependencies ?? {}).sort();
  const locked = new Set(Object.values(lockPackages).map(([ident]) => lockedName(ident)));
  const unlocked = bundled.find((name) => !locked.has(name));
  if (unlocked) throw new Error(`SDK production audit target is not locked: ${unlocked}`);
  const audited = [
    ...new Set([...lockClosure(lockPackages, [...dependencies, ...peerDependencies]), ...bundled]),
  ].sort();
  return Object.freeze({
    dependencies: Object.freeze(dependencies),
    peerDependencies: Object.freeze(peerDependencies),
    bundled: Object.freeze(bundled),
    audited: Object.freeze(audited),
  });
}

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
    // Development dependencies are installed too: the bundled packages are among them.
    try {
      run('bun', ['install', ...installFlags], workspace);
    } catch {
      throw new ProductionDependencyInstallError('SDK production dependency install failed');
    }
    try {
      run('bun', ['run', 'build'], workspace);
    } catch (error) {
      // execute() puts the child's stderr in the message; keep only its tail.
      const tail = String(error?.message ?? error)
        .trim()
        .slice(-2000);
      throw new Error(`SDK production audit build failed\n${tail}`, { cause: error });
    }
    // package.json is guarded by git status and bun.lock by its digest; only the build
    // metafiles are re-read for the post-check.
    const manifest = JSON.parse(readFileSync(join(workspace, 'package.json'), 'utf8'));
    const lockPackages = JSON.parse(
      run(
        'bun',
        [
          '-e',
          'console.log(JSON.stringify(Bun.JSONC.parse(await Bun.file("bun.lock").text()).packages))',
        ],
        workspace,
      ),
    );
    const readMetafiles = () => {
      const names = readdirSync(workspace)
        .filter((name) => /^\.build-meta-.+\.json$/.test(name))
        .sort();
      for (const build of ['esm', 'cjs', 'otel']) {
        if (!names.includes(`.build-meta-${build}.json`)) {
          throw new Error('SDK production audit build metadata is incomplete');
        }
      }
      return names.map((name) => JSON.parse(readFileSync(join(workspace, name), 'utf8')));
    };
    const readTargets = () =>
      productionAuditTargets({ manifest, lockPackages, metafiles: readMetafiles() });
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
      targets: readTargets(),
      toolchain: Object.freeze({ ...toolchain }),
      platform: process.platform,
      arch: process.arch,
    });
    const result = check(subject, workspace);
    if (
      !isDeepStrictEqual(toolchain, toolVersions(run, workspace)) ||
      digest(readFileSync(lock)) !== lockSha256 ||
      graph() !== subject.dependencyGraphSha256 ||
      !isDeepStrictEqual(readTargets(), subject.targets) ||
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
      for (const kind of ['dependencies', 'bundled', 'peerDependencies', 'audited']) {
        console.error(
          `SDK production audit targets (${kind}): ${subject.targets[kind].join(', ')}`,
        );
      }
      const report = readProductionAuditReport(workspace, subject.targets.audited, spawn);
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
