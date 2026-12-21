import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { git } from '../lib/repo-files.mjs';
import { digest, inspectArtifact } from '../packed-consumer/archive.mjs';
import { normalizeComparisonFile } from '../packed-consumer/release-distribution.mjs';
import { comparisonPackVersion } from '../release-plan.mjs';
import { execute } from './environment.mjs';
import { projectSdk, snapshot, validRevision } from './git-projection.mjs';
import {
  ProductionDependencyInstallError,
  productionAuditHasBlockers,
  productionInstallFlags,
  withProductionDependencies,
} from './production-audit.mjs';
import { projectReleaseVersion } from './release-version.mjs';

const dependencyFields = [
  'dependencies',
  'devDependencies',
  'optionalDependencies',
  'peerDependencies',
  'peerDependenciesMeta',
  'overrides',
  'resolutions',
  'trustedDependencies',
  'patchedDependencies',
  'packageManager',
  'workspaces',
];
const commandEnvironment = { TZ: 'UTC', LC_ALL: 'C', NO_COLOR: '1' };

function sourceInputs(source, sha) {
  if (!validRevision(sha) || git(source, ['rev-parse', '--verify', sha]).trim() !== sha) {
    throw new Error('Comparison requires exact SDK commits');
  }
  const read = (name) => git(source, ['show', `${sha}:${name}`]);
  const manifest = JSON.parse(read('package.json'));
  const project = projectReleaseVersion({
    manifest,
    indexSource: read('src/index.ts'),
    vectors: JSON.parse(read('schemas/conformance-vectors.json')),
    version: comparisonPackVersion,
  });
  project.manifest.private = true;
  return {
    sha,
    project,
    lockSha256: digest(read('bun.lock')),
    bunVersion: read('.bun-version').trim(),
    dependencies: dependencyFields.map((name) => manifest[name]),
  };
}

// Only trusted, locally available SDK commits belong here. Both packs use the
// same checkout path, tools and dependency lock. The private archives are
// discarded and only their evidence is returned.
export function compareReleaseDistribution(input) {
  return compareFixedVersion(input);
}

// The audit reader must supply checked evidence from a trusted source. It is
// deliberately not a CLI input or a network transport.
export function compareReleaseDependencyUpdate(input, { expectedToolchain, readProductionAudit }) {
  if (!expectedToolchain || typeof readProductionAudit !== 'function') {
    throw new Error('Dependency update requires a pinned toolchain and trusted audit reader');
  }
  return compareFixedVersion(input, { expectedToolchain, readProductionAudit });
}

function compareFixedVersion({ source, baselineSha, candidateSha }, dependencyUpdate) {
  const [baseline, candidate] = [baselineSha, candidateSha].map((sha) => sourceInputs(source, sha));
  const changed =
    baseline.lockSha256 !== candidate.lockSha256 ||
    !isDeepStrictEqual(baseline.dependencies, candidate.dependencies);
  if (changed && !dependencyUpdate) throw new Error('SDK comparison dependency inputs differ');
  if (!changed && dependencyUpdate) throw new Error('No dependency update to verify');
  if (baseline.bunVersion !== candidate.bunVersion) {
    throw new Error('SDK comparison toolchain inputs differ');
  }

  const scratch = mkdtempSync(join(tmpdir(), 'sdk-private-comparison-'));
  const output = join(scratch, 'projection');
  const run = (command, args, cwd) =>
    execute(command, args, cwd, {
      env: {
        ...commandEnvironment,
        ...(process.env.BUN_INSTALL_CACHE_DIR && {
          BUN_INSTALL_CACHE_DIR: process.env.BUN_INSTALL_CACHE_DIR,
        }),
      },
    }).trim();
  const toolchain = () =>
    Object.fromEntries(
      ['node', 'bun', 'npm'].map((command) => [command, run(command, ['--version'], scratch)]),
    );
  try {
    const firstTools = toolchain();
    if (firstTools.bun !== baseline.bunVersion) {
      throw new Error('SDK comparison Bun version differs from its pin');
    }
    if (dependencyUpdate && !isDeepStrictEqual(firstTools, dependencyUpdate.expectedToolchain)) {
      throw new Error('SDK dependency update toolchain differs from its pin');
    }
    const installFlags = dependencyUpdate
      ? [...productionInstallFlags, '--prefer-offline']
      : ['--frozen-lockfile', '--prefer-offline'];
    let dependencyProof;
    if (dependencyUpdate) {
      let observed;
      try {
        observed = withProductionDependencies(
          { source, sha: candidate.sha, run, toolchain: firstTools, installFlags },
          (subject) => ({ subject, audit: dependencyUpdate.readProductionAudit(subject) }),
        );
      } catch (error) {
        if (error instanceof ProductionDependencyInstallError)
          return { action: 'hold', reason: 'production-dependency-install-failed' };
        throw error;
      }
      const { subject, audit } = observed;
      if (subject.lockSha256 !== candidate.lockSha256) {
        throw new Error('SDK production audit lock differs from the candidate');
      }
      if (productionAuditHasBlockers(subject, audit))
        return { action: 'hold', reason: 'production-advisory-high-or-critical' };
      dependencyProof = {
        baselineLockSha256: baseline.lockSha256,
        candidateLockSha256: candidate.lockSha256,
        production: subject,
        reportSha256: audit.reportSha256,
      };
    }

    function checkInputs(workspace, lockSha256, projectedSha) {
      if (
        !isDeepStrictEqual(firstTools, toolchain()) ||
        digest(readFileSync(join(workspace, 'bun.lock'))) !== lockSha256 ||
        git(workspace, ['rev-parse', 'HEAD']).trim() !== projectedSha ||
        git(workspace, ['status', '--porcelain']).trim() !== ''
      ) {
        throw new Error('SDK comparison inputs changed during the build');
      }
    }

    const observed = [];
    for (const { sha, project, lockSha256 } of [baseline, candidate]) {
      const { workspace } = projectSdk(source, output, { head: sha });
      writeFileSync(
        join(workspace, 'package.json'),
        `${JSON.stringify(project.manifest, null, 2)}\n`,
      );
      writeFileSync(join(workspace, 'src/index.ts'), project.indexSource);
      writeFileSync(
        join(workspace, 'schemas/conformance-vectors.json'),
        `${JSON.stringify(project.vectors, null, 2)}\n`,
      );
      const projectedSha = snapshot(workspace, 'Private SDK comparison');
      try {
        run('bun', ['install', ...installFlags], workspace);
      } catch (error) {
        if (dependencyUpdate)
          return { action: 'hold', reason: 'comparison-dependency-install-failed' };
        throw error;
      }
      const resolvedDependencies = () => digest(run('bun', ['pm', 'ls', '--all'], workspace));
      const resolved = resolvedDependencies();
      if (!dependencyUpdate && observed.length && resolved !== observed[0].resolvedDependencies) {
        throw new Error('SDK comparison installed dependencies differ');
      }

      try {
        run(
          'npm',
          [
            'pack',
            '--offline',
            '--no-update-notifier',
            '--logs-max=0',
            '--pack-destination',
            output,
          ],
          workspace,
        );
      } catch (error) {
        if (dependencyUpdate) return { action: 'hold', reason: 'comparison-pack-failed' };
        throw error;
      }
      const packs = readdirSync(output).filter((name) => name.endsWith('.tgz'));
      if (packs.length !== 1) throw new Error('Expected one private SDK comparison tarball');
      const { artifact, pkg, distributionFingerprint } = inspectArtifact(join(output, packs[0]), {
        normalizeFile: normalizeComparisonFile,
      });
      if (artifact.version !== comparisonPackVersion || pkg.private !== true) {
        throw new Error('Invalid private SDK comparison tarball');
      }
      checkInputs(workspace, lockSha256, projectedSha);
      if (resolvedDependencies() !== resolved) {
        throw new Error('SDK comparison installed dependencies changed during the build');
      }
      observed.push({
        sha,
        fingerprint: distributionFingerprint,
        tarballSha256: artifact.sha256,
        packlistSha256: artifact.packlistSha256,
        files: artifact.files.length,
        resolvedDependencies: resolved,
      });
      rmSync(output, { recursive: true, force: true });
    }
    const [left, right] = observed;
    return {
      version: comparisonPackVersion,
      toolchain: firstTools,
      lockSha256: baseline.lockSha256,
      baseline: left,
      candidate: right,
      ...(dependencyProof && { dependencyUpdate: dependencyProof }),
    };
  } finally {
    rmSync(scratch, { force: true, recursive: true });
  }
}
