import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { digest, inspectArtifact } from '../packed-consumer/archive.mjs';
import { packageName } from '../release-plan.mjs';
import { execute } from './environment.mjs';
import { projectSdk } from './git-projection.mjs';

const sbom = 'sbom/sdk.cdx.json';
const maxDownload = 16 * 1024 * 1024;

export function compareFirstReleaseTarballs({ published, candidate, version, integrity }) {
  const bytes = readFileSync(published);
  if (`sha512-${digest(bytes, 'sha512', 'base64')}` !== integrity) {
    throw new Error('Published tarball integrity does not match npm');
  }

  function packageEvidence(tarball) {
    const { artifact, fileDigests } = inspectArtifact(tarball, { includeFileDigests: true });
    if (artifact.name !== packageName || artifact.version !== version) {
      throw new Error('Unexpected package or version in the first-release comparison');
    }
    const entries = Object.entries(fileDigests);
    return {
      sha256: artifact.sha256,
      integrity: artifact.integrity,
      packedFilesSha256: digest(JSON.stringify(entries)),
      // Keep the exact SBOM digest in the evidence. A generated SBOM-only
      // change (timestamp, ID or upstream metadata) cannot authorize a patch.
      distributionSha256: digest(JSON.stringify(entries.filter(([name]) => name !== sbom))),
    };
  }

  return {
    version,
    published: packageEvidence(published),
    candidate: packageEvidence(candidate),
  };
}

export async function buildFirstReleaseComparison({ source, sha, version, integrity }) {
  const directory = mkdtempSync(path.join(tmpdir(), 'sdk-first-release-compare-'));
  try {
    const url = `https://registry.npmjs.org/${packageName}/-/vericerts-wallet-sdk-${version}.tgz`;
    const response = await fetch(url, {
      redirect: 'error',
      signal: AbortSignal.timeout(30_000),
    });
    if (!response.ok || !response.body) throw new Error('Published tarball download failed');
    const portions = [];
    let size = 0;
    for await (const chunk of response.body) {
      size += chunk.byteLength;
      if (size > maxDownload) throw new Error('Published tarball download exceeded the limit');
      portions.push(chunk);
    }
    const published = path.join(directory, 'published.tgz');
    writeFileSync(published, Buffer.concat(portions));

    const { workspace } = projectSdk(source, path.join(directory, 'source'), { head: sha });
    const packDirectory = path.join(directory, 'pack');
    mkdirSync(packDirectory);
    execute('bun', ['install', '--frozen-lockfile'], workspace, { stdio: 'inherit' });
    execute('npm', ['pack', '--pack-destination', packDirectory], workspace, { stdio: 'inherit' });
    const [entry, extra] = readdirSync(packDirectory, { withFileTypes: true });
    if (!entry?.isFile() || extra || !entry.name.endsWith('.tgz')) {
      throw new Error('Expected exactly one unversioned npm pack result');
    }
    return compareFirstReleaseTarballs({
      published,
      candidate: path.join(packDirectory, entry.name),
      version,
      integrity,
    });
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}
