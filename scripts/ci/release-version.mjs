import { packageName } from '../release-plan.mjs';

const versionPattern =
  /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-next\.[1-9]\d*)?(?![\s\S])/;

export function projectReleaseVersion({ manifest, indexSource, vectors, version }) {
  if (
    manifest?.name !== packageName ||
    !versionPattern.test(manifest.version ?? '') ||
    !versionPattern.test(version ?? '') ||
    vectors?.generatedFrom !== `${packageName}@${manifest.version}`
  ) {
    throw new Error('SDK version projection requires a consistent package manifest and vectors');
  }
  const current = `export const SDK_VERSION = '${manifest.version}' as const;`;
  if (indexSource.split('\n').filter((line) => line === current).length !== 1) {
    throw new Error('SDK version source and baseline manifest differ');
  }
  return {
    manifest: { ...manifest, version },
    vectors: { ...vectors, generatedFrom: `${packageName}@${version}` },
    indexSource: indexSource.replace(current, `export const SDK_VERSION = '${version}' as const;`),
  };
}
