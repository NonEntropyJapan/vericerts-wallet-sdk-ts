import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import semver from 'semver';

// GHSA-37g9-w4hg-h9qr: ws >=8.0.0 <8.23.0 is vulnerable (#50).
const fixedFrom = '8.23.0';
const read = (name: string) => readFileSync(new URL(`../../${name}`, import.meta.url), 'utf8');

// bun.lock records each resolved package as `"<path>": ["ws@<version>", ...]`.
const lockedWsVersions = (lock: string) =>
  [...lock.matchAll(/^\s*"(?:[^"]+\/)?ws": \["ws@([^"]+)"/gm)].map((match) => match[1] as string);

describe('ws is held at a version outside GHSA-37g9-w4hg-h9qr', () => {
  test('package.json overrides ws to the fixed range', () => {
    const { overrides } = JSON.parse(read('package.json'));
    expect(semver.validRange(overrides?.ws)).not.toBeNull();
    expect(semver.subset(overrides.ws, `>=${fixedFrom}`)).toBe(true);
  });

  test('bun.lock resolves every ws entry to the fixed range', () => {
    const versions = lockedWsVersions(read('bun.lock'));
    expect(versions.length).toBeGreaterThan(0);
    for (const version of versions) expect(semver.gte(version, fixedFrom)).toBe(true);
  });

  test('the lock reader sees nested and vulnerable ws entries', () => {
    const lock = [
      '    "ws": ["ws@8.21.0", "", {}, "sha512-x"],',
      '    "viem/ws": ["ws@8.23.1", "", {}, "sha512-y"],',
      '    "isows": ["isows@1.0.7", "", { "peerDependencies": { "ws": "*" } }, "sha512-z"],',
    ].join('\n');
    expect(lockedWsVersions(lock)).toEqual(['8.21.0', '8.23.1']);
  });
});
