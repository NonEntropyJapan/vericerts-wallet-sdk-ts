import { randomUUID } from 'node:crypto';
import { mkdir, open, readFile, rename, rm, rmdir } from 'node:fs/promises';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { packageName, releaseTagAtOrAfter } from './release-plan.mjs';

async function readLedger(file) {
  try {
    const data = JSON.parse(await readFile(file, 'utf8'));
    if (
      data.package !== packageName ||
      !Array.isArray(data.reservations) ||
      !Array.isArray(data.releases)
    ) {
      throw new Error('Invalid SDK release ledger');
    }
    return data;
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    return { package: packageName, reservations: [], releases: [] };
  }
}

async function saveLedger(root, file, state) {
  const path = join(root, `state-${randomUUID()}.tmp`);
  try {
    const handle = await open(path, 'wx', 0o600);
    try {
      await handle.writeFile(JSON.stringify(state));
      await handle.sync();
    } finally {
      await handle.close();
    }
    await rename(path, file);
    const directory = await open(root, 'r');
    try {
      await directory.sync();
    } finally {
      await directory.close();
    }
  } finally {
    await rm(path, { force: true });
  }
}

// A trusted private directory on one machine/filesystem. A stale lock from an
// interrupted process must be investigated; another process never steals it.
export function localReleaseLedger(root) {
  const file = join(root, 'state.json');
  const lock = join(root, 'release.lock');
  return async (name, callback) => {
    if (name !== packageName) throw new Error('Unexpected package lock');
    await mkdir(lock, { mode: 0o700 });
    try {
      const state = await readLedger(file);
      const readReservation = async (version) =>
        (await readLedger(file)).reservations.find((record) => record.version === version);
      return await callback({
        readLedger: () => structuredClone(state),
        readReservation,
        async createReservation(record) {
          if (await readReservation(record.version)) throw new Error('Release is already reserved');
          state.reservations.push(structuredClone(record));
          await saveLedger(root, file, state);
        },
        async recordRelease(record) {
          if (!isDeepStrictEqual(await readReservation(record.version), record)) {
            throw new Error('Release does not match its durable reservation');
          }
          const existing = state.releases.find((release) => release.version === record.version);
          if (existing) {
            if (!isDeepStrictEqual(existing, record)) throw new Error('Conflicting release record');
            return;
          }
          state.releases.push(structuredClone(record));
          await saveLedger(root, file, state);
        },
      });
    } finally {
      await rmdir(lock);
    }
  };
}

export function latestRecordedRelease(releases, baseline) {
  return releases.reduce(
    (latest, record) =>
      record.channel === 'latest' && releaseTagAtOrAfter('latest', record.version, latest.version)
        ? record
        : latest,
    baseline,
  );
}
