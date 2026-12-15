export const packageName = '@vericerts/vericerts-wallet-sdk';
export const comparisonPackVersion = '0.0.0';
// The verified npm state before this repository's first release. The ledger
// is seeded from it; `0.1.2` is the first record after it.
export const verifiedBaseline = Object.freeze({
  version: '0.1.1',
  sha: '96e2e297cce2b3c5f810d73de566eb0e8290a249',
  integrity:
    'sha512-DrQLEdbSpfqRtse3/OPjLuwIhjCsFDY7YtZHiNHnK611gyHBYqBVwXiQ4c35YxsLLWNkddNeOrdUXPAM23hT9w==',
});
const baseline = verifiedBaseline.version;
const baselineSha = verifiedBaseline.sha;
const stablePattern = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const shaPattern = /^[0-9a-f]{40}$/;
const fingerprintPattern = /^[0-9a-f]{64}$/;

function stop(reason) {
  return { action: 'stop', reason };
}

function noop(reason) {
  return { action: 'noop', reason };
}

function stableParts(version) {
  return typeof version === 'string' && stablePattern.test(version)
    ? version.split('.').map(BigInt)
    : null;
}

function compare(left, right) {
  for (let index = 0; index < left.length; index++) {
    if (left[index] !== right[index]) return left[index] > right[index] ? 1 : -1;
  }
  return 0;
}

const channels = ['latest', 'next'];
const nextPattern = /^((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))-next\.([1-9]\d*)$/;

function matches(pattern, value) {
  return typeof value === 'string' && pattern.test(value);
}

function versionParts(channel, version) {
  if (channel === 'latest') return stableParts(version);
  const match = typeof version === 'string' && nextPattern.exec(version);
  return match ? [...stableParts(match[1]), BigInt(match[2])] : null;
}

function nextPatchOf([major, minor, patch]) {
  return [major, minor, patch + 1n].join('.');
}

export function releaseComparisonBase(kind, latest, next) {
  const stable = stableParts(latest?.version);
  if (kind === 'develop' && stable && next?.version?.startsWith(`${nextPatchOf(stable)}-next.`)) {
    return next;
  }
  return latest;
}

export function releaseTagAtOrAfter(channel, observed, reserved) {
  if (!channels.includes(channel)) return false;
  const observedParts = versionParts(channel, observed);
  const reservedParts = versionParts(channel, reserved);
  return Boolean(observedParts && reservedParts && compare(observedParts, reservedParts) >= 0);
}

const tarballIntegrityPattern = /^sha512-[A-Za-z0-9+/]{85}[AQgw]==(?![\s\S])/;

/**
 * Decide recovery using one already-read packument for this SDK.
 * A record-only result authorizes only completing the reservation's ledger entry.
 * An independently observed latest tag is never a write target.
 */
export function planPublishRecovery(reservation, observed) {
  const { version, sha, integrity } = reservation ?? {};
  if (
    !matches(shaPattern, sha) ||
    sha.length !== 40 ||
    !matches(tarballIntegrityPattern, integrity) ||
    typeof version !== 'string' ||
    version !== version.trim() ||
    !(stableParts(version) || versionParts('next', version))
  ) {
    return stop('invalid-publish-reservation');
  }

  const latest = observed?.distTags?.latest;
  if (
    typeof observed?.version !== 'string' ||
    !matches(tarballIntegrityPattern, observed.integrity) ||
    !stableParts(latest) ||
    latest !== latest.trim()
  ) {
    return stop('incomplete-registry-observation');
  }
  if (observed.version !== version || observed.integrity !== integrity) {
    return stop('published-package-mismatch');
  }

  return { action: 'record-only', record: { version, sha, integrity } };
}

function validRecord(record) {
  return (
    record &&
    channels.includes(record.channel) &&
    versionParts(record.channel, record.version) &&
    matches(shaPattern, record.sha) &&
    matches(fingerprintPattern, record.fingerprint)
  );
}

function validSnapshot(state) {
  return (
    state &&
    stableParts(state.latest) &&
    matches(shaPattern, state.latestSha) &&
    matches(fingerprintPattern, state.latestFingerprint) &&
    Array.isArray(state.versions) &&
    state.versions.every((version) => typeof version === 'string' && version.length > 0) &&
    state.versions.includes(state.latest) &&
    Array.isArray(state.releases) &&
    state.releases.every(validRecord) &&
    Array.isArray(state.reservations) &&
    state.reservations.every(
      (record) =>
        validRecord(record) && typeof record.owner === 'string' && record.owner.length > 0,
    ) &&
    state.heads &&
    matches(shaPattern, state.heads.main) &&
    (state.heads.develop === null || matches(shaPattern, state.heads.develop)) &&
    state.distTags &&
    channels.every((channel) => {
      const version = state.distTags[channel];
      return (
        version === null || (versionParts(channel, version) && state.versions.includes(version))
      );
    }) &&
    (state.next === null ||
      (versionParts('next', state.next?.version) &&
        matches(fingerprintPattern, state.next.fingerprint))) &&
    (state.manualIntent === null ||
      (stableParts(state.manualIntent?.version) && matches(shaPattern, state.manualIntent.sha)))
  );
}

function stableHistoryMatches(state) {
  const seed = state.verifiedBaseline;
  if (
    seed?.version !== baseline ||
    seed.sha !== baselineSha ||
    !matches(fingerprintPattern, seed.fingerprint) ||
    !state.versions.includes(baseline)
  ) {
    return false;
  }

  const versions = new Set([baseline]);
  const shas = new Set([baselineSha]);
  let current = seed;
  for (const record of state.releases) {
    if (record.channel !== 'latest') continue;
    if (
      versions.has(record.version) ||
      shas.has(record.sha) ||
      !state.versions.includes(record.version) ||
      compare(stableParts(record.version), stableParts(baseline)) <= 0
    ) {
      return false;
    }
    versions.add(record.version);
    shas.add(record.sha);
    if (compare(stableParts(record.version), stableParts(current.version)) > 0) {
      current = record;
    }
  }
  return (
    current.version === state.latest &&
    current.sha === state.latestSha &&
    current.fingerprint === state.latestFingerprint
  );
}

function manualOrderMatches(proof, source, state) {
  return (
    proof &&
    proof.sourceSha === source.sha &&
    proof.mainSha === state.heads.main &&
    proof.latestVersion === state.latest &&
    proof.latestSha === state.latestSha &&
    proof.relativeToLatest === 'strict-descendant' &&
    proof.onMainHistory === true &&
    source.sha !== state.latestSha
  );
}

// A caller must supply fresh, independently verified Git and registry snapshots
// while holding a package-wide release lock. Records must be durable and bound
// to verified artifacts. A plan alone never authorizes publishing.
export function planRelease(input) {
  const { event, source, state } = input ?? {};
  if (!event || !source || !state) return stop('invalid-input');
  if (source.name !== packageName || state.name !== packageName) {
    return stop('package-mismatch');
  }
  if (!matches(shaPattern, source.sha) || !matches(fingerprintPattern, source.fingerprint)) {
    return stop('invalid-source');
  }
  const latest = stableParts(state.latest);
  const declared = stableParts(source.version);
  if (!validSnapshot(state) || !declared || compare(latest, stableParts(baseline)) < 0) {
    return stop('invalid-snapshot');
  }
  if (!stableHistoryMatches(state)) return stop('stable-history-mismatch');
  if (
    event.reservationOwner !== undefined &&
    (typeof event.reservationOwner !== 'string' || event.reservationOwner.length === 0)
  )
    return stop('invalid-event');
  if (!['main', 'develop', 'tag'].includes(event.kind)) return stop('invalid-event');
  if (event.kind !== 'tag' && source.sha !== state.heads[event.kind]) {
    return stop('stale-ref');
  }

  const comparison = source.comparison;
  if (comparison !== undefined) {
    const reference = releaseComparisonBase(
      event.kind,
      { version: state.latest, sha: state.latestSha },
      state.next,
    );
    if (
      !comparison ||
      comparison.version !== reference.version ||
      comparison.sha !== reference.sha ||
      !matches(shaPattern, comparison.sha) ||
      !matches(fingerprintPattern, comparison.baselineFingerprint) ||
      !matches(fingerprintPattern, comparison.candidateFingerprint)
    ) {
      return stop('invalid-comparison-evidence');
    }
  }
  const unchanged = (previousFingerprint) =>
    comparison
      ? comparison.candidateFingerprint === comparison.baselineFingerprint
      : source.fingerprint === previousFingerprint;

  // The validated ledger ends at latest. A higher stable registry version
  // has an unknown owner until the caller reconciles it with that ledger.
  let unverifiedStable;
  let highest = latest;
  for (const publishedVersion of state.versions) {
    const parts = stableParts(publishedVersion);
    if (parts && compare(parts, highest) > 0) {
      highest = parts;
      unverifiedStable = publishedVersion;
    }
  }
  if (unverifiedStable) {
    return {
      action: 'reconcile',
      reason: 'stable-version-not-in-ledger',
      channel: 'latest',
      version: unverifiedStable,
      observedTag: state.distTags.latest,
    };
  }

  const channel = event.kind === 'develop' ? 'next' : 'latest';
  const history = state.releases.filter(
    (release) => release.channel === channel && release.sha === source.sha,
  );
  if (history.length) {
    const [previous] = history;
    if (
      history.length !== 1 ||
      previous.fingerprint !== source.fingerprint ||
      !state.versions.includes(previous.version) ||
      (event.kind === 'tag' && event.tag !== `v${previous.version}`)
    ) {
      return stop('conflicting-release-record');
    }
    const tagVersion = state.distTags[channel];
    const parts = versionParts(channel, previous.version);
    const newerPublished = state.versions.some((version) => {
      const published = versionParts(channel, version);
      return published && compare(published, parts) > 0;
    });
    if (newerPublished) return stop('release-superseded');
    if (tagVersion !== previous.version) {
      // Diagnostic only. This result cannot authorize moving a tag or signal success.
      return {
        action: 'reconcile',
        reason: 'published-version-tag-unconfirmed',
        channel,
        version: previous.version,
        observedTag: tagVersion,
      };
    }
    return noop('already-released');
  }

  const [major, minor] = latest;
  const nextPatch = nextPatchOf(latest);
  const nextMinor = [major, minor + 1n, 0n].join('.');
  const nextMajor = [major + 1n, 0n, 0n].join('.');
  const intentVersion = state.manualIntent ? stableParts(state.manualIntent.version) : null;
  if (state.manualIntent && (!intentVersion || !shaPattern.test(state.manualIntent.sha))) {
    return stop('invalid-manual-intent');
  }
  let version;
  if (event.kind === 'tag') {
    const intent = state.manualIntent;
    if (
      !intent ||
      intent.sha !== source.sha ||
      intent.version !== source.version ||
      event.tag !== `v${source.version}` ||
      event.targetSha !== source.sha ||
      event.verifiedMainSha !== source.sha ||
      event.passedCiSha !== source.sha
    ) {
      return stop('manual-provenance-mismatch');
    }
    if (!manualOrderMatches(event.orderProof, source, state)) {
      return stop('manual-order-unverified-or-stale');
    }
    if (source.version !== nextMinor && source.version !== nextMajor) {
      return stop('invalid-manual-version');
    }
    if (unchanged(state.latestFingerprint)) return noop('unchanged-distribution');
    version = source.version;
  } else {
    if (
      event.kind === 'main' &&
      (compare(declared, latest) > 0 || (intentVersion && compare(intentVersion, latest) > 0))
    ) {
      return stop('manual-release-pending');
    }
    if (source.sha === baselineSha) {
      return noop('unchanged-distribution');
    }
    if (channel === 'latest') {
      if (unchanged(state.latestFingerprint)) return noop('unchanged-distribution');
      version = nextPatch;
    } else {
      const prefix = `${nextPatch}-next.`;
      let sequence = 0n;
      for (const publishedVersion of state.versions) {
        if (!publishedVersion.startsWith(prefix)) continue;
        const suffix = publishedVersion.slice(prefix.length);
        if (!/^[1-9]\d*$/.test(suffix)) return stop('invalid-next-version');
        const number = BigInt(suffix);
        if (number > sequence) sequence = number;
      }
      if (sequence > 0n) {
        const currentNext = `${prefix}${sequence}`;
        if (
          state.distTags.next !== currentNext ||
          state.next?.version !== currentNext ||
          !fingerprintPattern.test(state.next.fingerprint)
        ) {
          return stop('invalid-next-snapshot');
        }
        if (unchanged(state.next.fingerprint)) {
          return noop('unchanged-distribution');
        }
      }
      if (sequence === 0n && unchanged(state.latestFingerprint)) {
        return noop('unchanged-distribution');
      }
      version = `${prefix}${sequence + 1n}`;
    }
  }

  const tagVersion = state.distTags[channel];
  if (
    tagVersion &&
    compare(versionParts(channel, tagVersion), versionParts(channel, version)) > 0
  ) {
    return stop('dist-tag-would-regress');
  }
  if (channel === 'latest' && state.distTags.latest !== state.latest) {
    return stop('latest-tag-unconfirmed');
  }
  if (state.versions.includes(version)) return stop('version-collision');

  const reservations = state.reservations.filter((record) => record.version === version);
  const [reservation] = reservations;
  if (
    reservation &&
    (reservations.length !== 1 ||
      reservation.channel !== channel ||
      reservation.owner !== event.reservationOwner ||
      reservation.sha !== source.sha ||
      reservation.fingerprint !== source.fingerprint)
  ) {
    return stop('version-reservation-conflict');
  }
  return {
    action: 'plan',
    packageName,
    channel,
    version,
    sha: source.sha,
    fingerprint: source.fingerprint,
    reservation: reservation ? 'owned' : 'required',
  };
}
