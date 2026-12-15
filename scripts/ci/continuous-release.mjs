import { isDeepStrictEqual } from 'node:util';
import { git } from '../lib/repo-files.mjs';
import { digest } from '../packed-consumer/archive.mjs';
import { packageName, planRelease, releaseComparisonBase } from '../release-plan.mjs';
import { githubReleaseReader, npmReleaseReader } from '../release-readers.mjs';
import { validRevision } from './git-projection.mjs';
import {
  checkpointPublications,
  reconcileHostedReleaseHistory,
  rehearseHostedRelease,
  waitForHostedReleaseObservation,
} from './hosted-release-rehearsal.mjs';
import { readPages } from './rehearsal-actions-pages.mjs';
import { hostedReleaseBootstrap, ledgerSeed } from './release-bootstrap.mjs';

export const repository = 'NonEntropyJapan/vericerts-wallet-sdk-ts';
export const repositoryId = 1481929386;
export const workflow = '.github/workflows/ci.yml';
export const actionsApi = `https://api.github.com/repos/${repository}/actions`;
export const serialGroup = 'sdk-publish-vericerts-wallet';
export const stableTag = /^refs\/tags\/v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
export const sha256 = /^[a-f0-9]{64}$/;
export const positive = (value) => Number.isSafeInteger(value) && value > 0;
export const canonical = (repo) => repo?.full_name === repository && repo.id === repositoryId;
const stop = (reason) => ({ action: 'manual-review', reason });

export function classifyRef(ref) {
  if (ref === 'refs/heads/main' || ref === 'refs/heads/develop')
    return ref.slice('refs/heads/'.length);
  return stableTag.test(ref) ? 'tag' : null;
}

export function continuousPublishChannel(env) {
  if (env.SDK_CONTINUOUS_PUBLISH_ENABLED !== 'true') return null;
  const kind = classifyRef(env.GITHUB_REF);
  if (kind === 'develop') return 'next';
  if (
    (kind === 'main' && env.SDK_CONTINUOUS_PUBLISH_MAIN_ENABLED === 'true') ||
    (kind === 'tag' && env.SDK_CONTINUOUS_PUBLISH_TAG_ENABLED === 'true')
  )
    return 'latest';
  return null;
}

export async function continuousEnvironmentAllowsRef(transport, ref) {
  const kind = classifyRef(ref);
  if (!kind) return false;
  const type = kind === 'tag' ? 'tag' : 'branch';
  const name = ref.split('/').at(-1);
  try {
    const policies = await readPages(
      transport,
      `https://api.github.com/repos/${repository}/environments/sdk-continuous-publish/deployment-branch-policies`,
      'branch_policies',
      {},
    );
    return policies.some(
      (policy) =>
        policy.type === type && (policy.name === name || (type === 'tag' && policy.name === 'v*')),
    );
  } catch {
    // Without a complete allowlist, leave the publication jobs skipped.
    return false;
  }
}

export function requireContinuousRun({ env, event, source }) {
  const ref = env.GITHUB_REF;
  const kind = classifyRef(ref);
  const runId = Number(env.GITHUB_RUN_ID);
  const number = Number(env.GITHUB_RUN_NUMBER);
  const attempt = Number(env.GITHUB_RUN_ATTEMPT);
  const sha = git(source, ['rev-parse', 'HEAD']).trim();
  const gitObject = env.GITHUB_SHA;
  if (
    !kind ||
    !canonical(event?.repository) ||
    event.repository.default_branch !== 'main' ||
    env.GITHUB_REPOSITORY !== repository ||
    env.GITHUB_EVENT_NAME !== 'push' ||
    event.ref !== ref ||
    env.GITHUB_REF_PROTECTED !== 'true' ||
    event.deleted !== false ||
    event.forced !== false ||
    env.GITHUB_WORKFLOW_REF !== `${repository}/${workflow}@${ref}` ||
    env.GITHUB_WORKFLOW_SHA !== sha ||
    !validRevision(sha) ||
    !validRevision(gitObject) ||
    git(source, ['rev-parse', `${gitObject}^{commit}`]).trim() !== sha ||
    (kind !== 'tag' ? event.after !== sha : ![gitObject, sha].includes(event.after)) ||
    !positive(runId) ||
    !positive(number) ||
    attempt !== 1
  )
    throw new Error('Expected the exact protected SDK push and its first attempt');
  return { repository, ref, sha, kind, runId, number, attempt };
}

export function approvedPolicyDigest(source, sha = 'HEAD') {
  const commands = JSON.parse(git(source, ['show', `${sha}:package.json`])).scripts ?? {};
  return digest(
    JSON.stringify({
      files: git(source, ['ls-tree', '-r', sha, '--', workflow, 'scripts']),
      commands,
    }),
  );
}

export function requireCheckpoint(checkpoint, source, now = Date.now()) {
  if (
    !positive(checkpoint?.runId) ||
    !positive(checkpoint.number) ||
    !positive(checkpoint.createdAt) ||
    checkpoint.createdAt > now ||
    !sha256.test(checkpoint.policyDigest) ||
    !checkpoint.tags ||
    Array.isArray(checkpoint.tags) ||
    !isDeepStrictEqual(checkpoint.baseline, hostedReleaseBootstrap) ||
    !checkpointPublications(checkpoint) ||
    !Array.isArray(checkpoint.registry?.versions) ||
    checkpoint.registry.distTags?.latest !== hostedReleaseBootstrap.version ||
    checkpoint.registry.distTags?.next !== null ||
    approvedPolicyDigest(source) !== checkpoint.policyDigest
  )
    throw new Error('Missing approved SDK no-send history checkpoint');
}

// A 0.1.2 baseline is an observed npm release with independently pinned CI
// bytes. The conclusion of the removed `sdk-publish.yml` run is not a registry signal.
export async function observeBootstrap(readRegistry, options = {}) {
  return waitForHostedReleaseObservation({
    reservation: hostedReleaseBootstrap,
    readRegistry,
    ...options,
  });
}

export function createRegistryReader(fetchJson, { signal } = {}) {
  return npmReleaseReader({ getJson: (url) => fetchJson(url, signal) }).readRegistry;
}

export function registryHttpRead(url, signal, request = fetch) {
  const target = new URL(url);
  if (target.origin !== 'https://registry.npmjs.org' || target.username || target.password)
    throw new Error('Unexpected SDK registry origin');
  return request(url, {
    redirect: 'error',
    cache: 'no-store',
    signal: AbortSignal.any([AbortSignal.timeout(8000), ...(signal ? [signal] : [])]),
    headers: { accept: 'application/json' },
  }).then((response) => {
    if (!response.ok) throw new Error('SDK registry observation unavailable');
    return response.json();
  });
}

export async function createContinuousPlan({
  run,
  checkpoint,
  readRegistry,
  readHistory,
  readRef,
  manifest,
  fingerprint,
  compare,
  isAncestor,
  observationOptions,
}) {
  const bootstrap = await observeBootstrap(readRegistry, observationOptions);
  if (bootstrap.action !== 'record-only') return stop(bootstrap.reason);
  const { kind, ref, sha } = run;
  const main = await readRef('refs/heads/main');
  if ((kind === 'main' ? main : await readRef(ref)) !== sha) return stop('stale-release-ref');
  const history = await readHistory();
  const reconciled = await reconcileHostedReleaseHistory({
    history,
    current: run,
    intent: intentOf(run),
    checkpoint,
    readRegistry,
  });
  if (reconciled.action !== 'reconciled') return reconciled;
  const { releases, observed: registry } = reconciled;
  const [initial, ...confirmed] = releases;
  if (confirmed.some((release) => !sha256.test(release.fingerprint)))
    return stop('unconfirmed-prior-send');
  const historyRecords = [{ ...initial, fingerprint: digest(initial.integrity) }, ...confirmed];
  const latest = historyRecords.find((release) => release.version === registry.distTags.latest);
  const next = historyRecords.find((release) => release.version === registry.distTags.next) ?? null;
  if (
    kind === 'tag' &&
    (main !== sha ||
      history.passedMainSha !== sha ||
      !(await isAncestor(latest.sha, sha)) ||
      sha === latest.sha)
  )
    return stop('manual-provenance-mismatch');
  const input = {
    event:
      kind === 'tag'
        ? {
            kind,
            tag: ref.slice('refs/tags/'.length),
            targetSha: sha,
            verifiedMainSha: main,
            passedCiSha: history.passedMainSha,
            orderProof: {
              sourceSha: sha,
              mainSha: main,
              latestVersion: latest.version,
              latestSha: latest.sha,
              relativeToLatest: 'strict-descendant',
              onMainHistory: true,
            },
          }
        : { kind },
    source: { name: manifest.name, version: manifest.version, sha, fingerprint },
    state: {
      name: packageName,
      heads: { main, develop: kind === 'develop' ? sha : null },
      verifiedBaseline: {
        ...ledgerSeed,
        fingerprint: digest(ledgerSeed.integrity),
      },
      latest: latest.version,
      latestSha: latest.sha,
      latestFingerprint: latest.fingerprint,
      versions: registry.versions,
      distTags: registry.distTags,
      next,
      reservations: [],
      releases: historyRecords,
      manualIntent: kind === 'tag' ? { sha, version: manifest.version } : null,
    },
  };
  const preflight = planRelease(input);
  if (preflight.action !== 'plan') return preflight;
  const baseline = releaseComparisonBase(kind, latest, next);
  const comparison = await compare(baseline.sha, sha);
  if (comparison.action === 'hold') return comparison;
  input.source.comparison = {
    sha: baseline.sha,
    version: baseline.version,
    baselineFingerprint: comparison.baseline.fingerprint,
    candidateFingerprint: comparison.candidate.fingerprint,
  };
  const plan = planRelease(input);
  return plan.action === 'plan' ? { plan, input, run } : plan;
}

// Only a push to a protected release branch or to a stable release tag can reach
// the publishing jobs. Pull request runs (including forks) and everything else
// are listed to keep the run numbers contiguous, but carry no policy to review.
const releasePush = (row) =>
  row.event === 'push' &&
  (row.head_branch === 'main' ||
    row.head_branch === 'develop' ||
    stableTag.test(`refs/tags/${row.head_branch}`));

export function createActionsHistory({ transport, run, checkpoint, source, readCompletedPublish }) {
  const policySha = run?.sha ?? git(source, ['rev-parse', 'HEAD']).trim();
  const definitionSource = git(source, ['show', `${policySha}:${workflow}`]);
  const confirmed = checkpointPublications(checkpoint);
  if (
    !confirmed ||
    confirmed.some(
      ({ sha, fingerprint }) =>
        digest(git(source, ['rev-parse', `${sha}^{tree}`]).trim()) !== fingerprint,
    )
  )
    throw new Error('Invalid verified SDK checkpoint records');
  const withPublisher = /^ {2}continuous-publish:$/m.test(definitionSource);
  if (
    withPublisher
      ? !readCompletedPublish
      : confirmed.length > 0 || /\bid-token\b|npm\s+publish/.test(definitionSource)
  )
    throw new Error('Unrecognized SDK publishing policy');
  const refs = githubReleaseReader(transport);
  return {
    readRef: (ref) => refs.readRef(ref),
    async readHistory() {
      const definition = await transport.getJson(`${actionsApi}/workflows/ci.yml`);
      if (
        !positive(definition?.id) ||
        definition.path !== workflow ||
        definition.state !== 'active'
      )
        throw new Error('Approved SDK workflow could not be read');
      const created = new Date(checkpoint.createdAt).toISOString().replace('.000Z', 'Z');
      const listed = await readPages(
        transport,
        `${actionsApi}/workflows/${definition.id}/runs`,
        'workflow_runs',
        { filters: { created: `>=${created}` } },
      );
      const runs = [];
      let passedMainSha = null;
      for (const row of listed) {
        // GitHub's created filter has second granularity. The approved anchor
        // seals older run numbers that share that exact timestamp.
        if (
          row.run_number < checkpoint.number &&
          Date.parse(row.created_at) === checkpoint.createdAt
        )
          continue;
        const release = row.id === run?.runId || releasePush(row);
        if (
          row.path !== workflow ||
          row.workflow_id !== definition.id ||
          !canonical(row.repository) ||
          !validRevision(row.head_sha) ||
          !positive(row.run_number) ||
          (release &&
            (row.run_attempt !== 1 ||
              approvedPolicyDigest(source, row.head_sha) !== checkpoint.policyDigest))
        )
          throw new Error('SDK run history includes an unreviewed policy or attempt');
        if (!release) {
          runs.push({
            runId: row.id,
            number: row.run_number,
            attempt: row.run_attempt,
            createdAt: Date.parse(row.created_at),
            status: row.status,
            release: false,
            send: 'not-started',
          });
          continue;
        }
        if (
          row.event === 'push' &&
          row.head_branch === 'main' &&
          row.head_sha === run?.sha &&
          row.status === 'completed' &&
          row.conclusion === 'success' &&
          row.run_number < run.number
        )
          passedMainSha = row.head_sha;
        if (
          row.id === run?.runId &&
          (row.head_sha !== run.sha || row.event !== 'push' || !canonical(row.head_repository))
        )
          throw new Error('Current SDK run does not match its producer');
        const send =
          withPublisher && row.status === 'completed'
            ? await readCompletedPublish(
                row,
                confirmed.find((record) => record.runId === row.id),
              )
            : { send: 'not-started' };
        runs.push({
          runId: row.id,
          number: row.run_number,
          attempt: row.run_attempt,
          createdAt: Date.parse(row.created_at),
          status: row.status,
          checked: true,
          ...send,
          policyDigest: checkpoint.policyDigest,
          ...(row.id === run?.runId && { intent: intentOf(run) }),
        });
      }
      const tagsEndpoint = `https://api.github.com/repos/${repository}/git/matching-refs/tags/v`;
      const { data: entries, link } = await transport.getPage(tagsEndpoint);
      if (!Array.isArray(entries) || entries.length >= 1000 || link)
        throw new Error('Incomplete SDK tag inventory');
      const tags = Object.fromEntries(
        await Promise.all(
          entries
            .filter((entry) => stableTag.test(entry.ref))
            .map(async ({ ref }) => [ref, await refs.readRef(ref)]),
        ),
      );
      const ordered = runs.sort((a, b) => a.number - b.number);
      const anchor = ordered[0];
      const current = ordered.find((row) => row.runId === run?.runId);
      if (
        anchor?.runId !== checkpoint.runId ||
        anchor.number !== checkpoint.number ||
        anchor.createdAt !== checkpoint.createdAt ||
        anchor.status !== 'completed' ||
        (run && (!current || current.number !== run.number || current.status !== 'in_progress')) ||
        ordered.some(
          (row, index) =>
            row.number !== checkpoint.number + index ||
            !positive(row.createdAt) ||
            row.createdAt < checkpoint.createdAt ||
            !['completed', 'queued', 'in_progress', 'pending', 'requested', 'waiting'].includes(
              row.status,
            ),
        )
      )
        throw new Error('Incomplete or stale SDK workflow history');
      for (const row of ordered) {
        if (['pending', 'requested', 'waiting'].includes(row.status)) row.status = 'queued';
      }
      return {
        complete: true,
        retainedFrom: checkpoint.createdAt,
        tagsComplete: true,
        tags,
        newestNumber: ordered.at(-1).number,
        runs: ordered,
        passedMainSha,
      };
    },
  };
}

const intentOf = ({ kind, ref, sha }) => ({ kind, ref, sha });
export function finalizeContinuousPlan({
  prepared,
  checkpoint,
  readHistory,
  readRegistry,
  readRef,
  readHandoff,
}) {
  return rehearseHostedRelease({
    plan: prepared.plan,
    intent: intentOf(prepared.run),
    current: { ...prepared.run, cancelInProgress: false, group: serialGroup },
    checkpoint,
    readHistory,
    readRegistry,
    async readRef(ref) {
      const tip = await readRef(ref);
      if (prepared.run.kind === 'tag' && (await readRef('refs/heads/main')) !== prepared.run.sha)
        return null;
      return tip;
    },
    readHandoff,
  });
}
