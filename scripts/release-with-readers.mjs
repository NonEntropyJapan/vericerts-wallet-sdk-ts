import { releasePackage } from './release-executor.mjs';
import { latestRecordedRelease } from './release-local-ledger.mjs';
import { packageName } from './release-plan.mjs';

const repository = 'NonEntropyJapan/vericerts-wallet-sdk-ts';

// Entrypoint for one selected event. readSource supplies trusted package
// inventory/fingerprint, intent and tag ancestry proof for the read-only refs.
// A caller must pass its publication port explicitly; no writer is bundled.
export function runReleaseWithReaders({
  github,
  npm,
  ledger,
  request,
  readSource,
  baseline,
  publishTarball,
}) {
  const { kind, ref } = request;
  if (
    !['main', 'develop', 'tag'].includes(kind) ||
    (kind === 'tag' ? !/^refs\/tags\/v\d+\.\d+\.\d+$/.test(ref) : ref !== `refs/heads/${kind}`)
  ) {
    throw new Error('Invalid SDK release event');
  }
  return releasePackage({
    readVerifiedArtifact: github.readVerifiedArtifact,
    readRegistry: npm.readRegistry,
    publishTarball,
    withPackageLock: (name, callback) =>
      ledger(name, (lease) =>
        callback({
          ...lease,
          async readSnapshot() {
            const main = await github.readRef('refs/heads/main');
            const sha = ref === 'refs/heads/main' ? main : await github.readRef(ref);
            const heads = { main, develop: kind === 'develop' ? sha : null };
            const metadata = await npm.readRegistry(packageName, baseline.version);
            const { reservations, releases } = lease.readLedger();
            const latest = latestRecordedRelease(releases, baseline);
            const { source, manualIntent, orderProof, passedCiSha } = await readSource({
              ref,
              sha,
              heads,
              latest,
            });
            if (source?.sha !== sha) throw new Error('Unverified SDK source snapshot');
            const event =
              kind === 'tag'
                ? {
                    kind,
                    tag: ref.slice('refs/tags/'.length),
                    targetSha: sha,
                    verifiedMainSha: sha,
                    passedCiSha,
                    orderProof,
                  }
                : { kind };
            return {
              origin: repository,
              ref,
              input: {
                event,
                source,
                state: {
                  name: packageName,
                  heads,
                  verifiedBaseline: baseline,
                  latest: latest.version,
                  latestSha: latest.sha,
                  latestFingerprint: latest.fingerprint,
                  distTags: metadata.distTags,
                  versions: metadata.versions,
                  next:
                    releases.find(
                      (record) =>
                        record.channel === 'next' && record.version === metadata.distTags.next,
                    ) ?? null,
                  reservations,
                  releases,
                  manualIntent,
                },
              },
            };
          },
        }),
      ),
  });
}
