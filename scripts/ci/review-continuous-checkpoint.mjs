import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { git } from '../lib/repo-files.mjs';
import { githubArtifactTransport } from '../sdk-ci-artifact.mjs';
import { readCompletedContinuousPublish } from './continuous-artifact.mjs';
import {
  canonical,
  createActionsHistory,
  createRegistryReader,
  registryHttpRead,
  repository,
  requireCheckpoint,
} from './continuous-release.mjs';
import { prepareHostedReleaseCheckpoint } from './hosted-release-rehearsal.mjs';

if (process.argv.length !== 3) throw new Error('Expected a reviewed SDK checkpoint JSON file');
const source = fileURLToPath(new URL('../../', import.meta.url));
const checkpoint = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const transport = githubArtifactTransport(process.env.GH_TOKEN);
const api = `https://api.github.com/repos/${repository}`;
const head = git(source, ['rev-parse', 'HEAD']).trim();
requireCheckpoint(checkpoint, source);

async function requireSameMain() {
  const repo = await transport.getJson(api);
  const branch = await transport.getJson(`${api}/branches/main`);
  if (
    !canonical(repo) ||
    repo.default_branch !== 'main' ||
    branch.protected !== true ||
    branch.commit?.sha !== head
  )
    throw new Error('SDK checkpoint review requires the current protected main');
}
await requireSameMain();
const { readHistory } = createActionsHistory({
  transport,
  checkpoint,
  source,
  readCompletedPublish: (row, retained) =>
    readCompletedContinuousPublish({ row, transport, source, retained }),
});
const result = await prepareHostedReleaseCheckpoint({
  checkpoint,
  readHistory,
  readRegistry: createRegistryReader(registryHttpRead),
});
await requireSameMain();
console.log(JSON.stringify(result, null, 2));
if (result.action === 'manual-review') process.exitCode = 1;
