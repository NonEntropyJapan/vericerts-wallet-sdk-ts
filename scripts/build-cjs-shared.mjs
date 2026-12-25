// Keep one CommonJS instance for each module shared with the light status-list entry.
// `./aa` is also its own light bundle: it reaches only errors and @noble, never ethers / viem / permissionless.

import { writeFileSync } from 'node:fs';
import { basename, dirname, posix, relative, resolve } from 'node:path';

const sharedModules = new Map([
  [resolve('src/internal/errors.js'), 'dist/_errors.cjs'],
  [
    resolve('src/internal/issuer/bitstring-status-list/index.js'),
    'dist/exports/bitstring-status-list.cjs',
  ],
  [resolve('src/exports/aa.js'), 'dist/exports/aa.cjs'],
  [resolve('src/exports/status-list.js'), 'dist/exports/status-list.cjs'],
]);
const metadata = { inputs: {}, outputs: {} };

async function bundle(entry, output) {
  const result = await Bun.build({
    entrypoints: [entry],
    target: 'node',
    format: 'cjs',
    outdir: dirname(output),
    naming: basename(output),
    external: ['cbor-x'],
    metafile: true,
    plugins: [
      {
        name: 'shared-status-list-modules',
        setup(build) {
          build.onResolve(
            {
              filter:
                /(?:^|\/)(?:errors|bitstring-status-list\/index|exports\/aa|status-list)\.js$/,
            },
            (args) => {
              const target = sharedModules.get(resolve(dirname(args.importer), args.path));
              if (!target || target === output) return;
              const path = relative(dirname(output), target).replaceAll('\\', '/');
              return { path: path.startsWith('.') ? path : `./${path}`, external: true };
            },
          );
        },
      },
    ],
  });
  if (!result.success) throw new AggregateError(result.logs, `CommonJS build failed for ${entry}`);
  Object.assign(metadata.inputs, result.metafile.inputs);
  for (const [file, details] of Object.entries(result.metafile.outputs)) {
    const key = posix.join(posix.relative('dist', posix.dirname(output)), file);
    metadata.outputs[key] = details;
  }
}

await bundle('src/internal/errors.ts', 'dist/_errors.cjs');
await bundle('src/exports/bitstring-status-list.ts', 'dist/exports/bitstring-status-list.cjs');
await bundle('src/exports/aa.ts', 'dist/exports/aa.cjs');
await bundle('src/exports/status-list.ts', 'dist/exports/status-list.cjs');
await bundle('src/cjs-entry.ts', 'dist/_shared.cjs');
writeFileSync('.build-meta-cjs.json', JSON.stringify(metadata));
