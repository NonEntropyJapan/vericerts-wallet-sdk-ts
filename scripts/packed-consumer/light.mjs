import assert from 'node:assert/strict';
import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkBundleBoundary } from './bundle-boundary.mjs';
import { installArgs, run } from './process.mjs';
import { strictTypeModes } from './types.mjs';

// Measured 27 MB on 2026-12-07 (167 MB when every dependency was installed).
export const LIGHT_INSTALL_LIMIT_BYTES = 35 * 1024 * 1024;
const ABSENT = [/^ethers$/, /^viem$/, /^permissionless$/, /^ox$/, /^@zxcvbn-ts\//, /^@scure\//];
const subpaths = ['credential', 'bitstring-status-list', 'status-list'];
/** ESM で ethers を import する entry。README の一覧と同じで、light-runtime.mjs が過不足を検査する。 */
export const ESM_ENTRIES_NEEDING_ETHERS = ['.', './identity', './asset'];

/** node_modules 配下（入れ子を含む）の全パッケージ名。 */
function installedNames(modules, names = []) {
  if (!existsSync(modules)) return names;
  for (const entry of readdirSync(modules, { withFileTypes: true })) {
    if (!entry.isDirectory() || entry.name.startsWith('.')) continue;
    const dir = join(modules, entry.name);
    if (entry.name.startsWith('@')) {
      for (const scoped of readdirSync(dir, { withFileTypes: true })) {
        if (!scoped.isDirectory()) continue;
        names.push(`${entry.name}/${scoped.name}`);
        installedNames(join(dir, scoped.name, 'node_modules'), names);
      }
    } else {
      names.push(entry.name);
      installedNames(join(dir, 'node_modules'), names);
    }
  }
  return names;
}

/** `du` と同じ、ディスク上のブロック単位のサイズ（取得できない環境ではファイルサイズ）。 */
function directoryBytes(dir) {
  let bytes = 0;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) bytes += directoryBytes(path);
    else {
      const stat = lstatSync(path);
      bytes += stat.blocks === undefined ? stat.size : stat.blocks * 512;
    }
  }
  return bytes;
}

function checkLightTypes(pkg, consumer, execute) {
  const namespaces = subpaths
    .map((name, i) => `import * as e${i} from '${pkg.name}/${name}';\nvoid e${i};`)
    .join('\n');
  const fixture = `${namespaces}
import { decodeCompactJws, verifyWithJwk, type DecodedJws } from '${pkg.name}/credential';
import { BitstringStatusList, checkBitstringStatus } from '${pkg.name}/bitstring-status-list';
import { createStatusListResolver, type StatusListResolver } from '${pkg.name}/status-list';
const decoded: DecodedJws = decodeCompactJws('a.b.c');
const valid: boolean = verifyWithJwk('ES256', decoded, { kty: 'EC', crv: 'P-256', x: '', y: '' });
const list: BitstringStatusList = BitstringStatusList.create('revocation', 1, 131072);
const status: { valid: boolean } = checkBitstringStatus({}, list);
const resolver: StatusListResolver = createStatusListResolver({
  fetchToken: async () => '',
  purpose: 'revocation',
  issuerPublicKey: { kty: 'EC', crv: 'P-256', x: '', y: '' },
});
void [valid, status, resolver];
`;
  for (const extension of ['mts', 'cts'])
    writeFileSync(join(consumer, `light.${extension}`), fixture);
  for (const [extension, module, moduleResolution] of strictTypeModes) {
    writeFileSync(
      join(consumer, 'tsconfig.json'),
      JSON.stringify({
        compilerOptions: {
          target: 'ES2022',
          lib: ['ES2022', 'DOM', 'DOM.Iterable'],
          strict: true,
          skipLibCheck: false,
          types: [],
          noEmit: true,
          module,
          moduleResolution,
        },
        files: [`light.${extension}`],
      }),
    );
    execute(process.execPath, [
      fileURLToPath(new URL('./typescript-check.mjs', import.meta.url)),
      join(consumer, 'tsconfig.json'),
    ]);
  }
  return strictTypeModes.length;
}

/**
 * optional peer（ethers）を入れない軽い consumer。`./credential`・`./bitstring-status-list`・`./status-list` だけが、
 * 重い依存なしで入って動くことを実 tarball で確かめる。最後に、ethers が無いときの ESM `./identity` の
 * 失敗（ethers を名指しする）と、ethers を入れたときの成功を対照として確かめる。
 */
export function checkLight(root, tarball, pkg, typescript) {
  const consumer = join(root, 'light');
  mkdirSync(consumer);
  writeFileSync(join(consumer, 'package.json'), '{"private":true,"type":"module"}\n');
  run('npm', [...installArgs, tarball], consumer);
  const modules = join(consumer, 'node_modules');
  const names = installedNames(modules);
  const present = names.filter((name) => ABSENT.some((pattern) => pattern.test(name)));
  assert.deepEqual(present, [], 'The light consumer installed heavy dependencies');
  const bytes = directoryBytes(modules);
  assert.ok(
    bytes <= LIGHT_INSTALL_LIMIT_BYTES,
    `The light consumer's node_modules is ${bytes} bytes (limit ${LIGHT_INSTALL_LIMIT_BYTES})`,
  );
  const bundles = checkBundleBoundary(join(modules, pkg.name), pkg);
  copyFileSync(
    new URL('./light-runtime.mjs', import.meta.url),
    join(consumer, 'light-runtime.mjs'),
  );
  const execute = (command, args) => run(command, args, consumer);
  for (const format of ['esm', 'cjs']) {
    console.log(
      execute(process.execPath, [
        'light-runtime.mjs',
        format,
        JSON.stringify(ESM_ENTRIES_NEEDING_ETHERS),
      ]).trim(),
    );
  }
  run('npm', [...installArgs, `typescript@${typescript}`], consumer);
  const typeModes = checkLightTypes(pkg, consumer, execute);
  const importIdentity = ['--input-type=module', '-e', `await import('${pkg.name}/identity')`];
  assert.throws(
    () => execute(process.execPath, importIdentity),
    /Cannot find package 'ethers'/,
    'ESM ./identity must fail naming ethers when ethers is absent',
  );
  run('npm', [...installArgs, `ethers@${pkg.peerDependencies.ethers}`], consumer);
  for (const name of ESM_ENTRIES_NEEDING_ETHERS) {
    const specifier = name === '.' ? pkg.name : `${pkg.name}/${name.slice(2)}`;
    execute(process.execPath, ['--input-type=module', '-e', `await import('${specifier}')`]);
  }
  console.log(
    `packed light consumer: node_modules ${(bytes / 1024 / 1024).toFixed(1)} MiB / ${names.length} packages, ${bundles.join(', ')} free of ethers / viem / permissionless, ${subpaths.length} subpaths x ${typeModes} strict type modes; ESM ${ESM_ENTRIES_NEEDING_ETHERS.join(', ')} need ethers`,
  );
  return {
    status: 'passed',
    installedBytes: bytes,
    installedPackages: names.length,
    bundleBoundary: bundles,
    strictTypeModes: typeModes,
    esmEntriesNeedingEthers: ESM_ENTRIES_NEEDING_ETHERS,
  };
}
