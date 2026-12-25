const assert = require('node:assert/strict');
const path = require('node:path');
const checkBitstringFlatForm = require('./smoke/bitstring-flat.cjs');
const { checkPurposeEntries, checkVcOid4vp } = require('./smoke/purpose-entries.cjs');

const distPath = path.join(__dirname, '..', 'dist', 'index.cjs');
const sdk = require(distPath);
const { SDK_VERSION } = sdk;

const semverPattern = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

if (typeof SDK_VERSION !== 'string' || !semverPattern.test(SDK_VERSION)) {
  console.error(`cjs smoke failed: SDK_VERSION is not valid semver: ${String(SDK_VERSION)}`);
  process.exit(1);
}

// ビルド成果物に公開 API が載っていることを確認する。
const requiredExports = [
  'issueCredential',
  'issuePresentation',
  'verifyCredential',
  'verifyPresentation',
  'createSdJwt',
  'parseSdJwt',
  'verifySdJwt',
  'createDpopProof',
];
const missing = requiredExports.filter((name) => typeof sdk[name] !== 'function');
if (missing.length > 0) {
  console.error(`cjs smoke failed: missing public exports: ${missing.join(', ')}`);
  process.exit(1);
}

// `@experimental` はメインバレルに載せず、サブパス経由でのみ公開する。
// 相対パスではなくパッケージ名で require し、exports マップの `./experimental` が
// Node の CJS 解決で実際に引けることまで確かめる（自己参照解決）。
const experimental = require('@vericerts/vericerts-wallet-sdk/experimental');
const experimentalEudi = require('@vericerts/vericerts-wallet-sdk/experimental/eudi');
const experimentalOid4vci = require('@vericerts/vericerts-wallet-sdk/experimental/oid4vci');

for (const name of [
  'presentEAACredential',
  'presentPIDCredential',
  'receiveVerifiedEAA',
  'receiveVerifiedPID',
]) {
  if (experimental[name] !== experimentalEudi[name] || sdk[name] !== undefined) {
    throw new Error(`experimental/eudi wrapper mismatch or root leak: ${name}`);
  }
}
if (
  experimental.fetchIssuerMetadata !== experimentalOid4vci.fetchIssuerMetadata ||
  sdk.fetchIssuerMetadata !== undefined
) {
  throw new Error('experimental/oid4vci wrapper mismatch or root leak');
}

const requiredExperimentalExports = [
  'buildDerivedCredential',
  'checkTermsOfUse',
  'interpretEvidence',
  'validateTermsOfUseOnPresentation',
  'verifyCredentialChain',
  'verifyCredentialChainOnPresentation',
  'verifyEvidence',
  'ChainVerificationCache',
  'obtainWalletUnitAttestation',
];
const missingExperimental = requiredExperimentalExports.filter(
  (name) => typeof experimental[name] !== 'function',
);
if (missingExperimental.length > 0) {
  console.error(
    `cjs smoke failed: missing experimental exports: ${missingExperimental.join(', ')}`,
  );
  process.exit(1);
}

const leaked = requiredExperimentalExports.filter((name) => sdk[name] !== undefined);
if (leaked.length > 0) {
  console.error(
    `cjs smoke failed: experimental names leaked into the main barrel: ${leaked.join(', ')}`,
  );
  process.exit(1);
}

// 型だけの再エクスポートではなく実際に呼べること（Proxy ラップ越しでも動く）。
const cache = new experimental.ChainVerificationCache();
if (cache.get('missing', Date.now()) !== undefined) {
  console.error('cjs smoke failed: ChainVerificationCache returned a value for an unknown key');
  process.exit(1);
}

// CJS の内部実体がメインバレルと `./experimental` で 1 つに保たれていること。
// 2 バンドルに分けると内部モジュールが二重化し、`./experimental` が投げたエラーが
// メインバレルの `VericertsError` の `instanceof` に一致しなくなる。利用者の
// `catch (e) { if (e instanceof VericertsError) }` が無警告で壊れるため、ここで固定する。
let thrown;
try {
  experimental.parseWalletUnitAttestation('not-a-jwt');
} catch (error) {
  thrown = error;
}
if (thrown === undefined) {
  console.error('cjs smoke failed: parseWalletUnitAttestation did not reject an invalid JWT');
  process.exit(1);
}
if (!(thrown instanceof sdk.VericertsError)) {
  console.error(
    'cjs smoke failed: an error thrown from the experimental subpath is not an instanceof the ' +
      'main barrel VericertsError (the CJS build duplicated the internal modules)',
  );
  process.exit(1);
}
if (thrown.constructor !== sdk.VericertsError) {
  console.error('cjs smoke failed: VericertsError constructor identity differs across surfaces');
  process.exit(1);
}

// `./otel` サブパスの解決と公開シンボル。`@opentelemetry/*` は optional peer のため、
// 共有バンドル（メインの `require` が読む）にインライン展開されておらず、`./otel` 側は裸 `require`
// で peer を引くこと。
const otel = require('@vericerts/vericerts-wallet-sdk/otel');
const requiredOtelExports = ['createOtelLogger', 'createOtelMetrics', 'createOtelTracer'];
const missingOtel = requiredOtelExports.filter((name) => typeof otel[name] !== 'function');
if (missingOtel.length > 0) {
  console.error(`cjs smoke failed: missing otel exports: ${missingOtel.join(', ')}`);
  process.exit(1);
}

const readDist = (relativePath) =>
  require('node:fs').readFileSync(path.join(__dirname, '..', 'dist', relativePath), 'utf8');
// cbor-x の native addon は利用側の Node が解決する。Bun が cbor-extract の
// __dirname をインライン化すると開発マシンのパスが配布物に入る。
const bitstringPath = require.resolve('@vericerts/vericerts-wallet-sdk/bitstring-status-list');
const bitstring = require('@vericerts/vericerts-wallet-sdk/bitstring-status-list');
for (const [name, value] of Object.entries(bitstring)) assert.equal(value, sdk[name], name);
const statusListPath = require.resolve('@vericerts/vericerts-wallet-sdk/status-list');
const statusList = require('@vericerts/vericerts-wallet-sdk/status-list');
for (const [name, value] of Object.entries(statusList)) assert.equal(value, sdk[name], name);

const cjsOutputs = JSON.parse(
  require('node:fs').readFileSync(path.join(__dirname, '..', '.build-meta-cjs.json'), 'utf8'),
).outputs;
const HEAVY_CJS_PACKAGES = ['ethers', 'permissionless', 'viem'];
function heavyCjsPackages(target) {
  const source = readDist(target);
  // `index.cjs` と `exports/<name>.cjs` の picker は emit-cjs-pickers.mjs の生成物で metafile に載らない。
  // それ以外で metafile に無い出力は、bundle 済みの入力を確かめられないので失敗させる（fail-closed）。
  if (cjsOutputs[target] === undefined) {
    assert.match(source, /emit-cjs-pickers\.mjs/, `${target} is missing from .build-meta-cjs.json`);
  }
  const inputs = Object.entries(cjsOutputs[target]?.inputs ?? {})
    .filter(([, input]) => input.bytesInOutput > 0)
    .map(([file]) => `/${file}`);
  return HEAVY_CJS_PACKAGES.filter(
    (name) =>
      inputs.some((file) => file.includes(`/node_modules/${name}/`)) ||
      new RegExp(`(?:require|import)\\(\\s*["']${name}(?:/|["'])`).test(source),
  );
}
/** `entry` から require でたどれる全ファイルに bundle 済み・require 済みの重い依存を集める。 */
function reachableHeavyPackages(entry) {
  const visited = new Set();
  const heavy = new Set();
  (function visit(module) {
    if (visited.has(module.filename)) return;
    visited.add(module.filename);
    const target = path.relative(path.dirname(distPath), module.filename).split(path.sep).join('/');
    if (target.startsWith('../')) {
      const external = module.filename
        .split(path.sep)
        .join('/')
        .match(/\/node_modules\/(ethers|permissionless|viem)\//);
      if (external) heavy.add(external[1]);
    } else {
      for (const name of heavyCjsPackages(target)) heavy.add(name);
    }
    for (const child of module.children) visit(child);
  })(entry);
  return { files: visited.size, heavy: [...heavy].sort() };
}
// `./bitstring-status-list` は専用の CJS 出力で、重い依存に到達しない。
const bitstringDeps = reachableHeavyPackages(require.cache[bitstringPath]);
assert.deepEqual(
  bitstringDeps.heavy,
  [],
  'smoke failed: CJS ./bitstring-status-list reaches ethers / viem / permissionless',
);
// `./status-list` も専用の CJS 出力で、重い依存に到達しない。
const statusListDeps = reachableHeavyPackages(require.cache[statusListPath]);
assert.deepEqual(
  statusListDeps.heavy,
  [],
  'smoke failed: CJS ./status-list reaches ethers / viem / permissionless',
);
console.log(
  `cjs smoke: ./status-list reaches ${statusListDeps.files} file(s) with no ethers / viem / permissionless`,
);
// 対照: 検査が機能していること。メインの entry は同じ検査で 3 つとも検出する。
const mainDeps = reachableHeavyPackages(require.cache[distPath]);
assert.deepEqual(
  mainDeps.heavy,
  HEAVY_CJS_PACKAGES,
  'smoke failed: the dependency check did not find ethers / viem / permissionless in the main entry (check is not working)',
);
console.log(
  `cjs smoke: ./bitstring-status-list reaches ${bitstringDeps.files} file(s) with no ethers / viem / permissionless (main entry: ${mainDeps.files} files, heavy=${mainDeps.heavy.join(',')})`,
);
assert.deepEqual(heavyCjsPackages('_shared.cjs'), HEAVY_CJS_PACKAGES);
const sharedBundle = readDist('_shared.cjs');
assert.match(sharedBundle, /require\(["']cbor-x["']\)/);
assert.ok(!sharedBundle.includes(path.resolve(__dirname, '..')), 'CJS bundle contains build path');
const backup = {
  version: sdk.WALLET_BACKUP_VERSION,
  encryption: {},
  credentials: [],
  personas: [],
  dids: [],
  settings: {},
  integrity: {},
};
const restored = sdk.deserializeBackupFromCbor(sdk.serializeBackupToCbor(backup));
assert.deepEqual(JSON.parse(JSON.stringify(restored)), backup);

if (sharedBundle.includes('node_modules/@opentelemetry')) {
  console.error('cjs smoke failed: @opentelemetry was inlined into dist/_shared.cjs');
  process.exit(1);
}
const otelBundle = readDist('exports/otel.cjs');
if (
  otelBundle.includes('node_modules/@opentelemetry') ||
  !/require\(["']@opentelemetry\/api["']\)/.test(otelBundle)
) {
  console.error(
    'cjs smoke failed: dist/exports/otel.cjs must require @opentelemetry/api as a peer',
  );
  process.exit(1);
}

// サブパス専用の ./aa。公開値が引けて、メインバレルへ流れていないこと。
const aaEntry = require('@vericerts/vericerts-wallet-sdk/aa');
assert.equal(typeof aaEntry.signUserOpWithPasskey, 'function');
assert.equal(aaEntry.ENTRY_POINT_V07_ADDRESS, '0x0000000071727De22E5E9d8BAf0edAc6f37da032');
for (const name of ['ENTRY_POINT_V07_ADDRESS', 'signUserOpWithPasskey']) {
  assert.equal(sdk[name], undefined, `./aa ${name} leaked into the main barrel`);
}
// ./aa は専用の CJS 出力（`dist/exports/aa.cjs`）で、`_shared.cjs` を経由せず ethers / viem / permissionless に
// 到達しない。ESM の ./aa と同じ検査をかける（メイン entry が 3 つとも検出される対照は上で済み）。
const aaDeps = reachableHeavyPackages(
  require.cache[require.resolve('@vericerts/vericerts-wallet-sdk/aa')],
);
assert.deepEqual(aaDeps.heavy, [], 'smoke failed: CJS ./aa reaches ethers / viem / permissionless');
// 専用出力でも VericertsError はメインと同じクラスで、`instanceof` が成立する。
assert.throws(
  () => aaEntry.signUserOpWithPasskey({}, { clientDataJSON: new Uint8Array(0) }, ''),
  (error) => error instanceof sdk.VericertsError,
);
console.log(
  `cjs smoke: ./aa reaches ${aaDeps.files} file(s) with no ethers / viem / permissionless`,
);

// サブパス専用の ./anchor。公開値が引けて、メインバレルへ流れていないこと。実際に接続を作り、
// アンカー宛てでないログイン要求を拒否する（CJS の共有バンドル越しでも `VericertsError` が同一クラス）。
const anchorEntry = require('@vericerts/vericerts-wallet-sdk/anchor');
assert.deepEqual(Object.keys(anchorEntry), ['createAnchorConnection']);
assert.equal(
  sdk.createAnchorConnection,
  undefined,
  './anchor createAnchorConnection leaked into the main barrel',
);
const anchorConnection = anchorEntry.createAnchorConnection({
  anchorDid: 'did:web:anchor.example.com',
  anchorOrigin: 'https://anchor.example.com',
});
assert.equal(typeof anchorConnection.receiveOperatorCredential, 'function');
assert.throws(
  () =>
    anchorConnection.assertAnchorLoginRequest({
      response_type: 'vp_token id_token',
      scope: 'openid',
      client_id: 'https://other.example.com/login',
      redirect_uri: 'https://other.example.com/login',
      nonce: 'n',
    }),
  (error) =>
    error instanceof sdk.VericertsError &&
    error.code === sdk.ErrorCodes.SIOPV2_REQUEST_PARSE_FAILED,
);

// exports マップの全 target が dist に実在し、npm pack の実配布にも含まれること。
function checkExportTargets() {
  const pkgJson = require('../package.json');
  const targets = [];
  const collect = (value) => {
    if (typeof value === 'string') targets.push(value.replace(/^\.\//, ''));
    else for (const nested of Object.values(value)) collect(nested);
  };
  collect(pkgJson.exports);
  const packed = JSON.parse(
    require('node:child_process').execFileSync(
      'npm',
      ['pack', '--dry-run', '--json', '--ignore-scripts'],
      { cwd: path.join(__dirname, '..'), encoding: 'utf8' },
    ),
  )[0].files.map((file) => file.path);
  const absent = targets.filter((target) => !packed.includes(target));
  assert.deepEqual(
    absent,
    [],
    `cjs smoke failed: exports targets missing from the tarball: ${absent}`,
  );
  return targets.length;
}

checkPurposeEntries(sdk)
  .then(async (purposeEntryCount) => {
    await require('./smoke-asset-warning.cjs')(sdk, 'cjs');
    await checkBitstringFlatForm(
      sdk,
      require('@vericerts/vericerts-wallet-sdk/bitstring-status-list'),
    );
    checkVcOid4vp(sdk);
    const exportTargets = checkExportTargets();
    console.log(
      `cjs smoke ok: SDK_VERSION=${SDK_VERSION}, public exports=${requiredExports.length}, experimental subpath exports=${requiredExperimentalExports.length}, shared VericertsError identity ok, purpose entries=${purposeEntryCount}, export targets=${exportTargets}`,
    );
  })
  .catch((error) => {
    console.error(error);
    process.exit(1);
  });
