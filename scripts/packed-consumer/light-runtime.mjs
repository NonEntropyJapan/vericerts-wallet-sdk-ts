import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const cjs = process.argv[2] === 'cjs';
const credentialModule = cjs
  ? require('@vericerts/vericerts-wallet-sdk/credential')
  : await import('@vericerts/vericerts-wallet-sdk/credential');
const statusListModule = cjs
  ? require('@vericerts/vericerts-wallet-sdk/bitstring-status-list')
  : await import('@vericerts/vericerts-wallet-sdk/bitstring-status-list');
const { decodeCompactJws, verifyWithJwk } = credentialModule;
const { BitstringStatusList, checkBitstringStatus, createBitstringStatusListEntry } =
  statusListModule;

const segment = (value) => Buffer.from(value).toString('base64url');
const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const jwk = publicKey.export({ format: 'jwk' });
const signingInput = `${segment(JSON.stringify({ alg: 'ES256', typ: 'JWT' }))}.${segment(
  JSON.stringify({ iss: 'did:example:issuer' }),
)}`;
const signature = sign('sha256', Buffer.from(signingInput), {
  key: privateKey,
  dsaEncoding: 'ieee-p1363',
});
const decode = (input, raw) => decodeCompactJws(`${input}.${segment(raw)}`);
assert.equal(verifyWithJwk('ES256', decode(signingInput, signature), jwk), true);
const flipped = Buffer.from(signature);
flipped[flipped.length - 1] ^= 1;
assert.equal(verifyWithJwk('ES256', decode(signingInput, flipped), jwk), false);
const forged = `${segment(JSON.stringify({ alg: 'ES256', typ: 'JWT' }))}.${segment(
  JSON.stringify({ iss: 'did:example:attacker' }),
)}`;
assert.equal(verifyWithJwk('ES256', decode(forged, signature), jwk), false);

const list = BitstringStatusList.create('revocation', 1, 131072);
list.set(7, 1);
const decoded = await BitstringStatusList.decode(await list.encode(), 'revocation');
const statusListCredential = 'https://status.example/lists/1';
const revoked = checkBitstringStatus(
  createBitstringStatusListEntry(decoded, 7, statusListCredential),
  decoded,
);
const active = checkBitstringStatus(
  createBitstringStatusListEntry(decoded, 8, statusListCredential),
  decoded,
);
assert.deepEqual([revoked.valid, revoked.value], [false, 1]);
assert.deepEqual([active.valid, active.value], [true, 0]);
console.log(
  `light consumer: ${cjs ? 'CJS' : 'ESM'} verifyWithJwk true/false/false; BitstringStatusList create/encode/decode/checkBitstringStatus passed`,
);

// README の一覧を実行で裏づける。CJS は ethers を bundle しているので、`./otel`（OpenTelemetry peer が要る）
// 以外のすべての entry が ethers なしで読める。ESM は、ethers を import する entry だけが
// `Cannot find package 'ethers'` で失敗し、それ以外はすべて読める。一覧の過不足はどちらの向きでも落ちる。
const pkg = require('@vericerts/vericerts-wallet-sdk/package.json');
const needsEthers = JSON.parse(process.argv[3] ?? '[]');
const isEthersFailure = (error) => /Cannot find package 'ethers'/.test(String(error?.message));
const loaded = [];
const entries = Object.keys(pkg.exports).filter(
  (name) => name !== './package.json' && name !== './otel',
);
for (const name of entries) {
  let attempt;
  if (name === '.') {
    attempt = cjs
      ? async () => require('@vericerts/vericerts-wallet-sdk')
      : () => import('@vericerts/vericerts-wallet-sdk');
  } else {
    const subpath = name.slice(2);
    attempt = cjs
      ? async () => require(`@vericerts/vericerts-wallet-sdk/${subpath}`)
      : () => import(`@vericerts/vericerts-wallet-sdk/${subpath}`);
  }
  if (!cjs && needsEthers.includes(name)) {
    await assert.rejects(
      attempt,
      isEthersFailure,
      `ESM ${name} must name ethers when it is absent`,
    );
  } else {
    assert.ok(Object.keys(await attempt()).length > 0, `${name} loads without ethers`);
    loaded.push(name);
  }
}
for (const name of needsEthers) assert.ok(entries.includes(name), `${name} is not an entry`);
console.log(
  `light consumer: ${cjs ? 'CJS' : 'ESM'} ${loaded.length}/${entries.length} entries load without ethers${cjs ? '' : `; ${needsEthers.join(', ')} need it`}`,
);
