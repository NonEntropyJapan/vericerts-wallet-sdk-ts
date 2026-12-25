import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { createRequire } from 'node:module';
import { deflateSync } from 'node:zlib';

const require = createRequire(import.meta.url);
const cjs = process.argv[2] === 'cjs';
const credentialModule = cjs
  ? require('@vericerts/vericerts-wallet-sdk/credential')
  : await import('@vericerts/vericerts-wallet-sdk/credential');
const statusListModule = cjs
  ? require('@vericerts/vericerts-wallet-sdk/bitstring-status-list')
  : await import('@vericerts/vericerts-wallet-sdk/bitstring-status-list');
const tokenStatusListModule = cjs
  ? require('@vericerts/vericerts-wallet-sdk/status-list')
  : await import('@vericerts/vericerts-wallet-sdk/status-list');
const aaModule = cjs
  ? require('@vericerts/vericerts-wallet-sdk/aa')
  : await import('@vericerts/vericerts-wallet-sdk/aa');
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

// ./status-list: 署名した Status List Token を解決し、idx 7 は失効、idx 0 は有効になること。
const tokenUri = 'https://status.example/token/1';
const tokenInput = `${segment(JSON.stringify({ alg: 'ES256', typ: 'statuslist+jwt' }))}.${segment(
  JSON.stringify({
    iss: 'did:example:issuer',
    sub: tokenUri,
    iat: Math.floor(Date.now() / 1000),
    status_list: { bits: 1, lst: segment(deflateSync(Uint8Array.of(0x80, 0))) },
  }),
)}`;
const statusToken = `${tokenInput}.${segment(
  sign('sha256', Buffer.from(tokenInput), { key: privateKey, dsaEncoding: 'ieee-p1363' }),
)}`;
const resolver = tokenStatusListModule.createStatusListResolver({
  fetchToken: async () => statusToken,
  purpose: 'revocation',
  issuerPublicKey: jwk,
});
for (const [idx, state] of [
  [7, 'revoked'],
  [0, 'valid'],
]) {
  const result = await resolver.resolve({ status_list: { idx, uri: tokenUri } });
  assert.equal(tokenStatusListModule.evaluateStatusEntry(result), state);
}
console.log(`light consumer: ${cjs ? 'CJS' : 'ESM'} ./status-list resolves revoked / valid`);

// ./aa（ESM・CJS とも ethers なしで読める専用出力）が実際に動く: 正しい WebAuthn assertion の DER 署名から
// UserOperation の署名を組み立て、検証者アドレスの封筒に入ること。不正入力は VericertsError で拒否する。
const validator = '0x0000000071727De22E5E9d8BAf0edAc6f37da032';
const clientDataJSON = new TextEncoder().encode(
  '{"type":"webauthn.get","challenge":"AAAA","origin":"https://example.org"}',
);
const authenticatorData = new Uint8Array(37).fill(1);
const assertion = {
  authenticatorData,
  clientDataJSON,
  signature: new Uint8Array(sign('sha256', Buffer.from(clientDataJSON), privateKey)),
};
const userOp = { sender: '0x0000000000000000000000000000000000000001', nonce: '0x0' };
const signed = aaModule.signUserOpWithPasskey(userOp, assertion, validator);
assert.equal(signed.sender, userOp.sender);
assert.match(signed.signature, /^0x[0-9a-f]+$/);
assert.equal(signed.signature.slice(2, 66), validator.slice(2).toLowerCase().padStart(64, '0'));
assert.throws(
  () =>
    aaModule.signUserOpWithPasskey(
      userOp,
      { ...assertion, clientDataJSON: new Uint8Array(0) },
      validator,
    ),
  (error) => error?.name === 'VericertsError' || error?.constructor?.name === 'VericertsError',
);
console.log(
  `light consumer: ${cjs ? 'CJS' : 'ESM'} ./aa signUserOpWithPasskey builds the validator envelope and rejects a bad assertion`,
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
