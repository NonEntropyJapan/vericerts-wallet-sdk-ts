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
