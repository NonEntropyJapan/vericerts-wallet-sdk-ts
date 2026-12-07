const assert = require('node:assert/strict');

// 失効リスト VC の発行（VCDM 2.0 の flat 形 `vc+jwt`）→ 検証を、配布物の公開 API（メインバレルと
// `./bitstring-status-list`）で確かめる。ESM（smoke-node.mjs）と CJS（smoke-node.cjs）の両方から呼ぶ。
module.exports = async function checkBitstringFlatForm(sdk, entry) {
  const key = new Uint8Array(32).fill(9);
  const signer = sdk.createPrivateKeySigner(key, 'ES256');
  const pub = sdk.getP256PublicKey(key, false);
  const jwk = {
    kty: 'EC',
    crv: 'P-256',
    x: Buffer.from(pub.subarray(1, 33)).toString('base64url'),
    y: Buffer.from(pub.subarray(33, 65)).toString('base64url'),
  };
  const url = 'https://issuer.example/status/1';
  const list = entry.BitstringStatusList.create('revocation', 1, 131_072);
  list.set(5, 1);
  const year = 365 * 86_400;
  const jwt = await entry.signBitstringStatusListCredential(list, signer, {
    id: url,
    issuer: 'did:web:issuer.example',
    ttlSeconds: year,
    statusListTtlMs: 300_000,
  });

  const verified = sdk.verifyCredential(jwt, { key: { publicKeyJwk: jwk } });
  assert.equal(verified.header.typ, 'vc+jwt');
  assert.equal(verified.payload.vc, undefined);
  assert.equal(verified.payload.credentialSubject.ttl, 300_000);
  assert.equal(verified.payload.exp - verified.payload.nbf, year);

  const decoded = await entry.verifyBitstringStatusListCredential(jwt, url, {
    key: { publicKeyJwk: jwk },
  });
  assert.equal(decoded.get(5), 1);
  assert.equal(decoded.get(6), 0);
};
