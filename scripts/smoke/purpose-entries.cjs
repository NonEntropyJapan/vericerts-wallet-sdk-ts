const assert = require('node:assert/strict');

// 用途別 entry。パッケージ名で require し、exports マップが CJS 解決で引けることと、
// メインと内部実体を共有していること（クラスの同一性）を確かめる。
// 各 entry の代表シンボル。メインバレルの同名値と同一参照であること。
const PURPOSE_ENTRY_SYMBOLS = {
  // サブパス専用。メインと共有する値が無いため、公開値は下の個別検査で確かめる。
  aa: [],
  anchor: [],
  'bitstring-status-list': ['BitstringStatusList', 'checkBitstringStatus'],
  asset: ['buildTransferTx', 'signAndSendTransaction'],
  common: ['VericertsError', 'createNonceStore'],
  credential: ['issueCredential', 'requireStandardSigner', 'verifyCredential'],
  eudi: ['presentPseudonym', 'extractTransactionData'],
  gdpr: ['DashboardLog', 'discoverDpoContact'],
  identity: [
    'buildDidCoreDocument',
    'buildDidWebDocument',
    'createDidKey',
    'createDidResolver',
    'createExternalKeySigner',
    'importPersonaFromDid',
    'inlineExternalMethods',
    'personaKid',
    'resolveDelegatedSigner',
    'resolvePersonaSigner',
    'samePublicKeyJwk',
    'serializeDidDocument',
    'signMessageJws',
    'verifyDelegatedKey',
    'verifyDelegatedKeyAgreement',
    'verifyDelegationControl',
    'verifyHeldKeyAgainstDid',
    'verifyMessageJws',
  ],
  keymanager: ['KeyManager', 'signP256'],
  oid4vci: ['parseCredentialOffer', 'requestCredential', 'PRE_AUTHORIZED_CODE_GRANT'],
  oid4vp: ['evaluateDcql', 'parsePresentationRequest', 'FORMAT_SD_JWT_VC'],
  persona: ['PersonaManager', 'personaKeyPath'],
  'status-list': [
    'createStatusListCache',
    'createStatusListResolver',
    'evaluateStatusEntry',
    'verifyStatusListToken',
  ],
  trust: ['evaluateTrust', 'entityConfigurationUrl'],
};
const PURPOSE_ENTRIES = Object.keys(PURPOSE_ENTRY_SYMBOLS);
// 不正入力で `VericertsError` を投げる呼び出し（同期・非同期どちらも）。
const PURPOSE_ENTRY_FAILURES = {
  aa: (m) => m.signUserOpWithPasskey({}, { clientDataJSON: new Uint8Array(0) }, ''),
  'bitstring-status-list': (m) =>
    m.checkBitstringStatus('x', m.BitstringStatusList.create('revocation', 1, 131_072)),
  anchor: (m) => m.createAnchorConnection({ anchorDid: 'x', anchorOrigin: 'x' }),
  asset: (m) => m.buildTransferTx({}),
  // 不正な nonce で nonce 処理が実際に投げる `VericertsError`（NONCE_MALFORMED）を確かめる。
  common: (m) =>
    m.createNonceStore({ backend: 'memory' }).put('x', { flow: 'dpop', jkt: 'x' }, 1000),
  credential: (m) => m.parseSdJwt('not-an-sd-jwt'),
  eudi: (m) => m.extractTransactionData('x'),
  gdpr: (m) => m.discoverDpoContact(),
  identity: (m) => m.parseDidEthr('not-a-did'),
  keymanager: (m) => m.p1363ToDer(new Uint8Array(3)),
  oid4vci: (m) => m.parseCredentialOffer('x'),
  oid4vp: (m) => m.parsePresentationRequest('x'),
  persona: (m) => m.personaKeyPath(-1, 'x'),
  'status-list': (m) => m.verifyStatusListToken('x', 'x', {}),
  trust: (m) => m.entityConfigurationUrl('x'),
};

async function checkPurposeEntries(sdk) {
  for (const name of PURPOSE_ENTRIES) {
    const entry = require(`@vericerts/vericerts-wallet-sdk/${name}`);
    for (const symbol of PURPOSE_ENTRY_SYMBOLS[name]) {
      assert.ok(
        entry[symbol] !== undefined && entry[symbol] === sdk[symbol],
        `cjs smoke failed: ./${name} ${symbol} is missing or not shared with the main barrel`,
      );
    }
    let entryError;
    try {
      await PURPOSE_ENTRY_FAILURES[name](entry);
    } catch (error) {
      entryError = error;
    }
    assert.ok(
      entryError instanceof sdk.VericertsError,
      `cjs smoke failed: an error thrown from ./${name} is not an instanceof the main barrel VericertsError`,
    );
    assert.equal(entryError.constructor, sdk.VericertsError);
  }
  return PURPOSE_ENTRIES.length;
}

// 配布 CJS の追加公開値と共有 DCQL 予算を確認する。
function checkVcOid4vp(sdk) {
  const credentialEntry = require('@vericerts/vericerts-wallet-sdk/credential');
  const oid4vpEntry = require('@vericerts/vericerts-wallet-sdk/oid4vp');
  for (const name of [
    'assertVerifiableCredentialV2Members',
    'assertTimeClaims',
    'resolveClockSkewSeconds',
    'decodeCompactJws',
    'verifyWithJwk',
    'assertAlg',
    'jwtVcBodyOf',
  ]) {
    assert.equal(typeof credentialEntry[name], 'function', `./credential ${name}`);
  }
  assert.equal(credentialEntry.VC_TYPE, 'VerifiableCredential');
  assert.equal(credentialEntry.VC_V2_CONTEXT, 'https://www.w3.org/ns/credentials/v2');
  assert.equal(credentialEntry.resolveClockSkewSeconds('vc', undefined), 120);
  assert.equal(credentialEntry.jwtVcBodyOf({ vc: 1 }).body, 1);
  assert.equal(credentialEntry.SUPPORTED_CREDENTIAL_ALGS, sdk.SUPPORTED_CREDENTIAL_ALGS);
  for (const method of ['add', 'delete', 'clear']) {
    assert.equal(method in credentialEntry.SUPPORTED_CREDENTIAL_ALGS, false);
  }
  assert.deepEqual([...credentialEntry.SUPPORTED_CREDENTIAL_ALGS].sort(), [
    'ES256',
    'ES256K',
    'EdDSA',
  ]);
  assert.equal(credentialEntry.assertAlg({ alg: 'ES256' }), 'ES256');
  assert.throws(() => credentialEntry.assertAlg({ alg: 'none' }), sdk.VericertsError);
  assert.equal(typeof oid4vpEntry.createPresentation, 'function');
  assert.equal(typeof sdk.createPresentation, 'undefined');
  const dcqlQuery = { credentials: [{ id: 'q', format: 'jwt_vc_json' }] };
  const queryables = [{ id: 'vc', format: 'jwt_vc_json', claims: {} }];
  const budget = oid4vpEntry.createDcqlWorkBudget();
  budget.remaining = 1;
  assert.deepEqual(oid4vpEntry.findMatchingCredentialIndexes(dcqlQuery, queryables, budget), [0]);
  assert.equal(budget.remaining, 0);
  assert.throws(() => oid4vpEntry.evaluateDcql(dcqlQuery, queryables, budget), sdk.VericertsError);
  assert.equal(budget.exhausted, true);
}

module.exports = { checkPurposeEntries, checkVcOid4vp };
