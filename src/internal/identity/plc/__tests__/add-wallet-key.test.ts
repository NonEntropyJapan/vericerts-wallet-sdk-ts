/**
 * 既存の did:plc への wallet 認証鍵（`<did>#vericerts`）の追加。実形式の固定 fixture（実際の鍵で署名した操作列とモック
 * ディレクトリ）だけを使い、実 plc.directory へは接続しない。
 */

import { describe, expect, it } from 'bun:test';
import { p256 } from '@noble/curves/nist.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { type AddWalletKeyToDidPlcOptions, addWalletKeyToDidPlc } from '../add-wallet-key.js';
import { RECOVERY_WINDOW_MS } from '../audit-log.js';
import { parseRotationKey, verifySignature } from '../keys.js';
import { updateDidPlc } from '../lifecycle.js';
import { MethodPlc } from '../method-plc.js';
import { type PlcOperationData, type PlcSignedOperation, parseOperation } from '../operation.js';
import { DEFAULT_PLC_RELATIONSHIPS } from '../wallet-key.js';
import {
  dataOf,
  entry,
  expectVericertsError,
  genesis,
  type LogEntry,
  makeKey,
  mutableDirectory,
  p256PublicJwk,
  type TestKey,
  tombstone,
} from './plc.fixtures.js';

async function setup(options: { apply?: boolean } = {}) {
  const rotation = makeKey();
  const lower = makeKey('P-256');
  const g = await genesis(rotation, dataOf([rotation, lower]));
  const directory = mutableDirectory(g.did, g.entries, options);
  const wallet = p256PublicJwk();
  const base = {
    did: g.did,
    walletPublicKeyJwk: wallet.jwk,
    approve: () => true,
    sign: { signer: rotation.sign, signerKey: rotation.didKey },
    fetchFn: directory.fetchFn,
  } satisfies AddWalletKeyToDidPlcOptions;
  return { rotation, lower, g, directory, wallet, base };
}

const resolveWith = (did: string, fetchFn: typeof fetch) =>
  new MethodPlc({ fetchFn, relationshipsForKeys: DEFAULT_PLC_RELATIONSHIPS }).resolve(did);

describe('addWalletKeyToDidPlc（PlcSigner）', () => {
  it('vericerts を足し、authentication / assertionMethod の両方が参照する。atproto はどちらにも載らない', async () => {
    const { g, directory, wallet, base, rotation } = await setup();
    const prev = directory.tipCid();
    const result = await addWalletKeyToDidPlc(base);
    expect(result.status).toBe('added');
    expect(result.kid).toBe(`${g.did}#vericerts`);
    // 操作は prev = 検証済みの tip の CID で、tip の rotationKeys のいずれかが署名している
    expect(directory.posts).toHaveLength(1);
    const posted = parseOperation(directory.posts[0]);
    expect(posted.prev).toBe(prev);
    expect(verifySignature(parseRotationKey(rotation.didKey), posted.unsigned, posted.sig)).toBe(
      true,
    );
    // 再解決の結果と一致する
    const document = await resolveWith(g.did, directory.fetchFn);
    expect(
      document.verificationMethod.find((m) => m.id === `${g.did}#vericerts`)?.publicKeyMultibase,
    ).toBe(wallet.didKey.slice('did:key:'.length));
    expect(document.authentication).toEqual([`${g.did}#vericerts`]);
    expect(document.assertionMethod).toEqual([`${g.did}#vericerts`]);
    expect(posted.data?.verificationMethods.atproto).toBeDefined();
    expect(posted.data?.rotationKeys).toEqual(g.data.rotationKeys);
  });

  it('現在の状態は監査ログの tip から取る（未検証の /data は取らない）', async () => {
    const { directory, base } = await setup();
    await addWalletKeyToDidPlc(base);
    const gets = directory.requests.filter(({ method }) => method === 'GET').map(({ url }) => url);
    expect(gets.every((url) => !url.endsWith('/data'))).toBe(true);
    expect(gets[0]?.endsWith('/log/audit')).toBe(true);
  });

  it('承認には差分（before / after）・鍵の指紋・72 時間が渡り、承認されて初めて署名する。72 時間は署名を止めない', async () => {
    const { directory, base, wallet } = await setup();
    let seen: Parameters<AddWalletKeyToDidPlcOptions['approve']>[0] | undefined;
    let signed = 0;
    await addWalletKeyToDidPlc({
      ...base,
      approve: (request) => {
        seen = request;
        expect(signed).toBe(0);
        expect(directory.posts).toHaveLength(0);
        return true;
      },
      sign: {
        signerKey: base.sign.signerKey,
        signer: async (unsigned) => {
          signed += 1;
          return base.sign.signer(unsigned);
        },
      },
    });
    expect(signed).toBe(1);
    expect(seen?.walletKey.didKey).toBe(wallet.didKey);
    expect(seen?.walletKey.fingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(seen?.recoveryWindowMs).toBe(RECOVERY_WINDOW_MS);
    expect(seen?.relationships).toEqual(['authentication', 'assertionMethod']);
    expect(seen?.before.verificationMethods.vericerts).toBeUndefined();
    expect(seen?.after.verificationMethods.vericerts).toBe(wallet.didKey);
    expect({ ...seen?.after.verificationMethods, vericerts: undefined }).toEqual({
      ...seen?.before.verificationMethods,
      vericerts: undefined,
    });
    // 確定（72 時間）の前でも、追加した鍵は解決に載っていて署名に使える
    expect((await resolveWith(base.did, directory.fetchFn)).authentication).toHaveLength(1);
  });

  it('承認されなければ署名器も呼ばず何も送らない', async () => {
    for (const answer of [false, undefined, 'yes', 1] as unknown[]) {
      const { directory, base } = await setup();
      let signed = 0;
      await expectVericertsError(
        () =>
          addWalletKeyToDidPlc({
            ...base,
            approve: () => answer as boolean,
            sign: {
              signerKey: base.sign.signerKey,
              signer: async (unsigned) => {
                signed += 1;
                return base.sign.signer(unsigned);
              },
            },
          }),
        ErrorCodes.CONTROLLER_NOT_AUTHORIZED,
        'plc_approval_denied',
      );
      expect(signed).toBe(0);
      expect(directory.posts).toHaveLength(0);
    }
  });

  it('rotation 権限を持たない署名鍵は、承認も求めず何も送らず拒否する', async () => {
    const { directory, base } = await setup();
    const stranger = makeKey();
    let approved = 0;
    let signed = 0;
    await expectVericertsError(
      () =>
        addWalletKeyToDidPlc({
          ...base,
          approve: () => {
            approved += 1;
            return true;
          },
          sign: {
            signerKey: stranger.didKey,
            signer: async (unsigned) => {
              signed += 1;
              return stranger.sign(unsigned);
            },
          },
        }),
      ErrorCodes.CONTROLLER_NOT_AUTHORIZED,
      'plc_not_rotation_key',
    );
    expect([approved, signed, directory.posts.length]).toEqual([0, 0, 0]);
  });

  it('wallet 認証鍵と rotation key の共有は、書き込み前に拒否する', async () => {
    const rotation = makeKey('P-256');
    const g = await genesis(rotation, dataOf([rotation]));
    const directory = mutableDirectory(g.did, g.entries);
    // rotation key と同じ P-256 公開鍵を wallet 認証鍵として渡す
    const { publicKey } = parseRotationKey(rotation.didKey);
    const uncompressed = p256.Point.fromBytes(publicKey).toBytes(false);
    const jwk = {
      kty: 'EC',
      crv: 'P-256',
      x: Buffer.from(uncompressed.slice(1, 33)).toString('base64url'),
      y: Buffer.from(uncompressed.slice(33)).toString('base64url'),
    };
    let approved = 0;
    await expectVericertsError(
      () =>
        addWalletKeyToDidPlc({
          did: g.did,
          walletPublicKeyJwk: jwk,
          approve: () => {
            approved += 1;
            return true;
          },
          sign: { signer: rotation.sign, signerKey: rotation.didKey },
          fetchFn: directory.fetchFn,
        }),
      ErrorCodes.INVALID_DID,
      'plc_wallet_key_is_rotation_key',
    );
    expect(approved).toBe(0);
    expect(directory.posts).toHaveLength(0);
  });

  it('同じ鍵が既に vericerts にあれば何も書かない（冪等。承認も求めない）', async () => {
    const { directory, base } = await setup();
    await addWalletKeyToDidPlc(base);
    let approved = 0;
    const again = await addWalletKeyToDidPlc({
      ...base,
      approve: () => {
        approved += 1;
        return true;
      },
    });
    expect(again.status).toBe('unchanged');
    expect(again.kid).toBe(`${base.did}#vericerts`);
    expect(approved).toBe(0);
    expect(directory.posts).toHaveLength(1);
  });

  it('別の鍵が既に vericerts にあれば拒否し、何も書かない', async () => {
    const { directory, base } = await setup();
    await addWalletKeyToDidPlc(base);
    await expectVericertsError(
      () => addWalletKeyToDidPlc({ ...base, walletPublicKeyJwk: p256PublicJwk().jwk }),
      ErrorCodes.INVALID_DID,
      'plc_wallet_key_conflict',
    );
    expect(directory.posts).toHaveLength(1);
  });

  it('P-256 以外の鍵は、ディレクトリへ何も問い合わせず 1030', async () => {
    const { directory, base } = await setup();
    for (const jwk of [
      { ...base.walletPublicKeyJwk, crv: 'secp256k1' },
      { kty: 'OKP', crv: 'Ed25519', x: 'AAAA' },
      { kty: 'EC', crv: 'P-256', x: 'AA', y: 'AA' },
    ]) {
      await expectVericertsError(
        () => addWalletKeyToDidPlc({ ...base, walletPublicKeyJwk: jwk }),
        ErrorCodes.UNSUPPORTED_ALGORITHM,
      );
    }
    expect(directory.requests).toHaveLength(0);
  });

  it('提出後の再解決に鍵が載っていなければ失敗する', async () => {
    const { base } = await setup({ apply: false });
    await expectVericertsError(
      () => addWalletKeyToDidPlc(base),
      ErrorCodes.DID_DOC_INVALID,
      'plc_wallet_key_not_published',
    );
  });

  it('失効済みの DID には書き込まない', async () => {
    const { g, rotation } = await setup();
    const op = await tombstone(g.did, g.entries[0] as LogEntry, rotation);
    const directory = mutableDirectory(g.did, [
      ...g.entries,
      entry(g.did, op, '2026-10-02T00:00:00.000Z'),
    ]);
    await expectVericertsError(
      () =>
        addWalletKeyToDidPlc({
          did: g.did,
          walletPublicKeyJwk: p256PublicJwk().jwk,
          approve: () => true,
          sign: { signer: rotation.sign, signerKey: rotation.didKey },
          fetchFn: directory.fetchFn,
        }),
      ErrorCodes.INVALID_DID,
      'plc_deactivated',
    );
    expect(directory.posts).toHaveLength(0);
  });

  it('sign は signer + signerKey か signOperation のどちらか一方だけ', async () => {
    const { directory, base, rotation } = await setup();
    for (const sign of [
      undefined,
      {},
      { signer: rotation.sign },
      { signOperation: async () => ({}), signer: rotation.sign, signerKey: rotation.didKey },
    ] as unknown[]) {
      await expectVericertsError(
        () => addWalletKeyToDidPlc({ ...base, sign: sign as never }),
        ErrorCodes.INVALID_DID,
        'plc_operation_invalid',
      );
    }
    expect(directory.posts).toHaveLength(0);
  });
});

describe('addWalletKeyToDidPlc（署名済み operation の受け入れ）', () => {
  /** PDS の `signPlcOperation` に当たる。指定の鍵で、渡された状態データを署名して返す。 */
  const pds =
    (
      key: TestKey,
      tweak: (data: PlcOperationData) => PlcOperationData = (data) => data,
      prev?: string,
    ) =>
    async (request: { did: string; prev: string; data: PlcOperationData }) =>
      updateDidPlc({
        did: request.did,
        prev: prev ?? request.prev,
        data: tweak(request.data),
        signer: key.sign,
        signerKey: key.didKey,
      });

  it('期待値と全項目一致し、rotation key の署名が検証できれば公開し、再解決に載る', async () => {
    const { g, directory, base, rotation } = await setup();
    const { sign: _sign, ...rest } = base;
    const result = await addWalletKeyToDidPlc({
      ...rest,
      sign: { signOperation: pds(rotation) },
    });
    expect(result.status).toBe('added');
    expect(directory.posts).toHaveLength(1);
    expect((await resolveWith(g.did, directory.fetchFn)).assertionMethod).toEqual([
      `${g.did}#vericerts`,
    ]);
  });

  it('下位の rotation key の署名でも受け入れる（P-256）', async () => {
    const { directory, base, lower } = await setup();
    const { sign: _sign, ...rest } = base;
    await addWalletKeyToDidPlc({ ...rest, sign: { signOperation: pds(lower) } });
    expect(directory.posts).toHaveLength(1);
  });

  const tampered: [string, (data: PlcOperationData) => PlcOperationData][] = [
    [
      'rotationKeys に鍵が足されている',
      (d) => ({ ...d, rotationKeys: [...d.rotationKeys, makeKey().didKey] }),
    ],
    ['rotationKeys が消されている', (d) => ({ ...d, rotationKeys: d.rotationKeys.slice(0, 1) })],
    ['rotationKeys の順序が違う', (d) => ({ ...d, rotationKeys: [...d.rotationKeys].reverse() })],
    [
      'verificationMethods の atproto が消されている',
      (d) => ({
        ...d,
        verificationMethods: { vericerts: d.verificationMethods.vericerts as string },
      }),
    ],
    [
      'verificationMethods に別の鍵が足されている',
      (d) => ({
        ...d,
        verificationMethods: { ...d.verificationMethods, extra: makeKey('P-256').didKey },
      }),
    ],
    [
      'vericerts が別の鍵になっている',
      (d) => ({
        ...d,
        verificationMethods: { ...d.verificationMethods, vericerts: makeKey('P-256').didKey },
      }),
    ],
    ['alsoKnownAs が違う', (d) => ({ ...d, alsoKnownAs: ['at://mallory.example.com'] })],
    [
      'services が違う',
      (d) => ({
        ...d,
        services: {
          atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint: 'https://evil.example' },
        },
      }),
    ],
    ['services が消されている', (d) => ({ ...d, services: {} })],
  ];

  for (const [label, tweak] of tampered) {
    it(`${label}と、何も送らず 2001`, async () => {
      const { directory, base, rotation } = await setup();
      const { sign: _sign, ...rest } = base;
      await expectVericertsError(
        () => addWalletKeyToDidPlc({ ...rest, sign: { signOperation: pds(rotation, tweak) } }),
        ErrorCodes.INVALID_DID,
        'plc_operation_invalid',
      );
      expect(directory.posts).toHaveLength(0);
    });
  }

  it('prev が tip の CID でなければ、何も送らず 2001', async () => {
    const { directory, base, rotation, g } = await setup();
    const { sign: _sign, ...rest } = base;
    await expectVericertsError(
      () =>
        addWalletKeyToDidPlc({
          ...rest,
          sign: { signOperation: pds(rotation, undefined, `b${'a'.repeat(58)}`) },
        }),
      ErrorCodes.INVALID_DID,
      'plc_operation_invalid',
    );
    expect(directory.posts).toHaveLength(0);
    expect(g.entries).toHaveLength(1);
  });

  it('rotation key でない鍵（wallet 認証鍵を含む）の署名は、何も送らず 2010', async () => {
    const { directory, base } = await setup();
    const { sign: _sign, ...rest } = base;
    for (const key of [makeKey(), makeKey('P-256')]) {
      await expectVericertsError(
        () => addWalletKeyToDidPlc({ ...rest, sign: { signOperation: pds(key) } }),
        ErrorCodes.DID_DOC_INVALID,
        'plc_signature_invalid',
      );
    }
    expect(directory.posts).toHaveLength(0);
  });

  it('署名が壊れた・署名のない・未知のキーを持つ操作と tombstone は、何も送らない', async () => {
    const { directory, base, rotation, g, wallet } = await setup();
    const { sign: _sign, ...rest } = base;
    const good = (await pds(rotation)({
      did: g.did,
      prev: directory.tipCid(),
      data: {
        ...g.data,
        verificationMethods: { ...g.data.verificationMethods, vericerts: wallet.didKey },
      },
    })) as PlcSignedOperation;
    const bad: unknown[] = [
      { ...good, sig: 'A'.repeat(86) },
      { ...good, sig: undefined },
      { ...good, extra: 1 },
      { type: 'plc_tombstone', prev: directory.tipCid(), sig: good.sig },
      null,
      'operation',
    ];
    for (const operation of bad) {
      const error = await addWalletKeyToDidPlc({
        ...rest,
        sign: { signOperation: async () => operation },
      }).then(
        () => undefined,
        (e: unknown) => e,
      );
      expect(error).toBeInstanceOf(VericertsError);
    }
    expect(directory.posts).toHaveLength(0);
    // 壊れていない同じ操作なら受理される（拒否の理由が操作の形だけであることの対照）
    await addWalletKeyToDidPlc({ ...rest, sign: { signOperation: async () => good } });
    expect(directory.posts).toHaveLength(1);
  });
});
