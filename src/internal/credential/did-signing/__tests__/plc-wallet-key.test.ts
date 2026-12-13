/**
 * did:plc に足した wallet 認証鍵（`<did>#vericerts`）の取り込みと署名。
 *
 * - 書き込みと再解決の確認が済んでからだけペルソナを保存する（失敗では保存しない）。
 * - 取り込んだ DID は署名のたびに解決し直し、保持鍵・検証関係を照合する。`#atproto` はどの関係にも載らない。
 * 実 plc.directory へは接続しない（固定の鍵で署名した操作列とモックディレクトリ）。
 */

import { describe, expect, it } from 'bun:test';
import { createDidResolver } from '../../../../wallet/did/did-resolver.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { createDidKey } from '../../../identity/method-key.js';
import {
  dataOf,
  genesis,
  makeKey,
  mutableDirectory,
  type TestKey,
} from '../../../identity/plc/__tests__/plc.fixtures.js';
import { submitPlcOperation, updateDidPlc } from '../../../identity/plc/lifecycle.js';
import { MethodPlc, type MethodPlcConfig } from '../../../identity/plc/method-plc.js';
import { DEFAULT_PLC_RELATIONSHIPS } from '../../../identity/plc/wallet-key.js';
import { importPersonaFromDid } from '../import-persona.js';
import { resolvePersonaSigner } from '../persona-signer.js';
import { addWalletKeyToDidPlcPersona } from '../plc-wallet-key.js';
import { signMessageJws, verifyMessageJws } from '../sign-message.js';
import { externalKey, newWorld } from './fixtures.js';

/** `atproto` 署名鍵（`dataOf` の `signingKey` 引数の形。公開鍵だけを使う）。 */
const atprotoKeyOf = (publicKey: Uint8Array): TestKey => ({
  didKey: createDidKey('P-256', publicKey).id,
  keyType: 'P-256',
  sign: async () => new Uint8Array(),
  signHighS: async () => new Uint8Array(),
  signRaw: () => new Uint8Array(),
});

async function setup(
  options: { apply?: boolean; relationships?: MethodPlcConfig['relationshipsForKeys'] } = {},
) {
  const rotation = makeKey();
  const wallet = externalKey('P-256', 41);
  const atproto = externalKey('P-256', 42);
  const g = await genesis(rotation, dataOf([rotation], atprotoKeyOf(atproto.publicKey)));
  const directory = mutableDirectory(g.did, g.entries, { apply: options.apply ?? true });
  const world = await newWorld({
    methods: [
      new MethodPlc({
        fetchFn: directory.fetchFn,
        relationshipsForKeys: options.relationships ?? DEFAULT_PLC_RELATIONSHIPS,
      }),
    ],
  });
  const deps = { personas: world.personas, keymanager: world.km, resolver: world.resolver };
  const input = {
    did: g.did,
    key: { external: wallet.privateKeyJwk },
    approve: () => true,
    sign: { signer: rotation.sign, signerKey: rotation.didKey },
    fetchFn: directory.fetchFn,
  };
  return { rotation, wallet, atproto, g, directory, world, deps, input };
}

describe('addWalletKeyToDidPlcPersona', () => {
  it('足した vericerts 鍵で、authentication でも assertionMethod でも署名・検証できる', async () => {
    const { g, wallet, deps, world, input } = await setup();
    const { persona, plc } = await addWalletKeyToDidPlcPersona(deps, input);
    expect(plc.status).toBe('added');
    expect(persona.did).toBe(g.did);
    expect(persona.kid).toBe(`${g.did}#vericerts`);
    expect([...(persona.relationships ?? [])].sort()).toEqual([
      'assertionMethod',
      'authentication',
    ]);
    for (const relationship of ['authentication', 'assertionMethod'] as const) {
      const resolved = await resolvePersonaSigner(world.km, persona, {
        relationship,
        resolver: world.resolver,
        externalKey: wallet.privateKeyJwk,
      });
      expect(resolved.alg).toBe('ES256');
      expect(resolved.kid).toBe(`${g.did}#vericerts`);
    }
    const { signer } = await resolvePersonaSigner(world.km, persona, {
      resolver: world.resolver,
      externalKey: wallet.privateKeyJwk,
    });
    const jws = await signMessageJws('hello', signer);
    expect(
      await verifyMessageJws(jws, {
        message: 'hello',
        resolver: world.resolver,
        expectedDid: g.did,
      }),
    ).toEqual({ did: g.did, kid: `${g.did}#vericerts`, alg: 'ES256' });
  });

  it('書き込み後の再解決に鍵が載っていなければ、ペルソナを保存しない', async () => {
    const { deps, world, input } = await setup({ apply: false });
    await expect(addWalletKeyToDidPlcPersona(deps, input)).rejects.toMatchObject({
      code: ErrorCodes.DID_DOC_INVALID,
    });
    expect(await world.personas.listPersonas()).toEqual([]);
  });

  it('承認されなければ、書き込まず、ペルソナも保存しない', async () => {
    const { deps, world, input, directory } = await setup();
    await expect(
      addWalletKeyToDidPlcPersona(deps, { ...input, approve: () => false }),
    ).rejects.toMatchObject({ code: ErrorCodes.CONTROLLER_NOT_AUTHORIZED });
    expect(directory.posts).toHaveLength(0);
    expect(await world.personas.listPersonas()).toEqual([]);
  });

  it('同じ DID のペルソナが既にあれば、PLC へ書き込まず 2008', async () => {
    const { deps, world, input, directory, g, wallet } = await setup();
    // PLC にはまだ vericerts 鍵が無いが、同じ DID のペルソナは別経路で保存済み。
    await world.personas.registerImportedPersona({
      did: g.did,
      method: 'plc',
      keyType: 'P-256',
      kid: `${g.did}#atproto`,
      relationships: ['authentication'],
      publicKeyJwk: wallet.publicKeyJwk,
      keySource: 'external',
    });
    await expect(addWalletKeyToDidPlcPersona(deps, input)).rejects.toMatchObject({
      code: ErrorCodes.PERSONA_ALREADY_EXISTS,
    });
    expect(directory.posts).toHaveLength(0);
    expect(await world.personas.listPersonas()).toHaveLength(1);
  });

  it('P-256 でない鍵は、何も問い合わせず 1030', async () => {
    const { deps, input, directory } = await setup();
    await expect(
      addWalletKeyToDidPlcPersona(deps, {
        ...input,
        key: { external: externalKey('secp256k1', 43).privateKeyJwk },
      }),
    ).rejects.toMatchObject({ code: ErrorCodes.UNSUPPORTED_ALGORITHM });
    expect(directory.requests).toHaveLength(0);
  });

  it('署名のたびに再解決する: 後の操作で vericerts が消えたら署名しない', async () => {
    const { g, rotation, wallet, deps, world, input, directory } = await setup();
    const { persona } = await addWalletKeyToDidPlcPersona(deps, input);
    const opts = { resolver: world.resolver, externalKey: wallet.privateKeyJwk };
    expect((await resolvePersonaSigner(world.km, persona, opts)).did).toBe(g.did);
    const { vericerts: _removed, ...rest } = (
      await world.resolver.resolve(g.did)
    ).verificationMethod.reduce<Record<string, string>>((all, method) => {
      all[method.id.split('#')[1] as string] = `did:key:${method.publicKeyMultibase}`;
      return all;
    }, {});
    const removal = await updateDidPlc({
      did: g.did,
      prev: directory.tipCid(),
      data: { ...g.data, verificationMethods: rest },
      signer: rotation.sign,
      signerKey: rotation.didKey,
    });
    await submitPlcOperation(g.did, removal, { fetchFn: directory.fetchFn });
    const error = await resolvePersonaSigner(world.km, persona, opts).then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(error).toBeInstanceOf(VericertsError);
    expect((error as VericertsError).code).toBe(ErrorCodes.DID_KEY_MISMATCH);
  });

  it('関係別の署名可否: authentication だけを付与する構成では assertionMethod の署名を拒否する', async () => {
    const { deps, world, input, wallet } = await setup({
      relationships: { vericerts: ['authentication'] },
    });
    const { persona } = await addWalletKeyToDidPlcPersona(deps, input);
    expect(persona.relationships).toEqual(['authentication']);
    await expect(
      resolvePersonaSigner(world.km, persona, {
        relationship: 'assertionMethod',
        resolver: world.resolver,
        externalKey: wallet.privateKeyJwk,
      }),
    ).rejects.toBeInstanceOf(VericertsError);
  });
});

describe('did:plc の既定の検証関係（createDidResolver）', () => {
  it('vericerts は authentication / assertionMethod に載り、atproto はどちらにも載らない', async () => {
    const rotation = makeKey();
    const wallet = externalKey('P-256', 44);
    const atproto = externalKey('P-256', 45);
    const g = await genesis(rotation, dataOf([rotation], atprotoKeyOf(atproto.publicKey)));
    const withWallet = await updateDidPlc({
      did: g.did,
      prev: g.entries[0]?.cid as string,
      data: {
        ...g.data,
        verificationMethods: {
          ...g.data.verificationMethods,
          vericerts: createDidKey('P-256', wallet.publicKey).id,
        },
      },
      signer: rotation.sign,
      signerKey: rotation.didKey,
    });
    const directory = mutableDirectory(g.did, g.entries);
    await submitPlcOperation(g.did, withWallet, { fetchFn: directory.fetchFn });
    // `createDidResolver` は fetch の差し替え口を持たないので、グローバル fetch をこのテストの間だけ差し替える。
    const original = globalThis.fetch;
    globalThis.fetch = directory.fetchFn;
    try {
      const document = await createDidResolver({}).resolve(g.did);
      expect(document.authentication).toEqual([`${g.did}#vericerts`]);
      expect(document.assertionMethod).toEqual([`${g.did}#vericerts`]);
      expect(document.verificationMethod.map((method) => method.id).sort()).toEqual([
        `${g.did}#atproto`,
        `${g.did}#vericerts`,
      ]);
    } finally {
      globalThis.fetch = original;
    }
  });

  it('既定の Resolver で、#atproto の鍵だけを持つ DID は取り込めない（2017）', async () => {
    const rotation = makeKey();
    const atproto = externalKey('P-256', 46);
    const g = await genesis(rotation, dataOf([rotation], atprotoKeyOf(atproto.publicKey)));
    const directory = mutableDirectory(g.did, g.entries);
    const world = await newWorld();
    const original = globalThis.fetch;
    globalThis.fetch = directory.fetchFn;
    try {
      await expect(
        importPersonaFromDid(
          { personas: world.personas, keymanager: world.km, resolver: createDidResolver({}) },
          { did: g.did, key: { external: atproto.privateKeyJwk } },
        ),
      ).rejects.toMatchObject({ code: ErrorCodes.DID_KEY_MISMATCH });
    } finally {
      globalThis.fetch = original;
    }
    expect(await world.personas.listPersonas()).toEqual([]);
  });
});
