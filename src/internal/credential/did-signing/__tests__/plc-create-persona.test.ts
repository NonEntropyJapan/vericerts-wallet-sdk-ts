/**
 * did:plc の新規作成（`createPlcPersona`）。実際の鍵で署名した genesis と、`fetchFn` 注入のモックディレクトリを使い、
 * 実 plc.directory には接続しない。待ち方（`timing`）は短い間隔・偽の時計を渡し、実時間は待たない。
 */

import { describe, expect, it } from 'bun:test';
import { MemoryStorage } from '../../../../storage/storage.js';
import { type ErrorCode, ErrorCodes, VericertsError } from '../../../errors.js';
import { createDidKey } from '../../../identity/method-key.js';
import {
  documentOf,
  entry,
  type LogEntry,
  makeKey,
  nextOperation,
  type TestKey,
} from '../../../identity/plc/__tests__/plc.fixtures.js';
import { MethodPlc } from '../../../identity/plc/method-plc.js';
import { type PlcOperationData, parseOperation } from '../../../identity/plc/operation.js';
import { DEFAULT_PLC_RELATIONSHIPS, walletKeyFromJwk } from '../../../identity/plc/wallet-key.js';
import { p256DidPath } from '../../../keymanager/derivation/slip10.js';
import { KeyManager } from '../../../keymanager/keymanager.js';
import { encodeMetadata } from '../../../persona/codec.js';
import { PersonaManager } from '../../../persona/persona.js';
import { importPersonaFromDid } from '../import-persona.js';
import { resolvePersonaSigner } from '../persona-signer.js';
import {
  type CreatePlcPersonaInput,
  type CreatePlcPersonaTiming,
  createPlcPersona,
  createPlcPersonaWith,
} from '../plc-create-persona.js';
import { signMessageJws, verifyMessageJws } from '../sign-message.js';
import { newWorld, TEST_MNEMONIC } from './fixtures.js';

type PostMode = 'ok' | 'lost' | 'delivered-then-fail' | `status${number}`;

interface CreationDirectoryOptions {
  /** POST ごとの振る舞い（足りない分は `ok`）。 */
  readonly posts?: readonly PostMode[];
  /** 公開後、最初の N 回の GET を 404 で返す（まだ読めない状態）。 */
  readonly hideGets?: number;
  /** 受理した genesis の直後に、監査ログへ操作を足す。 */
  readonly afterApply?: (did: string, entries: LogEntry[], rotation: TestKey) => Promise<void>;
  /** DID Document（`GET /<did>`）の上書き。 */
  readonly document?: (did: string, data: PlcOperationData) => unknown;
}

/** genesis を POST で受け取り、以後その DID の監査ログと文書を返すモックディレクトリ（DID ごとに 1 本のログ）。 */
function creationDirectory(options: CreationDirectoryOptions, rotation: TestKey) {
  const logs = new Map<string, LogEntry[]>();
  const posts: Record<string, unknown>[] = [];
  const requests: { url: string; method: string }[] = [];
  const modes = [...(options.posts ?? [])];
  let hidden = options.hideGets ?? 0;
  const json = (body: unknown): Response =>
    new Response(JSON.stringify(body), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  const fetchFn = (async (input: string | URL | Request, init?: RequestInit) => {
    const url =
      typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const method = init?.method ?? 'GET';
    requests.push({ url, method });
    const [, did = '', suffix] =
      /^https:\/\/plc\.directory\/([^/]+)(\/log\/audit)?$/.exec(url) ?? [];
    if (method === 'POST') {
      const operation = JSON.parse(String(init?.body)) as Record<string, unknown>;
      posts.push(operation);
      const mode = modes.shift() ?? 'ok';
      if (mode === 'lost') {
        throw new TypeError('network');
      }
      if (mode.startsWith('status')) {
        return new Response('', { status: Number(mode.slice('status'.length)) });
      }
      if (logs.has(did)) {
        return new Response('', { status: 400 });
      }
      const log = [entry(did, operation, '2026-10-01T00:00:00.000Z')];
      logs.set(did, log);
      await options.afterApply?.(did, log, rotation);
      if (mode === 'delivered-then-fail') {
        throw new TypeError('network');
      }
      return new Response('', { status: 200 });
    }
    const log = logs.get(did);
    if (log === undefined) {
      return new Response('not found', { status: 404 });
    }
    if (hidden > 0) {
      hidden -= 1;
      return new Response('not found', { status: 404 });
    }
    if (suffix !== undefined) {
      return json(log);
    }
    const tip = parseOperation(log[log.length - 1]?.operation).data as PlcOperationData;
    return json(options.document?.(did, tip) ?? documentOf(did, tip));
  }) as unknown as typeof fetch;
  return { fetchFn, posts, requests, logs, didOf: () => [...logs.keys()][0] };
}

const FAST: CreatePlcPersonaTiming = {
  submitAttempts: 3,
  verifyAttempts: 4,
  intervalMs: 1,
  verifyTotalMs: 60_000,
  sleep: async () => {},
  now: Date.now,
};

async function setup(directoryOptions: CreationDirectoryOptions = {}) {
  const rotation = makeKey();
  const second = makeKey('P-256');
  const directory = creationDirectory(directoryOptions, rotation);
  const world = await newWorld({
    methods: [
      new MethodPlc({
        fetchFn: directory.fetchFn,
        relationshipsForKeys: DEFAULT_PLC_RELATIONSHIPS,
      }),
    ],
  });
  const deps = { personas: world.personas, keymanager: world.km, resolver: world.resolver };
  const calls = { sign: 0, approve: 0, requestsAtApprove: [] as number[] };
  const input = {
    rotationKeys: [rotation.didKey, second.didKey],
    signerKey: rotation.didKey,
    signer: async (unsigned: Uint8Array) => {
      calls.sign += 1;
      return rotation.sign(unsigned);
    },
    approve: () => {
      calls.approve += 1;
      calls.requestsAtApprove.push(directory.requests.length);
      return true;
    },
    fetchFn: directory.fetchFn,
  } satisfies CreatePlcPersonaInput;
  return { rotation, second, directory, world, deps, calls, input };
}

async function failure(action: Promise<unknown>): Promise<VericertsError> {
  const error = await action.then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(VericertsError);
  return error as VericertsError;
}

describe('createPlcPersona', () => {
  it('rotation 鍵と vericerts 鍵だけの DID を作り、ペルソナを plc / P-256 / seed で保存する', async () => {
    const { deps, directory, input, world, calls } = await setup();
    const { persona, plc } = await createPlcPersonaWith(deps, { ...input, label: 'plc-1' }, FAST);
    expect(plc.did).toMatch(/^did:plc:[a-z2-7]{24}$/);
    expect(plc.kid).toBe(`${plc.did}#vericerts`);
    expect(persona).toMatchObject({
      id: plc.did,
      did: plc.did,
      index: 0,
      method: 'plc',
      keyType: 'P-256',
      keySource: 'seed',
      kid: `${plc.did}#vericerts`,
      label: 'plc-1',
    });
    expect([...(persona.relationships ?? [])].sort()).toEqual([
      'assertionMethod',
      'authentication',
    ]);
    expect(persona.publicKeyJwk).toMatchObject({ kty: 'EC', crv: 'P-256' });
    expect(await world.personas.getPersona(plc.did)).toEqual(persona);

    // genesis: 入力の rotationKeys と { vericerts } だけ。alsoKnownAs / services は空で、label は載らない。
    expect(directory.posts).toHaveLength(1);
    const posted = directory.posts[0] as Record<string, unknown>;
    expect(posted).toEqual(plc.operation as unknown as Record<string, unknown>);
    expect(posted).toMatchObject({
      type: 'plc_operation',
      prev: null,
      rotationKeys: input.rotationKeys,
      alsoKnownAs: [],
      services: {},
    });
    const walletDidKey = (posted.verificationMethods as Record<string, string>).vericerts as string;
    expect(Object.keys(posted.verificationMethods as object)).toEqual(['vericerts']);
    expect(input.rotationKeys).not.toContain(walletDidKey);
    expect(JSON.stringify(posted)).not.toContain('plc-1');
    expect(calls.sign).toBe(1);
  });

  it('作った DID の vericerts 鍵で署名・検証できる（authentication / assertionMethod）', async () => {
    const { deps, input, world } = await setup();
    const { persona, plc } = await createPlcPersonaWith(deps, input, FAST);
    for (const relationship of ['authentication', 'assertionMethod'] as const) {
      const resolved = await resolvePersonaSigner(world.km, persona, {
        relationship,
        resolver: world.resolver,
      });
      expect(resolved.alg).toBe('ES256');
      expect(resolved.kid).toBe(plc.kid);
    }
    const { signer } = await resolvePersonaSigner(world.km, persona, { resolver: world.resolver });
    const jws = await signMessageJws('hello', signer);
    expect(
      await verifyMessageJws(jws, {
        message: 'hello',
        resolver: world.resolver,
        expectedDid: plc.did,
      }),
    ).toEqual({ did: plc.did, kid: plc.kid, alg: 'ES256' });
  });

  it('alsoKnownAs / services / 追加の検証メソッドを渡されても無視し、常に空・vericerts だけにする', async () => {
    const { deps, directory, input } = await setup();
    await createPlcPersonaWith(
      deps,
      {
        ...input,
        alsoKnownAs: ['at://alice.example.com'],
        services: { x: { type: 'X', endpoint: 'https://example.com' } },
        verificationMethods: { atproto: input.rotationKeys[0] },
      } as CreatePlcPersonaInput,
      FAST,
    );
    expect(directory.posts[0]).toMatchObject({ alsoKnownAs: [], services: {} });
    expect(Object.keys(directory.posts[0]?.verificationMethods as object)).toEqual(['vericerts']);
  });

  it('承認は署名の前に 1 回だけ。承認には index・鍵の指紋・状態データを渡し、ディレクトリには何も問い合わせない', async () => {
    const { deps, directory, input, calls } = await setup();
    let seen: unknown;
    await createPlcPersonaWith(
      deps,
      {
        ...input,
        approve: (request) => {
          seen = request;
          return input.approve();
        },
      },
      FAST,
    );
    expect(calls.approve).toBe(1);
    expect(calls.requestsAtApprove).toEqual([0]);
    expect(directory.posts).toHaveLength(1);
    expect(seen).toMatchObject({
      index: 0,
      signerKey: input.signerKey,
      relationships: ['authentication', 'assertionMethod'],
      data: { rotationKeys: input.rotationKeys, alsoKnownAs: [], services: {} },
    });
    expect((seen as { walletKey: { fingerprint: string } }).walletKey.fingerprint).toMatch(
      /^[0-9a-f]{64}$/,
    );
  });

  it('続けて作ると index が進み、別の DID・別の鍵になる', async () => {
    const { deps, input } = await setup();
    const first = await createPlcPersonaWith(deps, input, FAST);
    const second = await createPlcPersonaWith(deps, input, FAST);
    expect([first.persona.index, second.persona.index]).toEqual([0, 1]);
    expect(second.plc.did).not.toBe(first.plc.did);
    expect(second.persona.publicKeyJwk).not.toEqual(first.persona.publicKeyJwk);
  });

  it('保存済みの createPersona の index の続きから採番する', async () => {
    const { deps, input, world } = await setup();
    await world.personas.createPersona();
    const { persona } = await createPlcPersonaWith(deps, input, FAST);
    expect(persona.index).toBe(1);
  });

  describe('公開の前の拒否（何も問い合わせず、何も保存しない）', () => {
    const cases: [string, (input: CreatePlcPersonaInput, other: string) => unknown, ErrorCode][] = [
      ['rotationKeys が空', (i) => ({ ...i, rotationKeys: [] }), ErrorCodes.INVALID_DID],
      [
        'rotationKeys が 6 件',
        (i) => ({
          ...i,
          rotationKeys: [...i.rotationKeys, ...[1, 2, 3, 4].map(() => makeKey().didKey)],
        }),
        ErrorCodes.INVALID_DID,
      ],
      [
        'rotationKeys が重複',
        (i) => ({ ...i, rotationKeys: [i.signerKey, i.signerKey] }),
        ErrorCodes.INVALID_DID,
      ],
      [
        'rotationKeys が Ed25519',
        (i) => ({
          ...i,
          rotationKeys: [i.signerKey, createDidKey('Ed25519', new Uint8Array(32).fill(7)).id],
        }),
        ErrorCodes.INVALID_DID,
      ],
      [
        'signerKey が rotationKeys にない',
        (i, other) => ({ ...i, signerKey: other }),
        ErrorCodes.INVALID_DID,
      ],
      ['signer が関数でない', (i) => ({ ...i, signer: 'x' }), ErrorCodes.INVALID_DID],
      ['label が文字列でない', (i) => ({ ...i, label: 1 }), ErrorCodes.INVALID_DID],
      [
        'approve が無い',
        (i) => ({ ...i, approve: undefined }),
        ErrorCodes.CONTROLLER_NOT_AUTHORIZED,
      ],
      ['入力がオブジェクトでない', () => null, ErrorCodes.INVALID_DID],
    ];
    for (const [name, mutate, code] of cases) {
      it(name, async () => {
        const { deps, directory, input, world, calls } = await setup();
        const error = await failure(
          createPlcPersonaWith(
            deps,
            mutate(input, makeKey().didKey) as CreatePlcPersonaInput,
            FAST,
          ),
        );
        expect(error.code).toBe(code);
        expect(error.context?.did).toBeUndefined();
        expect(directory.requests).toHaveLength(0);
        expect(calls.sign).toBe(0);
        expect(calls.approve).toBe(0);
        expect(await world.personas.listPersonas()).toEqual([]);
      });
    }

    it('wallet 認証鍵が rotationKeys に含まれていれば拒否する（承認も署名もしない）', async () => {
      const { deps, directory, input, world, calls, rotation } = await setup();
      const keyPair = await world.km.deriveP256Key(p256DidPath(0));
      const walletDidKey = walletKeyFromJwk(
        world.km.getCredentialSigner(keyPair.id).publicKeyJwk as never,
      ).didKey;
      const error = await failure(
        createPlcPersonaWith(
          deps,
          { ...input, rotationKeys: [rotation.didKey, walletDidKey] },
          FAST,
        ),
      );
      expect(error.code).toBe(ErrorCodes.INVALID_DID);
      expect(error.context?.reason).toBe('plc_wallet_key_is_rotation_key');
      expect(directory.requests).toHaveLength(0);
      expect(calls.approve).toBe(0);
      expect(calls.sign).toBe(0);
    });

    it('seed が未設定なら 1041（承認も問い合わせもしない）', async () => {
      const { directory, input, calls } = await setup();
      const km = new KeyManager();
      const personas = new PersonaManager(km, new MemoryStorage(), createDidKey);
      const world = await newWorld();
      const error = await failure(
        createPlcPersonaWith({ personas, keymanager: km, resolver: world.resolver }, input, FAST),
      );
      expect(error.code).toBe(ErrorCodes.MASTER_SEED_NOT_INITIALIZED);
      expect(directory.requests).toHaveLength(0);
      expect(calls.approve).toBe(0);
    });

    it('同じ導出パスのペルソナが既にあれば 2008（承認も問い合わせもしない）', async () => {
      const { directory, input, calls } = await setup();
      const km = new KeyManager();
      await km.importMnemonic(TEST_MNEMONIC);
      const storage = new MemoryStorage();
      const personas = new PersonaManager(km, storage, createDidKey);
      // 保存済みの index（0）は小さいが、導出パスは index 1 のもの（次に採番される index と同じ鍵）。
      const stored = {
        id: 'did:web:example.com',
        did: 'did:web:example.com',
        index: 0,
        derivationPath: (await km.deriveP256Key(p256DidPath(1))).derivationPath,
        createdAt: 1,
        lastUsedAt: 1,
      };
      await storage.set(`persona/${stored.id}`, encodeMetadata(stored));
      const world = await newWorld();
      const error = await failure(
        createPlcPersonaWith({ personas, keymanager: km, resolver: world.resolver }, input, FAST),
      );
      expect(error.code).toBe(ErrorCodes.PERSONA_ALREADY_EXISTS);
      expect(error.context?.reason).toBe('plc_wallet_key_in_use');
      expect(directory.requests).toHaveLength(0);
      expect(calls.approve).toBe(0);
      expect(await personas.listPersonas()).toHaveLength(1);
    });

    it('承認されなければ 2006（署名も公開も保存もしない）', async () => {
      const { deps, directory, input, world, calls } = await setup();
      const error = await failure(
        createPlcPersonaWith(deps, { ...input, approve: () => false }, FAST),
      );
      expect(error.code).toBe(ErrorCodes.CONTROLLER_NOT_AUTHORIZED);
      expect(error.context?.reason).toBe('plc_approval_denied');
      expect(calls.sign).toBe(0);
      expect(directory.requests).toHaveLength(0);
      expect(await world.personas.listPersonas()).toEqual([]);
    });

    it('ディレクトリ URL が https でなければ、何も送らず 2003（DID は含まない）', async () => {
      const { deps, directory, input, world } = await setup();
      const error = await failure(
        createPlcPersonaWith(deps, { ...input, directoryUrl: 'http://plc.example.com' }, FAST),
      );
      expect(error.code).toBe(ErrorCodes.DID_NOT_FOUND);
      expect(error.context?.reason).toBe('insecure_directory_url');
      expect(error.context?.did).toBeUndefined();
      expect(directory.posts).toHaveLength(0);
      expect(await world.personas.listPersonas()).toEqual([]);
    });

    it('署名器が不正な署名を返したら、何も送らず 2010', async () => {
      const { deps, directory, input, world } = await setup();
      const error = await failure(
        createPlcPersonaWith(
          deps,
          { ...input, signer: async () => new Uint8Array(64).fill(1) },
          FAST,
        ),
      );
      expect(error.code).toBe(ErrorCodes.DID_DOC_INVALID);
      expect(directory.posts).toHaveLength(0);
      expect(await world.personas.listPersonas()).toEqual([]);
    });
  });

  describe('送達状態が不明な失敗（同じ署名済み operation を上限付きで再送する）', () => {
    it('届かなかった失敗は、同じ operation を再送して成功する（再署名しない・再送前に DID を解決する）', async () => {
      for (const first of ['lost', 'status500'] as const) {
        const { deps, directory, input, calls } = await setup({ posts: [first] });
        const { persona, plc } = await createPlcPersonaWith(deps, input, FAST);
        expect(directory.posts).toHaveLength(2);
        expect(directory.posts[1]).toEqual(directory.posts[0]);
        expect(calls.sign).toBe(1);
        expect(calls.approve).toBe(1);
        const methods = directory.requests.map((r) => r.method);
        expect(methods.slice(0, 3)).toEqual(['POST', 'GET', 'POST']);
        expect(persona.did).toBe(plc.did);
      }
    });

    it('届いていた失敗は、再送の前の解決で載っていると分かれば再送せずに次へ進む', async () => {
      const { deps, directory, input, calls } = await setup({ posts: ['delivered-then-fail'] });
      const { persona } = await createPlcPersonaWith(deps, input, FAST);
      expect(directory.posts).toHaveLength(1);
      expect(calls.sign).toBe(1);
      expect(persona.method).toBe('plc');
    });

    it('上限まで届かなければ、DID と index つきのエラーを返し、保存しない（署名は 1 回）', async () => {
      for (const mode of ['lost', 'status500'] as const) {
        const { deps, directory, input, world, calls } = await setup({
          posts: [mode, mode, mode, mode, mode],
        });
        const error = await failure(createPlcPersonaWith(deps, input, FAST));
        expect(error.code).toBe(ErrorCodes.DID_NOT_FOUND);
        expect(error.context).toMatchObject({ reason: 'plc_submit_unconfirmed', index: 0 });
        expect(error.context?.did).toMatch(/^did:plc:[a-z2-7]{24}$/);
        expect(directory.posts).toHaveLength(FAST.submitAttempts);
        expect(new Set(directory.posts.map((p) => JSON.stringify(p))).size).toBe(1);
        expect(calls.sign).toBe(1);
        expect(await world.personas.listPersonas()).toEqual([]);
      }
    });

    it('ディレクトリが 4xx で拒否したら再送せず 2018 で止まり、保存しない（署名は 1 回）', async () => {
      for (const status of [400, 401, 404, 409] as const) {
        const { deps, directory, input, world, calls } = await setup({
          posts: [`status${status}`, 'ok', 'ok'],
        });
        const error = await failure(createPlcPersonaWith(deps, input, FAST));
        expect(error.code).toBe(ErrorCodes.PLC_OPERATION_REJECTED);
        expect(error.context).toMatchObject({ status });
        expect(directory.posts).toHaveLength(1);
        expect(calls.sign).toBe(1);
        expect(await world.personas.listPersonas()).toEqual([]);
      }
    });

    it('408・429・503 は 5xx と同じく再送し、上限まで届かなければ plc_submit_unconfirmed', async () => {
      for (const status of [408, 429, 503] as const) {
        const mode = `status${status}` as const;
        const { deps, directory, input } = await setup({ posts: [mode, mode, mode, mode, mode] });
        const error = await failure(createPlcPersonaWith(deps, input, FAST));
        expect(error.code).toBe(ErrorCodes.DID_NOT_FOUND);
        expect(error.context).toMatchObject({ reason: 'plc_submit_unconfirmed', index: 0 });
        expect(directory.posts).toHaveLength(FAST.submitAttempts);
      }
    });

    it('失われたと見えた送信が実は届いていて、次の送信が 4xx で拒否されても、載っていれば成功する', async () => {
      // 1 回目: 載ったが応答が失われる。再送前の解決は（まだ読めず）404。2 回目の POST は「既にある」で 400（2018）。
      const { deps, directory, input } = await setup({
        posts: ['delivered-then-fail', 'ok'],
        hideGets: 1,
      });
      const { persona } = await createPlcPersonaWith(deps, input, FAST);
      expect(directory.posts).toHaveLength(2);
      expect(persona.method).toBe('plc');
    });

    it('送信が失われていない拒否（最初の送信が 4xx）は、解決せずにそのまま 2018 で止まる', async () => {
      const { deps, directory, input } = await setup({ posts: ['status400'] });
      const error = await failure(createPlcPersonaWith(deps, input, FAST));
      expect(error.code).toBe(ErrorCodes.PLC_OPERATION_REJECTED);
      expect(error.context).toEqual({ status: 400 });
      expect(directory.posts).toHaveLength(1);
    });

    it('最後の送信が届いていれば、諦める前の解決で気づいて成功する', async () => {
      const { deps, directory, input } = await setup({
        posts: ['lost', 'lost', 'delivered-then-fail'],
      });
      const { persona } = await createPlcPersonaWith(deps, input, FAST);
      expect(directory.posts).toHaveLength(3);
      expect(persona.method).toBe('plc');
    });
  });

  describe('事後検証', () => {
    it('送信直後に読めなくても、上限の内側なら待って成功する', async () => {
      const { deps, input } = await setup({ hideGets: 2 });
      const { persona } = await createPlcPersonaWith(deps, input, FAST);
      expect(persona.method).toBe('plc');
    });

    it('回数の上限を超えて読めなければ、DID と index つきのエラーを返し、保存しない', async () => {
      const { deps, input, world, directory } = await setup({ hideGets: 1_000 });
      const error = await failure(createPlcPersonaWith(deps, input, FAST));
      expect(error.code).toBe(ErrorCodes.DID_NOT_FOUND);
      expect(error.context).toMatchObject({ reason: 'plc_post_verification_failed', index: 0 });
      expect(error.context?.did).toBe(directory.didOf());
      expect(await world.personas.listPersonas()).toEqual([]);
    });

    it('総時間の上限でも打ち切る（回数が残っていても）', async () => {
      const { deps, input, directory } = await setup({ hideGets: 1_000 });
      let clock = 0;
      const timing: CreatePlcPersonaTiming = {
        ...FAST,
        verifyAttempts: 1_000,
        intervalMs: 10,
        verifyTotalMs: 35,
        now: () => clock,
        sleep: async (ms) => {
          clock += ms;
        },
      };
      const error = await failure(createPlcPersonaWith(deps, input, timing));
      expect(error.context?.reason).toBe('plc_post_verification_failed');
      // 公開直後の解決（POST のあと 1 回目の検証）から 35ms / 10ms の間隔で、数回で止まる。
      const gets = directory.requests.filter((r) => r.method === 'GET').length;
      expect(gets).toBeGreaterThan(1);
      expect(gets).toBeLessThan(10);
    });

    it('再解決した文書に vericerts が載っていなければ 2010（DID と index つき、保存しない）', async () => {
      const { deps, input, world, directory } = await setup({
        document: (did, data) => documentOf(did, { ...data, verificationMethods: {} }),
      });
      const error = await failure(createPlcPersonaWith(deps, input, FAST));
      expect(error.code).toBe(ErrorCodes.DID_DOC_INVALID);
      expect(error.context).toMatchObject({ reason: 'plc_post_verification_failed', index: 0 });
      expect(error.context?.did).toBe(directory.didOf());
      expect(await world.personas.listPersonas()).toEqual([]);
    });

    it('監査ログの tip が入力と違えば 2010（DID と index つき、保存しない）', async () => {
      const { deps, input, world, directory } = await setup({
        afterApply: async (did, log, rotation) => {
          const tip = parseOperation(log[0]?.operation).data as PlcOperationData;
          const next = await nextOperation(
            did,
            log[0] as LogEntry,
            { ...tip, alsoKnownAs: ['at://alice.example.com'] },
            rotation,
          );
          log.push(entry(did, next, '2026-10-01T01:00:00.000Z'));
        },
      });
      const error = await failure(createPlcPersonaWith(deps, input, FAST));
      expect(error.code).toBe(ErrorCodes.DID_DOC_INVALID);
      expect(error.context).toMatchObject({ reason: 'plc_post_verification_failed', index: 0 });
      expect(error.context?.did).toBe(directory.didOf());
      expect(await world.personas.listPersonas()).toEqual([]);
    });
  });

  describe('保存の失敗と復旧', () => {
    it('保存に失敗したら、DID と index つきのエラーを返し、同じ index の seed 鍵で取り込める（冪等）', async () => {
      const { deps, input, world } = await setup();
      const memory = new MemoryStorage();
      const failing = new PersonaManager(
        world.km,
        {
          get: (key) => memory.get(key),
          list: (prefix) => memory.list(prefix),
          // ペルソナの保存だけ失敗させる（使用済み index の記録は公開の前に成功する）。
          set: async (key, value) => {
            if (key.startsWith('persona/')) {
              throw new Error('disk full');
            }
            await memory.set(key, value);
          },
        },
        createDidKey,
      );
      const error = await failure(
        createPlcPersonaWith({ ...deps, personas: failing }, input, FAST),
      );
      expect(error.context).toMatchObject({ reason: 'plc_persona_not_saved', index: 0 });
      const did = error.context?.did as string;
      expect(did).toMatch(/^did:plc:[a-z2-7]{24}$/);
      expect(await failing.listPersonas()).toEqual([]);

      const recovered = await importPersonaFromDid(deps, {
        did,
        key: { seed: { keyType: 'P-256', index: 0 } },
        kid: `${did}#vericerts`,
        relationship: 'authentication',
      });
      expect(recovered).toMatchObject({ did, index: 0, method: 'plc', keySource: 'seed' });
      await expect(
        importPersonaFromDid(deps, {
          did,
          key: { seed: { keyType: 'P-256', index: 0 } },
          kid: `${did}#vericerts`,
        }),
      ).rejects.toMatchObject({ code: ErrorCodes.PERSONA_ALREADY_EXISTS });
    });
  });

  describe('失敗後の再作成と index', () => {
    /** 承認に渡された index と wallet 鍵（`didKey`）を記録する。 */
    function recordingApprove() {
      const seen: { index: number; didKey: string }[] = [];
      const approve = (request: { index: number; walletKey: { didKey: string } }) => {
        seen.push({ index: request.index, didKey: request.walletKey.didKey });
        return true;
      };
      return { seen, approve };
    }

    it('公開後に失敗したら、再作成は次の index・別の wallet 鍵になる（失敗した index は二度と使わない）', async () => {
      const { deps, input, directory, world } = await setup({ posts: ['lost', 'lost', 'lost'] });
      const { seen, approve } = recordingApprove();
      const error = await failure(createPlcPersonaWith(deps, { ...input, approve }, FAST));
      expect(error.context).toMatchObject({ reason: 'plc_submit_unconfirmed', index: 0 });
      expect(await world.personas.listPersonas()).toEqual([]);

      const retry = await createPlcPersonaWith(deps, { ...input, approve }, FAST);
      expect(retry.persona.index).toBe(1);
      expect(retry.plc.did).not.toBe(error.context?.did);
      expect(seen.map((s) => s.index)).toEqual([0, 1]);
      expect(seen[1]?.didKey).not.toBe(seen[0]?.didKey);
      // 2 回目の公開に載った wallet 鍵は、1 回目と違う。
      const walletKeys = directory.posts.map(
        (post) => (post.verificationMethods as Record<string, string>).vericerts,
      );
      expect(walletKeys.at(-1)).toBe(seen[1]?.didKey);
      expect(walletKeys.at(-1)).not.toBe(seen[0]?.didKey);
    });

    it('事後検証の失敗でも、失敗した index は再作成で使われない', async () => {
      const { deps, input, world } = await setup({ hideGets: 100 });
      const { seen, approve } = recordingApprove();
      const error = await failure(createPlcPersonaWith(deps, { ...input, approve }, FAST));
      expect(error.context).toMatchObject({ reason: 'plc_post_verification_failed', index: 0 });
      const retry = await createPlcPersonaWith(deps, { ...input, approve }, FAST).then(
        () => undefined,
        (e: unknown) => e as VericertsError,
      );
      expect(retry?.context?.index).toBe(1);
      expect(seen.map((s) => s.index)).toEqual([0, 1]);
      expect(await world.personas.listPersonas()).toEqual([]);
    });

    it('公開の前に失敗（承認拒否）したら、再作成は同じ index・同じ wallet 鍵を再利用する', async () => {
      const { deps, input, directory } = await setup();
      const { seen, approve } = recordingApprove();
      const error = await failure(
        createPlcPersonaWith(
          deps,
          {
            ...input,
            approve: (request) => {
              approve(request);
              return false;
            },
          },
          FAST,
        ),
      );
      expect(error.context?.reason).toBe('plc_approval_denied');
      expect(directory.posts).toHaveLength(0);

      const retry = await createPlcPersonaWith(deps, { ...input, approve }, FAST);
      expect(retry.persona.index).toBe(0);
      expect(seen.map((s) => s.index)).toEqual([0, 0]);
      expect(seen[1]?.didKey).toBe(seen[0]?.didKey);
    });
  });

  describe('同時実行', () => {
    it('進行中の作成があれば、後から来た呼び出しは待たずに 2008 で拒否する（何も送らない）', async () => {
      const { deps, directory, input } = await setup();
      const gate = Promise.withResolvers<boolean>();
      const entered = Promise.withResolvers<void>();
      const first = createPlcPersonaWith(
        deps,
        {
          ...input,
          approve: () => {
            entered.resolve();
            return gate.promise;
          },
        },
        FAST,
      );
      await entered.promise;
      const rejected = await failure(createPlcPersonaWith(deps, input, FAST));
      expect(rejected.code).toBe(ErrorCodes.PERSONA_ALREADY_EXISTS);
      expect(rejected.context?.reason).toBe('plc_creation_in_progress');
      expect(directory.requests).toHaveLength(0);
      gate.resolve(true);
      const { persona } = await first;
      expect(persona.index).toBe(0);
      expect(directory.posts).toHaveLength(1);
    });

    it('進行中の作成が失敗しても、解放されて次の作成ができる', async () => {
      const { deps, input } = await setup();
      await failure(createPlcPersonaWith(deps, { ...input, approve: () => false }, FAST));
      const { persona } = await createPlcPersonaWith(deps, input, FAST);
      expect(persona.index).toBe(0);
    });

    it('進行中に createPersona を呼んでも、確保中の index とは別の index になる', async () => {
      const { deps, input, world } = await setup();
      const gate = Promise.withResolvers<boolean>();
      const entered = Promise.withResolvers<void>();
      const pending = createPlcPersonaWith(
        deps,
        {
          ...input,
          approve: () => {
            entered.resolve();
            return gate.promise;
          },
        },
        FAST,
      );
      await entered.promise;
      const other = await world.personas.createPersona();
      expect(other.index).toBe(1);
      gate.resolve(true);
      // 確保中の index 0 の鍵は、別のペルソナに使われていない。
      expect((await pending).persona.index).toBe(0);
    });
  });

  it('公開 API（createPlcPersona）は既定の待ち方で成功する', async () => {
    const { deps, input } = await setup();
    const { persona } = await createPlcPersona(deps, input);
    expect(persona.method).toBe('plc');
  });
});
