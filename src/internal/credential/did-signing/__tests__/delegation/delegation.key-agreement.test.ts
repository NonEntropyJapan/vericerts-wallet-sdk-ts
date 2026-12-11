/**
 * 委任 DID: 委任先 `D` の `keyAgreement` に保持鍵が載っていることの確認（`verifyDelegatedKeyAgreement`）。
 *
 * DIDComm の招待を委任 DID の名義で許す条件（authcrypt の送信者鍵は `from` DID の `keyAgreement` に載る）。
 * `D`（did:web。`did.json` を可変にした実 Resolver、キャッシュなし）の `keyAgreement` に、埋め込み・自文書の参照・
 * 他 DID への参照のどれかで P-256 の保持鍵が載っていれば、その `kid` が返る。`authentication` / `assertionMethod` だけに載る
 * 鍵・controller でない・解決できない場合は失敗する。署名用の検証関係（`SigningRelationship`）は変えない。
 */

import { describe, expect, it } from 'bun:test';
import { ErrorCodes, VericertsError } from '../../../../errors.js';
import type { PublicKeyJwk } from '../../../../identity/did.js';
import {
  resolveDelegatedSigner,
  verifyDelegatedKey,
  verifyDelegatedKeyAgreement,
} from '../../delegation.js';
import { MAX_EXTERNAL_DEREFERENCES } from '../../external-methods.js';
import { SIGNING_RELATIONSHIPS } from '../../key-binding.js';
import { externalKey } from '../fixtures.js';
import {
  DELEGATED_DID,
  type Delegation,
  EMBEDDED_KID,
  failureOf,
  newDelegation,
} from './delegation.fixtures.js';

const AGREEMENT_KID = `${DELEGATED_DID}#agreement-1`;

/** 保持鍵（鍵合意用の P-256）。ペルソナの署名鍵とは別の鍵。 */
const HELD: PublicKeyJwk = externalKey('P-256', 91).publicKeyJwk as PublicKeyJwk;

/** D の `authentication` に載せる別の署名鍵（保持鍵とは無関係）。 */
const OTHER_SIGNING: PublicKeyJwk = externalKey('P-256', 93).publicKeyJwk as PublicKeyJwk;

const method = (id: string, publicKeyJwk: PublicKeyJwk) => ({
  id,
  type: 'JsonWebKey2020',
  controller: DELEGATED_DID,
  publicKeyJwk,
});

async function verify(d: Delegation, held: PublicKeyJwk = HELD) {
  return verifyDelegatedKeyAgreement(
    d.world.resolver,
    { delegatedDid: DELEGATED_DID, controllerDid: d.persona.did },
    held,
  );
}

describe('verifyDelegatedKeyAgreement: 成功', () => {
  it('keyAgreement に埋め込まれた保持鍵の検証メソッドの kid を返す', async () => {
    const d = await newDelegation('P-256', { keyAgreement: [method(AGREEMENT_KID, HELD)] });
    const match = await verify(d);
    expect(match.kid).toBe(AGREEMENT_KID);
    expect(match.basis).toBe('controller');
    expect(match.document.id).toBe(DELEGATED_DID);
  });

  it('keyAgreement が D の verificationMethod を DID URL 参照していても kid を返す', async () => {
    const d = await newDelegation('P-256', {
      verificationMethod: [method(EMBEDDED_KID, OTHER_SIGNING), method(AGREEMENT_KID, HELD)],
      keyAgreement: [AGREEMENT_KID],
    });
    expect((await verify(d)).kid).toBe(AGREEMENT_KID);
  });

  it('keyAgreement が他 DID（ペルソナ）の検証メソッドを参照していても、その DID URL を kid として返す', async () => {
    const d = await newDelegation('P-256');
    d.publish({ keyAgreement: [d.own.kid] });
    const match = await verify(d, d.own.signer.publicKeyJwk);
    expect(match.kid).toBe(d.own.kid);
  });

  it('capabilityDelegation による controller 関係でも成立する', async () => {
    const d = await newDelegation('P-256');
    d.publish({
      controller: [],
      capabilityDelegation: [d.own.kid],
      keyAgreement: [method(AGREEMENT_KID, HELD)],
    });
    const match = await verify(d);
    expect(match.basis).toBe('capabilityDelegation');
    expect(match.kid).toBe(AGREEMENT_KID);
  });

  it('複数の keyAgreement のうち、保持鍵と同じ公開鍵の検証メソッドを選ぶ', async () => {
    const other = externalKey('P-256', 92).publicKeyJwk as PublicKeyJwk;
    const d = await newDelegation('P-256', {
      keyAgreement: [method(`${DELEGATED_DID}#other`, other), method(AGREEMENT_KID, HELD)],
    });
    expect((await verify(d)).kid).toBe(AGREEMENT_KID);
  });
});

describe('verifyDelegatedKeyAgreement: 失敗（fail-closed）', () => {
  it('保持鍵が authentication / assertionMethod にだけ載り keyAgreement に無ければ 2017 relationship_not_granted', async () => {
    const d = await newDelegation('P-256');
    // 既定の D は authentication に保持鍵（ペルソナの鍵）を載せている。keyAgreement は空。
    expect(await failureOf(verify(d, d.own.signer.publicKeyJwk))).toEqual({
      code: ErrorCodes.DID_KEY_MISMATCH,
      reason: 'relationship_not_granted',
    });
    d.publish({
      authentication: [],
      assertionMethod: [EMBEDDED_KID],
      keyAgreement: [],
    });
    expect(await failureOf(verify(d, d.own.signer.publicKeyJwk))).toEqual({
      code: ErrorCodes.DID_KEY_MISMATCH,
      reason: 'relationship_not_granted',
    });
  });

  it('保持鍵が verificationMethod にあるだけで、どの検証関係にも載らなければ 2017 relationship_not_granted', async () => {
    const d = await newDelegation('P-256', {
      verificationMethod: [method(EMBEDDED_KID, OTHER_SIGNING), method(AGREEMENT_KID, HELD)],
      authentication: [EMBEDDED_KID],
    });
    expect((await failureOf(verify(d)))?.reason).toBe('relationship_not_granted');
  });

  it('保持鍵が D のどこにも無ければ 2017 no_matching_verification_method', async () => {
    const d = await newDelegation('P-256', { keyAgreement: [] });
    expect(await failureOf(verify(d))).toEqual({
      code: ErrorCodes.DID_KEY_MISMATCH,
      reason: 'no_matching_verification_method',
    });
  });

  it('keyAgreement に別の鍵だけが載っていれば 2017 no_matching_verification_method', async () => {
    const other = externalKey('P-256', 92).publicKeyJwk as PublicKeyJwk;
    const d = await newDelegation('P-256', { keyAgreement: [method(AGREEMENT_KID, other)] });
    expect((await failureOf(verify(d)))?.reason).toBe('no_matching_verification_method');
  });

  it('ペルソナが D の controller でなければ 2006（keyAgreement に保持鍵があっても成功しない）', async () => {
    const d = await newDelegation('P-256', {
      controller: ['did:key:zSomeoneElse'],
      keyAgreement: [method(AGREEMENT_KID, HELD)],
    });
    expect(await failureOf(verify(d))).toEqual({
      code: ErrorCodes.CONTROLLER_NOT_AUTHORIZED,
      reason: 'not_a_controller',
    });
  });

  it('D が失効（deactivated）していれば 2006', async () => {
    const d = await newDelegation('P-256', {
      deactivated: true,
      keyAgreement: [method(AGREEMENT_KID, HELD)],
    });
    expect(await failureOf(verify(d))).toEqual({
      code: ErrorCodes.CONTROLLER_NOT_AUTHORIZED,
      reason: 'deactivated',
    });
  });

  it('D を解決できなければ、解決の失敗がそのまま伝播する（自分の DID へ縮退しない・2006 / 2017 にならない）', async () => {
    const d = await newDelegation('P-256', { keyAgreement: [method(AGREEMENT_KID, HELD)] });
    const unresolvable = {
      resolve: async () => Promise.reject(new VericertsError(ErrorCodes.DID_NOT_FOUND)),
    };
    expect(
      await failureOf(
        verifyDelegatedKeyAgreement(
          unresolvable,
          { delegatedDid: DELEGATED_DID, controllerDid: d.persona.did },
          HELD,
        ),
      ),
    ).toMatchObject({ code: ErrorCodes.DID_NOT_FOUND });
    // 実 Resolver（did:web の文書が配信されない）でも 2006 / 2017 にはならない。
    for (const key of Object.keys(d.files)) {
      delete d.files[key];
    }
    const failure = await failureOf(verify(d));
    expect(failure?.code).toBeDefined();
    expect([ErrorCodes.CONTROLLER_NOT_AUTHORIZED, ErrorCodes.DID_KEY_MISMATCH]).not.toContain(
      failure?.code,
    );
  });

  it('Resolver が別 DID の文書を返したら 2010 document_id_mismatch', async () => {
    const d = await newDelegation('P-256', { keyAgreement: [method(AGREEMENT_KID, HELD)] });
    const other = await d.world.resolver.resolve(d.persona.did);
    expect(
      await failureOf(
        verifyDelegatedKeyAgreement(
          { resolve: async () => other },
          { delegatedDid: DELEGATED_DID, controllerDid: d.persona.did },
          HELD,
        ),
      ),
    ).toEqual({ code: ErrorCodes.DID_DOC_INVALID, reason: 'document_id_mismatch' });
  });

  it.each([
    ['secp256k1', externalKey('secp256k1', 94).publicKeyJwk],
    ['Ed25519', externalKey('Ed25519', 95).publicKeyJwk],
  ])('保持鍵が P-256 でない（%s）と 1030 で失敗し、D を解決しない', async (_label, jwk) => {
    const d = await newDelegation('P-256', { keyAgreement: [method(AGREEMENT_KID, HELD)] });
    let calls = 0;
    const resolver = {
      resolve: async (did: string) => {
        calls += 1;
        return d.world.resolver.resolve(did);
      },
    };
    expect(
      (
        await failureOf(
          verifyDelegatedKeyAgreement(
            resolver,
            { delegatedDid: DELEGATED_DID, controllerDid: d.persona.did },
            jwk as PublicKeyJwk,
          ),
        )
      )?.code,
    ).toBe(ErrorCodes.UNSUPPORTED_ALGORITHM);
    expect(calls).toBe(0);
  });
});

describe('verifyDelegatedKeyAgreement: 他 DID の検証メソッドへの参照', () => {
  const EXT_DID = 'did:web:ext.example';

  /** `EXT_DID` の文書を返す Resolver（それ以外は実 Resolver）。解決した DID を記録する。 */
  function withExternal(d: Delegation, extDocument: unknown, resolved: string[] = []) {
    return {
      resolved,
      resolve: async (did: string) => {
        resolved.push(did);
        return did === EXT_DID
          ? (extDocument as Awaited<ReturnType<typeof d.world.resolver.resolve>>)
          : d.world.resolver.resolve(did);
      },
    };
  }
  const extDocument = (verificationMethod: unknown[], extra: Record<string, unknown> = {}) => ({
    '@context': ['https://www.w3.org/ns/did/v1'],
    id: EXT_DID,
    verificationMethod,
    ...extra,
  });
  const run = (d: Delegation, resolver: { resolve(did: string): Promise<unknown> }) =>
    verifyDelegatedKeyAgreement(
      resolver as Parameters<typeof verifyDelegatedKeyAgreement>[0],
      { delegatedDid: DELEGATED_DID, controllerDid: d.persona.did },
      HELD,
    );

  it('参照先の検証メソッドの id が相対（#frag）でも、kid は参照先 DID 基準の DID URL になる（D 基準にならない）', async () => {
    const d = await newDelegation('P-256', { keyAgreement: [`${EXT_DID}#ka`] });
    const resolver = withExternal(
      d,
      extDocument([{ id: '#ka', type: 'JsonWebKey2020', controller: EXT_DID, publicKeyJwk: HELD }]),
    );
    expect((await run(d, resolver)).kid).toBe(`${EXT_DID}#ka`);
  });

  it('埋め込み・自文書参照で見つかれば、他 DID を解決しない', async () => {
    const d = await newDelegation('P-256', {
      keyAgreement: [`${EXT_DID}#dead`, method(AGREEMENT_KID, HELD)],
    });
    const resolver = withExternal(d, extDocument([]));
    expect((await run(d, resolver)).kid).toBe(AGREEMENT_KID);
    expect(resolver.resolved).toEqual([DELEGATED_DID]);
  });

  it('無関係な外部参照が解決できなくても、別の外部参照に保持鍵があれば成立する', async () => {
    const dead = 'did:web:dead.example';
    const d = await newDelegation('P-256', { keyAgreement: [`${dead}#x`, `${EXT_DID}#ka`] });
    const resolver = withExternal(
      d,
      extDocument([
        { id: `${EXT_DID}#ka`, type: 'JsonWebKey2020', controller: EXT_DID, publicKeyJwk: HELD },
      ]),
    );
    const failing = {
      resolve: async (did: string) =>
        did === dead
          ? Promise.reject(new VericertsError(ErrorCodes.DID_NOT_FOUND))
          : resolver.resolve(did),
    };
    expect((await run(d, failing)).kid).toBe(`${EXT_DID}#ka`);
  });

  it('どの参照にも保持鍵が無く、外部参照の解決に失敗していれば、その失敗を伝播する（2017 に丸めない）', async () => {
    const dead = 'did:web:dead.example';
    const d = await newDelegation('P-256', { keyAgreement: [`${dead}#x`] });
    const failing = {
      resolve: async (did: string) =>
        did === dead
          ? Promise.reject(new VericertsError(ErrorCodes.DID_NOT_FOUND))
          : d.world.resolver.resolve(did),
    };
    expect(await failureOf(run(d, failing))).toMatchObject({ code: ErrorCodes.DID_NOT_FOUND });
  });

  it('同じ参照先 DID の中で、辿れない参照（存在しない検証メソッド）が先にあっても、後ろの有効な参照で成立する', async () => {
    const d = await newDelegation('P-256', {
      keyAgreement: [`${EXT_DID}#missing`, `${EXT_DID}#ka`],
    });
    const resolver = withExternal(
      d,
      extDocument([
        { id: `${EXT_DID}#ka`, type: 'JsonWebKey2020', controller: EXT_DID, publicKeyJwk: HELD },
      ]),
    );
    expect((await run(d, resolver)).kid).toBe(`${EXT_DID}#ka`);
  });

  it(`外部参照が ${MAX_EXTERNAL_DEREFERENCES} 件を超えるとき、予算内の参照に保持鍵があれば成立し、超えた分は解決しない`, async () => {
    const refs = Array.from(
      { length: MAX_EXTERNAL_DEREFERENCES + 4 },
      (_unused, i) => `did:web:e${i}.example#k`,
    );
    const d = await newDelegation('P-256', { keyAgreement: refs });
    const resolved: string[] = [];
    const resolver = {
      resolve: async (did: string) => {
        resolved.push(did);
        if (did === DELEGATED_DID || did === d.persona.did) {
          return d.world.resolver.resolve(did);
        }
        // e0 だけが保持鍵を持つ。他は存在しない検証メソッドを指す（辿れない）。
        const id = did.replace('did:web:', '').replace('.example', '');
        return extDocument(
          id === 'e0'
            ? [{ id: `${did}#k`, type: 'JsonWebKey2020', controller: did, publicKeyJwk: HELD }]
            : [],
        ) as never as Awaited<ReturnType<typeof d.world.resolver.resolve>>;
      },
    };
    // extDocument の id は EXT_DID 固定なので、e0 の文書 id を合わせる。
    const fixed = {
      resolve: async (did: string) => {
        const doc = (await resolver.resolve(did)) as { id: string };
        return did.startsWith('did:web:e') ? { ...doc, id: did } : doc;
      },
    };
    expect((await run(d, fixed)).kid).toBe('did:web:e0.example#k');
    // controller 関係の判定で 0 件、keyAgreement で予算の上限まで。超えた分は解決しない。
    expect(resolved.filter((did) => did.startsWith('did:web:e'))).toHaveLength(
      MAX_EXTERNAL_DEREFERENCES,
    );
  });

  it(`保持鍵がどこにも無く外部参照が ${MAX_EXTERNAL_DEREFERENCES} 件を超えるときは、最初の失敗（2010 external_method_unresolvable）を返す`, async () => {
    const refs = Array.from({ length: MAX_EXTERNAL_DEREFERENCES + 4 }, () => `${EXT_DID}#nope`);
    const d = await newDelegation('P-256', { keyAgreement: refs });
    const resolver = withExternal(d, extDocument([]));
    expect(await failureOf(run(d, resolver))).toEqual({
      code: ErrorCodes.DID_DOC_INVALID,
      reason: 'external_method_unresolvable',
    });
  });

  it('参照先の検証メソッドの controller が参照先 DID と違えば、その参照では鍵を認めない（2010 external_controller_mismatch）', async () => {
    const d = await newDelegation('P-256', { keyAgreement: [`${EXT_DID}#ka`] });
    const resolver = withExternal(
      d,
      extDocument([
        {
          id: `${EXT_DID}#ka`,
          type: 'JsonWebKey2020',
          controller: 'did:web:other.example',
          publicKeyJwk: HELD,
        },
      ]),
    );
    expect(await failureOf(run(d, resolver))).toEqual({
      code: ErrorCodes.DID_DOC_INVALID,
      reason: 'external_controller_mismatch',
    });
  });

  it('参照先が失効していれば、その参照では鍵を認めない（2010 external_document_deactivated）', async () => {
    const d = await newDelegation('P-256', { keyAgreement: [`${EXT_DID}#ka`] });
    const resolver = withExternal(
      d,
      extDocument(
        [{ id: `${EXT_DID}#ka`, type: 'JsonWebKey2020', controller: EXT_DID, publicKeyJwk: HELD }],
        { deactivated: true },
      ),
    );
    expect(await failureOf(run(d, resolver))).toEqual({
      code: ErrorCodes.DID_DOC_INVALID,
      reason: 'external_document_deactivated',
    });
  });

  it('参照先の検証メソッドが別の鍵なら 2017 no_matching_verification_method', async () => {
    const other = externalKey('P-256', 92).publicKeyJwk as PublicKeyJwk;
    const d = await newDelegation('P-256', { keyAgreement: [`${EXT_DID}#ka`] });
    const resolver = withExternal(
      d,
      extDocument([
        { id: `${EXT_DID}#ka`, type: 'JsonWebKey2020', controller: EXT_DID, publicKeyJwk: other },
      ]),
    );
    expect((await failureOf(run(d, resolver)))?.reason).toBe('no_matching_verification_method');
  });

  it('D の keyAgreement の P-256 でない検証メソッド（Ed25519 の JWK）は読み飛ばし、後ろの P-256 を選ぶ', async () => {
    const x25519 = externalKey('Ed25519', 96).publicKeyJwk;
    const d = await newDelegation('P-256', {
      keyAgreement: [
        {
          id: `${DELEGATED_DID}#x`,
          type: 'JsonWebKey2020',
          controller: DELEGATED_DID,
          publicKeyJwk: x25519,
        },
        method(AGREEMENT_KID, HELD),
      ],
    });
    expect((await verify(d)).kid).toBe(AGREEMENT_KID);
  });

  it('同じ鍵が複数の kid に載っていれば、文書順で先の kid を返す（決定的）', async () => {
    const d = await newDelegation('P-256', {
      keyAgreement: [
        method(`${DELEGATED_DID}#first`, HELD),
        method(`${DELEGATED_DID}#second`, HELD),
      ],
    });
    expect((await verify(d)).kid).toBe(`${DELEGATED_DID}#first`);
  });
});

describe('verifyDelegatedKeyAgreement: キャッシュしない', () => {
  it('呼ぶたびに D を解決し直す: keyAgreement から鍵を外す・controller を外すと次の呼び出しは失敗する', async () => {
    const d = await newDelegation('P-256', { keyAgreement: [method(AGREEMENT_KID, HELD)] });
    let resolves = 0;
    const resolver = {
      resolve: async (did: string) => {
        resolves += 1;
        return d.world.resolver.resolve(did);
      },
    };
    const run = () =>
      verifyDelegatedKeyAgreement(
        resolver,
        { delegatedDid: DELEGATED_DID, controllerDid: d.persona.did },
        HELD,
      );
    expect((await run()).kid).toBe(AGREEMENT_KID);
    expect(resolves).toBe(1);

    d.publish({ keyAgreement: [] });
    expect((await failureOf(run()))?.code).toBe(ErrorCodes.DID_KEY_MISMATCH);
    expect(resolves).toBe(2);

    d.publish({ controller: [], keyAgreement: [method(AGREEMENT_KID, HELD)] });
    expect((await failureOf(run()))?.code).toBe(ErrorCodes.CONTROLLER_NOT_AUTHORIZED);
    expect(resolves).toBe(3);
  });
});

describe('署名経路は変わらない（keyAgreement の鍵は署名に使えない）', () => {
  it('署名用の検証関係は authentication / assertionMethod のまま', () => {
    expect([...SIGNING_RELATIONSHIPS]).toEqual(['authentication', 'assertionMethod']);
  });

  it('ペルソナの鍵が keyAgreement にだけ載る D では、署名鍵の解決（resolveDelegatedSigner）と verifyDelegatedKey は 2017', async () => {
    const d = await newDelegation('P-256', {
      authentication: [],
      assertionMethod: [],
      keyAgreement: [EMBEDDED_KID],
    });
    // keyAgreement で成立する鍵でも、署名の検証関係には載っていないので署名鍵としては選ばれない。
    expect((await verify(d, d.own.signer.publicKeyJwk)).kid).toBe(EMBEDDED_KID);
    for (const relationship of ['authentication', 'assertionMethod'] as const) {
      expect(
        await failureOf(
          verifyDelegatedKey(
            d.world.resolver,
            { delegatedDid: DELEGATED_DID, controllerDid: d.persona.did, relationship },
            d.own.signer.publicKeyJwk,
          ),
        ),
      ).toEqual({ code: ErrorCodes.DID_KEY_MISMATCH, reason: 'relationship_not_granted' });
    }
    expect(
      await failureOf(
        resolveDelegatedSigner(d.world.km, d.persona, {
          delegatedDid: DELEGATED_DID,
          resolver: d.world.resolver,
        }),
      ),
    ).toEqual({ code: ErrorCodes.DID_KEY_MISMATCH, reason: 'relationship_not_granted' });
  });
});
