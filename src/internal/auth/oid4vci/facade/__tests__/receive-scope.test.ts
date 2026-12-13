/**
 * ファサード `receiveCredential` の authorization_code 経路: PAR の `scope`（HAIP 1.0 §4.2 / §4.3）。
 *
 * `scope` は `credential_configuration_ids` の各 id について `opts.scope` > Offer の `scope` >
 * Issuer Metadata の `credential_configurations_supported[id].scope` の順で決める。どこからも取れないときだけ、
 * PAR を送る前に `8010`（`reason: scope_unavailable`）で拒否する（configuration id を scope として送らない）。
 */

import { describe, expect, test } from 'bun:test';
import { ErrorCodes } from '../../../../errors.js';
import { receiveCredential } from '../receive.js';
import {
  AS,
  AS_METADATA_URL,
  asMetadataResponse,
  authorizationCodeDeps,
  buildOfferURI,
  CONFIGURATION_ID,
  CREDENTIAL_URL,
  createStubFetch,
  credentialResponse,
  ISSUER,
  ISSUER_METADATA_URL,
  issuerMetadataResponse,
  PAR_URL,
  parResponse,
  TOKEN_URL,
  tokenResponse,
} from './facade-fixtures.js';

const OTHER_ID = 'urn:eudi:eaa:other:1';

type Configurations = Readonly<Record<string, Readonly<Record<string, unknown>>>>;

/** `credential_configurations_supported` を差し替えた Issuer Metadata で、authorization_code 経路が成功するスタブ。 */
function stubWith(configurations: Configurations) {
  return createStubFetch({
    [ISSUER_METADATA_URL]: () =>
      issuerMetadataResponse({
        authorization_servers: [AS],
        credential_configurations_supported: configurations,
      }),
    [AS_METADATA_URL]: () => asMetadataResponse(),
    [PAR_URL]: parResponse,
    [TOKEN_URL]: tokenResponse(),
    [CREDENTIAL_URL]: credentialResponse,
  });
}

/** `authorization_code` grant の Offer URI。`scope` / 複数 id は引数で足す。 */
function offerURI(extra: { scope?: unknown; ids?: readonly string[] } = {}): string {
  return buildOfferURI({
    credential_issuer: ISSUER,
    credential_configuration_ids: extra.ids ?? [CONFIGURATION_ID],
    grants: { authorization_code: {} },
    ...(extra.scope === undefined ? {} : { scope: extra.scope }),
  });
}

describe('receiveCredential: authorization_code 経路の scope の決定', () => {
  test.each([
    {
      label: 'opts.scope だけ',
      optsScope: 'opts_scope',
      offerScope: undefined,
      metadataScope: undefined,
      expected: 'opts_scope',
    },
    {
      label: 'Offer の scope だけ',
      optsScope: undefined,
      offerScope: 'offer_scope',
      metadataScope: undefined,
      expected: 'offer_scope',
    },
    {
      label: 'Metadata の scope だけ',
      optsScope: undefined,
      offerScope: undefined,
      metadataScope: 'metadata_scope',
      expected: 'metadata_scope',
    },
    {
      label: '3 つ全部あれば opts.scope が勝つ',
      optsScope: 'opts_scope',
      offerScope: 'offer_scope',
      metadataScope: 'metadata_scope',
      expected: 'opts_scope',
    },
    {
      label: 'Offer と Metadata があれば Offer が勝つ',
      optsScope: undefined,
      offerScope: 'offer_scope',
      metadataScope: 'metadata_scope',
      expected: 'offer_scope',
    },
  ])('$label: PAR の scope は $expected', async ({
    optsScope,
    offerScope,
    metadataScope,
    expected,
  }) => {
    const stub = stubWith({
      [CONFIGURATION_ID]: metadataScope === undefined ? {} : { scope: metadataScope },
    });
    await receiveCredential(
      offerURI({ scope: offerScope }),
      authorizationCodeDeps(stub, optsScope === undefined ? {} : { scope: optsScope }),
    );
    const par = stub.formTo(PAR_URL);
    expect(par?.get('scope')).toBe(expected);
    // `authorization_details` による要求は足していない。
    expect(par?.has('authorization_details')).toBe(false);
  });

  test('どこからも scope が取れなければ、PAR を送る前に 8010 scope_unavailable（config id へ倒さない）', async () => {
    const stub = stubWith({ [CONFIGURATION_ID]: {} });
    await expect(receiveCredential(offerURI(), authorizationCodeDeps(stub))).rejects.toMatchObject({
      code: ErrorCodes.TOKEN_REQUEST_FAILED,
      context: { reason: 'scope_unavailable' },
    });
    expect(stub.callTo(PAR_URL)).toBeUndefined();
    expect(stub.callTo(TOKEN_URL)).toBeUndefined();
  });

  test('credential_configurations_supported 自体が無い Metadata でも 8010 scope_unavailable', async () => {
    const stub = createStubFetch({
      [ISSUER_METADATA_URL]: () =>
        issuerMetadataResponse({
          authorization_servers: [AS],
          credential_configurations_supported: undefined,
        }),
      [AS_METADATA_URL]: () => asMetadataResponse(),
      [PAR_URL]: parResponse,
    });
    await expect(receiveCredential(offerURI(), authorizationCodeDeps(stub))).rejects.toMatchObject({
      context: { reason: 'scope_unavailable' },
    });
    expect(stub.callTo(PAR_URL)).toBeUndefined();
  });

  test.each([
    ['空白を含む Metadata の scope', 'a b'],
    ['空文字の Metadata の scope', ''],
    ['非文字列の Metadata の scope', 42],
  ])('%s は使わず 8010 scope_unavailable', async (_label, metadataScope) => {
    const stub = stubWith({ [CONFIGURATION_ID]: { scope: metadataScope } });
    await expect(receiveCredential(offerURI(), authorizationCodeDeps(stub))).rejects.toMatchObject({
      context: { reason: 'scope_unavailable' },
    });
    expect(stub.callTo(PAR_URL)).toBeUndefined();
  });

  test('空白を含む opts.scope / Offer の scope は飛ばして、次の段（Metadata）で決める', async () => {
    const stub = stubWith({ [CONFIGURATION_ID]: { scope: 'metadata_scope' } });
    await receiveCredential(
      offerURI({ scope: 'offer a' }),
      authorizationCodeDeps(stub, { scope: 'opts a' }),
    );
    expect(stub.formTo(PAR_URL)?.get('scope')).toBe('metadata_scope');
  });

  test('複数 id は各 id の scope を重複を除いて連結する', async () => {
    const stub = stubWith({
      [CONFIGURATION_ID]: { scope: 'diploma_scope' },
      [OTHER_ID]: { scope: 'other_scope' },
    });
    await receiveCredential(
      offerURI({ ids: [CONFIGURATION_ID, OTHER_ID, CONFIGURATION_ID] }),
      authorizationCodeDeps(stub),
    );
    expect(stub.formTo(PAR_URL)?.get('scope')).toBe('diploma_scope other_scope');
  });

  test('複数 id が同じ scope を告知していれば 1 回だけ載る', async () => {
    const stub = stubWith({
      [CONFIGURATION_ID]: { scope: 'shared_scope' },
      [OTHER_ID]: { scope: 'shared_scope' },
    });
    await receiveCredential(
      offerURI({ ids: [CONFIGURATION_ID, OTHER_ID] }),
      authorizationCodeDeps(stub),
    );
    expect(stub.formTo(PAR_URL)?.get('scope')).toBe('shared_scope');
  });

  test('複数 id のうち 1 つでも scope が取れなければ PAR 前に拒否する', async () => {
    const stub = stubWith({
      [CONFIGURATION_ID]: { scope: 'diploma_scope' },
      [OTHER_ID]: {},
    });
    await expect(
      receiveCredential(
        offerURI({ ids: [CONFIGURATION_ID, OTHER_ID] }),
        authorizationCodeDeps(stub),
      ),
    ).rejects.toMatchObject({ context: { reason: 'scope_unavailable' } });
    expect(stub.callTo(PAR_URL)).toBeUndefined();
  });

  test('空白を含む Offer の scope は Offer 解析で捨てられ、Metadata の scope が使われる', async () => {
    const stub = stubWith({ [CONFIGURATION_ID]: { scope: 'metadata_scope' } });
    await receiveCredential(offerURI({ scope: 'x y' }), authorizationCodeDeps(stub));
    expect(stub.formTo(PAR_URL)?.get('scope')).toBe('metadata_scope');
  });
});
