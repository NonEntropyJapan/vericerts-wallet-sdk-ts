/**
 * 提示前の RP 認可判定（`authorizeRequestedClaims`）の `presentPIDCredential` / `presentEAACredential` への配線。
 *
 * 固定するのは次の 5 点。
 * 1. 認可スコープ（RP Access Certificate）を持つ JAR の要求は、スコープ外の claim・purpose 不一致・空スコープを
 *    署名・送信の前に `10310` / `10311` で拒否する（VP Token の POST は 0 回）。拒否は元の失敗を投げる前に、
 *    Verifier の `response_uri` へ `error=access_denied` + `state` を 1 回返す。送信が失敗しても投げる失敗は元のまま。
 * 2. スコープ内の要求は従来どおり提示できる。
 * 3. 認可スコープが無い要求（直接形式 / ARF 層のみで信頼した JAR）は、どんな claim を要求しても従来どおり提示できる
 *    （RP Access Certificate を必須にしない）。
 * 4. 判定対象は要求 claim で、開示 claim（`disclosedClaims`）は判定しない（D4）。
 * 5. `presentEAACredential` も同じ入口を通る。
 */

import { describe, expect, test } from 'bun:test';
import { parseSdJwt } from '../../../../credential/sdjwt/sdjwt.js';
import { ErrorCodes, VericertsError } from '../../../../errors.js';
import { PID_VCT } from '../../../../eudi/pid/index.js';
import { spkiToBase64 } from '../../../../trust/arf/__tests__/arf-fixtures.js';
import { parseCertificate } from '../../../../trust/etsi-tsl/index.js';
import { buildArfTrustAnchor } from '../../../jar/__tests__/arf-trust-anchor-fixtures.js';
import { presentEAACredential, presentPIDCredential } from '../present.js';
import {
  buildReferenceRequestURI,
  createJarSubmitStub,
  jarPresentDeps,
  makePresentationJarSigner,
  signPresentationJar,
} from './jar-presentation-fixtures.js';
import {
  createSubmitStub,
  EAA_VCT,
  eaaCredential,
  holderSigner,
  pidCredential,
  presentDeps,
  RESPONSE_URI,
  submittedErrors,
  submittedVpToken,
  submittedVpTokenCalls,
  VERIFIER_CLIENT_ID,
  walletAttestationBuilder,
} from './presentation-fixtures.js';

const SD = 'dc+sd-jwt';

function dcqlFor(vct: string, ...names: string[]): Record<string, unknown> {
  return {
    credentials: [
      {
        id: 'c',
        format: SD,
        meta: { vct_values: [vct] },
        claims: names.map((n) => ({ path: [n] })),
      },
    ],
  };
}

const PID_FAMILY_NAME = `${PID_VCT}:family_name`;

async function failure(run: () => Promise<unknown>): Promise<VericertsError> {
  try {
    await run();
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    return error as VericertsError;
  }
  throw new Error('should have thrown');
}

/** 認可スコープ付き RP Access Certificate で署名した JAR で、PID を提示する。 */
function presentPidWithScope(
  scope: { attributes?: string[]; purposes?: string[]; categories?: string[] },
  jarClaims: Record<string, unknown>,
  disclosed: Parameters<typeof presentPIDCredential>[1] = ['family_name'],
) {
  const verifier = makePresentationJarSigner(scope);
  const stub = createJarSubmitStub(signPresentationJar(verifier, jarClaims));
  const run = () =>
    presentPIDCredential(
      buildReferenceRequestURI(),
      disclosed,
      pidCredential(),
      jarPresentDeps(stub.fetchImpl, verifier.anchors),
    );
  return { stub, run };
}

describe('認可スコープを持つ JAR の要求（TSL 層で信頼）', () => {
  test('スコープ内の claim だけを要求する要求は提示できる', async () => {
    const { stub, run } = presentPidWithScope(
      { attributes: [PID_FAMILY_NAME] },
      { dcql_query: dcqlFor(PID_VCT, 'family_name') },
    );
    await run();
    expect(stub.calls).toHaveLength(1);
    expect(parseSdJwt(submittedVpToken(stub.calls[0])).disclosures.map((d) => d.claimName)).toEqual(
      ['family_name'],
    );
  });

  test('スコープ外の claim を 1 つでも要求すれば 10310 で拒否し、何も送信しない', async () => {
    const { stub, run } = presentPidWithScope(
      { attributes: [PID_FAMILY_NAME] },
      { dcql_query: dcqlFor(PID_VCT, 'family_name', 'birth_date') },
      ['family_name', 'birth_date'],
    );
    const error = await failure(run);
    expect(error.code).toBe(ErrorCodes.RP_ACCESS_SCOPE_VIOLATION);
    expect(error.context).toEqual({ claimPaths: [`${PID_VCT}:birth_date`] });
    expect(submittedVpTokenCalls(stub.calls)).toHaveLength(0);
    // 拒否は Verifier へ access_denied + state（要求の state）で返る。送るのはこの 1 回だけ。
    expect(stub.calls).toEqual([
      { url: RESPONSE_URI, body: 'error=access_denied&state=af0ifjsldkj' },
    ]);
  });

  test('スコープが空（attributes ゼロ）の RP は「スコープ無し」ではなく全 claim 未認可で拒否する', async () => {
    const { stub, run } = presentPidWithScope({}, { dcql_query: dcqlFor(PID_VCT, 'family_name') });
    expect((await failure(run)).code).toBe(ErrorCodes.RP_ACCESS_SCOPE_VIOLATION);
    expect(submittedVpTokenCalls(stub.calls)).toHaveLength(0);
    expect(submittedErrors(stub.calls)).toEqual(['access_denied']);
  });

  test('purpose 不一致は 10311 で拒否し、何も送信しない', async () => {
    const { stub, run } = presentPidWithScope(
      {
        attributes: [PID_FAMILY_NAME],
        purposes: ['identification'],
        categories: ['other'],
      },
      { dcql_query: dcqlFor(PID_VCT, 'family_name'), purpose: 'marketing' },
    );
    expect((await failure(run)).code).toBe(ErrorCodes.RP_ACCESS_PURPOSE_VIOLATION);
    expect(submittedVpTokenCalls(stub.calls)).toHaveLength(0);
    expect(stub.calls).toEqual([
      { url: RESPONSE_URI, body: 'error=access_denied&state=af0ifjsldkj' },
    ]);
  });

  test('証明書が purposes を宣言していて JAR に purpose が無ければ 10311', async () => {
    const { stub, run } = presentPidWithScope(
      { attributes: [PID_FAMILY_NAME], purposes: ['identification'] },
      { dcql_query: dcqlFor(PID_VCT, 'family_name') },
    );
    expect((await failure(run)).code).toBe(ErrorCodes.RP_ACCESS_PURPOSE_VIOLATION);
    expect(submittedVpTokenCalls(stub.calls)).toHaveLength(0);
    expect(submittedErrors(stub.calls)).toEqual(['access_denied']);
  });

  test('エラー応答の送信が失敗しても、投げる失敗は元の 10310 / 10311 のまま（context も同じ）', async () => {
    for (const [scope, claims, code, claimPaths] of [
      [
        { attributes: [PID_FAMILY_NAME] },
        { dcql_query: dcqlFor(PID_VCT, 'family_name', 'birth_date') },
        ErrorCodes.RP_ACCESS_SCOPE_VIOLATION,
        [`${PID_VCT}:birth_date`],
      ],
      [
        { attributes: [PID_FAMILY_NAME], purposes: ['identification'] },
        { dcql_query: dcqlFor(PID_VCT, 'family_name') },
        ErrorCodes.RP_ACCESS_PURPOSE_VIOLATION,
        [PID_FAMILY_NAME],
      ],
    ] as const) {
      const verifier = makePresentationJarSigner(scope);
      const stub = createJarSubmitStub(signPresentationJar(verifier, claims));
      const posts: string[] = [];
      const deps = jarPresentDeps((url, init) => {
        if (init.method === 'POST') {
          posts.push(url);
          return Promise.reject(new Error('connection refused'));
        }
        return stub.fetchImpl(url, init);
      }, verifier.anchors);
      const error = await failure(() =>
        presentPIDCredential(buildReferenceRequestURI(), ['family_name'], pidCredential(), deps),
      );
      expect(error.code).toBe(code);
      expect(error.context).toEqual({ claimPaths });
      expect(posts).toEqual([RESPONSE_URI]);
    }
  });

  test('宣言済みの purpose と一致する要求は提示できる', async () => {
    const { stub, run } = presentPidWithScope(
      { attributes: [PID_FAMILY_NAME], purposes: ['identification'] },
      {
        dcql_query: dcqlFor(PID_VCT, 'family_name'),
        purpose: 'identification',
      },
    );
    await run();
    expect(stub.calls).toHaveLength(1);
  });

  test('D4: 判定対象は要求 claim。要求外の開示 claim（disclosedClaims）は判定しない', async () => {
    const { stub, run } = presentPidWithScope(
      { attributes: [PID_FAMILY_NAME] },
      { dcql_query: dcqlFor(PID_VCT, 'family_name') },
      ['family_name', 'birth_date'],
    );
    await run();
    expect(
      parseSdJwt(submittedVpToken(stub.calls[0]))
        .disclosures.map((d) => d.claimName)
        .sort(),
    ).toEqual(['birth_date', 'family_name']);
  });

  test('presentEAACredential も同じ判定を通る（スコープ外は 10310 で 0 回送信）', async () => {
    const verifier = makePresentationJarSigner({
      attributes: [`${EAA_VCT}:degree`],
    });
    const jar = signPresentationJar(verifier, {
      dcql_query: dcqlFor(EAA_VCT, 'degree', 'institution'),
    });
    const stub = createJarSubmitStub(jar);
    const error = await failure(() =>
      presentEAACredential(
        buildReferenceRequestURI(),
        EAA_VCT,
        [eaaCredential()],
        jarPresentDeps(stub.fetchImpl, verifier.anchors),
      ),
    );
    expect(error.code).toBe(ErrorCodes.RP_ACCESS_SCOPE_VIOLATION);
    expect(error.context).toEqual({ claimPaths: [`${EAA_VCT}:institution`] });
    expect(submittedVpTokenCalls(stub.calls)).toHaveLength(0);
    expect(submittedErrors(stub.calls)).toEqual(['access_denied']);
  });
});

describe('認可スコープが無い要求は従来どおり提示できる（RP Access Certificate を必須にしない）', () => {
  test('直接形式は、DCQL がどんな claim を要求しても提示できる', async () => {
    const stub = createSubmitStub();
    const params = new URLSearchParams({
      response_type: 'vp_token',
      client_id: VERIFIER_CLIENT_ID,
      response_mode: 'direct_post',
      response_uri: RESPONSE_URI,
      nonce: 'n-0S6_WzA2Mj-0123456789',
      state: 'state-123',
      dcql_query: JSON.stringify(dcqlFor(PID_VCT, 'family_name', 'birth_date')),
    });
    await presentPIDCredential(
      `openid4vp://?${params.toString()}`,
      ['family_name', 'birth_date'],
      pidCredential(),
      presentDeps(stub.fetchImpl),
    );
    expect(stub.calls).toHaveLength(1);
  });

  test('ARF 層のみで信頼した JAR は、x5c leaf が認可スコープを持っていても判定されず提示できる', async () => {
    // leaf は空スコープ（`attributes` ゼロ）。TSL 層で信頼していれば全 claim 未認可で拒否される要求。
    const verifier = makePresentationJarSigner({});
    const spki = parseCertificate(verifier.rp.der).spki;
    const arfTrustAnchor = await buildArfTrustAnchor([
      {
        id: VERIFIER_CLIENT_ID,
        role: 'relying-party',
        spki: spkiToBase64(spki),
      },
    ]);
    const stub = createJarSubmitStub(
      signPresentationJar(verifier, {
        dcql_query: dcqlFor(PID_VCT, 'family_name'),
      }),
    );
    await presentPIDCredential(buildReferenceRequestURI(), ['family_name'], pidCredential(), {
      signer: holderSigner(),
      buildWalletAttestation: walletAttestationBuilder(),
      fetchImpl: stub.fetchImpl,
      jarTrust: { trustAnchors: [], arfTrustAnchor },
    });
    expect(stub.calls).toHaveLength(1);
  });
});
