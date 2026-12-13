/**
 * `trusted_authorities`（type `aki`）つきの `dcql_query` に `presentPIDCredential` / `presentEAACredential` が答える
 * 経路の通し検証（HAIP §5 / OID4VP §6.1.1.1）。
 *
 * 保持 VC 原本の JWS ヘッダ `x5c` の AuthorityKeyIdentifier が要求の `values` に合う VC だけが提示対象になり、
 * 合わない VC は送られない。合う VC が無ければ、署名も送信もせず `8035`（`no_matching_credential`、再試行不可）。
 */

import { describe, expect, test } from 'bun:test';
import { base64url } from '@scure/base';
import { parseSdJwt } from '../../../../credential/sdjwt/sdjwt.js';
import { ErrorCodes, VericertsError } from '../../../../errors.js';
import { PID_VCT } from '../../../../eudi/pid/index.js';
import { makeCertificate } from '../../../../trust/etsi-tsl/__tests__/fixtures.js';
import { presentEAACredential, presentPIDCredential } from '../present.js';
import {
  buildSdJwtVc,
  createSubmitStub,
  EAA_VCT,
  PID_CLAIMS,
  presentDeps,
  RESPONSE_URI,
  submittedVpTokenObject,
  VERIFIER_CLIENT_ID,
} from './presentation-fixtures.js';

const AKI_TRUSTED = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
const AKI_OTHER = [0x99, 0x98, 0x97, 0x96];

const b64url = (bytes: readonly number[]): string =>
  base64url.encode(Uint8Array.from(bytes)).replace(/=+$/, '');
const x5cOf = (authorityKeyId: readonly number[]): string[] => [
  Buffer.from(
    makeCertificate({ cn: 'Leaf', kind: 'ec', authorityKeyId: [...authorityKeyId] }).der,
  ).toString('base64'),
];

const EAA_CLAIMS = { degree: 'Laurea Magistrale', institution: 'UniRoma' };
const eaaWithAki = (aki: readonly number[]) => ({
  vct: EAA_VCT,
  claims: EAA_CLAIMS,
  raw: buildSdJwtVc(EAA_VCT, EAA_CLAIMS, { x5c: x5cOf(aki) }),
});
const pidWithAki = (aki: readonly number[]) => ({
  vct: PID_VCT,
  claims: PID_CLAIMS as never,
  raw: buildSdJwtVc(PID_VCT, PID_CLAIMS, { x5c: x5cOf(aki) }),
});

/** aki を要求する `dcql_query` つきの要求 URI。 */
function akiRequestURI(vct: string, extra: Record<string, unknown> = {}): string {
  const params = new URLSearchParams({
    response_type: 'vp_token',
    client_id: VERIFIER_CLIENT_ID,
    response_mode: 'direct_post',
    response_uri: RESPONSE_URI,
    nonce: 'n-0S6_WzA2Mj-0123456789',
    state: 'state-123',
    dcql_query: JSON.stringify({
      credentials: [
        {
          id: 'cred',
          format: 'dc+sd-jwt',
          meta: { vct_values: [vct] },
          trusted_authorities: [{ type: 'aki', values: [b64url(AKI_TRUSTED)] }],
          ...extra,
        },
      ],
    }),
  });
  return `openid4vp://?${params.toString()}`;
}

describe('trusted_authorities（aki）つきの dcql_query への提示', () => {
  test('presentEAACredential: 合う VC だけが送られ、合わない VC は送られない', async () => {
    const stub = createSubmitStub();
    const matching = eaaWithAki(AKI_TRUSTED);
    const other = eaaWithAki(AKI_OTHER);
    await presentEAACredential(
      akiRequestURI(EAA_VCT, { multiple: true }),
      EAA_VCT,
      // 合わない VC を先頭に置いても、候補は合う VC だけ（選択を渡さなくても合う VC が採られる）。
      [other, matching],
      presentDeps(stub.fetchImpl),
    );
    const sent = submittedVpTokenObject(stub.calls[0]).cred as string[];
    expect(sent).toHaveLength(1);
    // 送られた SD-JWT の発行者署名部（x5c を含むヘッダ）が合う VC のものと一致する。
    expect((sent[0] as string).split('~')[0]).toBe(matching.raw.split('~')[0]);
    expect(parseSdJwt(sent[0] as string).issuerJwt).not.toBe(parseSdJwt(other.raw).issuerJwt);
  });

  test('presentPIDCredential: aki に合う PID が、その PID の発行者署名部のまま送られる', async () => {
    const stub = createSubmitStub();
    const matching = pidWithAki(AKI_TRUSTED);
    await presentPIDCredential(
      akiRequestURI(PID_VCT),
      ['family_name'],
      matching,
      presentDeps(stub.fetchImpl),
    );
    const sent = submittedVpTokenObject(stub.calls[0]).cred as string;
    expect(parseSdJwt(sent).issuerJwt).toBe(parseSdJwt(matching.raw).issuerJwt);
  });

  test('presentPIDCredential: 合わない PID だけなら 8035（no_matching_credential・再試行不可）で何も送らない', async () => {
    const stub = createSubmitStub();
    let error: unknown;
    try {
      await presentPIDCredential(
        akiRequestURI(PID_VCT),
        ['family_name'],
        pidWithAki(AKI_OTHER),
        presentDeps(stub.fetchImpl),
      );
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(VericertsError);
    expect((error as VericertsError).code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect((error as VericertsError).context).toEqual({ reason: 'no_matching_credential' });
    expect((error as VericertsError).retriable).toBe(false);
    expect(stub.calls).toHaveLength(0);
  });

  test('presentEAACredential: x5c を持たない VC は aki に合わず 8035 で何も送らない', async () => {
    const stub = createSubmitStub();
    let error: unknown;
    try {
      await presentEAACredential(
        akiRequestURI(EAA_VCT),
        EAA_VCT,
        [{ vct: EAA_VCT, claims: EAA_CLAIMS, raw: buildSdJwtVc(EAA_VCT, EAA_CLAIMS) }],
        presentDeps(stub.fetchImpl),
      );
    } catch (caught) {
      error = caught;
    }
    expect((error as VericertsError).code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect((error as VericertsError).context).toEqual({ reason: 'no_matching_credential' });
    expect((error as VericertsError).retriable).toBe(false);
    expect(stub.calls).toHaveLength(0);
  });
});
