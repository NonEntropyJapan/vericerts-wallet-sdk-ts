/**
 * DC API の署名付き要求（signed / multisigned）の検証。
 */

import { describe, expect, it } from 'bun:test';
import { ErrorCodes } from '../../../../errors.js';
import { parseDcApiRequest } from '../../../dc-api/index.js';
import { jarClaims, makeJarSigner, signJar } from '../../../jar/__tests__/jar-fixtures.js';
import {
  x509HashClientId,
  x509HashOf,
} from '../../../jar/__tests__/x509-hash/jar-x509-hash-fixtures.js';
import {
  expectRejected,
  jwsJson,
  multisigned,
  NONCE,
  ORIGIN,
  params,
  signed,
} from './dc-api.fixtures.js';

const signer = makeJarSigner();
const other = makeJarSigner();
const trust = { trustAnchors: signer.anchors };
const now = Math.floor(Date.now() / 1000);

describe('parseDcApiRequest: openid4vp-v1-signed', () => {
  it('署名を検証し x509_hash の Verifier を返す（exp は必須でない）', async () => {
    const request = await parseDcApiRequest(signed(signer, { iss: 'ignored' }), trust);
    expect(request.protocol).toBe('openid4vp-v1-signed');
    expect(request.clientId).toBe(x509HashClientId(signer.rp.der));
    expect(request.verifier?.x509Hash).toBe(x509HashOf(signer.rp.der));
    expect(request.origin).toBe(ORIGIN);
  });

  it('署名済み payload の値だけを使い、data に併記された値は読まない', async () => {
    const input = signed(signer);
    const data = { ...(input.data as object), nonce: 'x'.repeat(32), response_mode: 'dc_api.jwt' };
    const request = await parseDcApiRequest({ ...input, data }, trust);
    expect(request.nonce).toBe(NONCE);
    expect(request.responseMode).toBe('dc_api');
  });

  it('expected_origins に無い origin を拒否する', async () => {
    await expectRejected(
      parseDcApiRequest(signed(signer, {}, {}, 'https://attacker.example'), trust),
      'origin_not_expected',
    );
  });

  it.each([
    [undefined],
    [[]],
    [ORIGIN],
    [[ORIGIN, 1]],
  ])('expected_origins が %j の要求を拒否する', async (expected) => {
    await expectRejected(
      parseDcApiRequest(signed(signer, { expected_origins: expected }), trust),
      'invalid_expected_origins',
    );
  });

  it('§5.9.3: origin prefix の client_id を拒否する', async () => {
    await expectRejected(
      parseDcApiRequest(signed(signer, { client_id: `origin:${ORIGIN}` }), trust),
      'origin_client_id_prefix',
    );
  });

  it.each<[Record<string, unknown>, string]>([
    [{ client_id: undefined }, 'missing_client_id'],
    [{ client_id: 'x509_san_dns:verifier.example.com' }, 'unsupported_client_id_prefix'],
    [{ client_id: ORIGIN }, 'unsupported_client_id_prefix'],
    [{ client_id: x509HashClientId(other.rp.der) }, 'jar_x509_hash_mismatch'],
    [{ exp: now - 120 }, 'jar_request_expired'],
    [{ nbf: now + 600 }, 'jar_request_expired'],
    [{ request: 'eyJ.eyJ.sig' }, 'nested_request_object'],
  ])('クレーム %j を拒否する', async (claims, reason) => {
    await expectRejected(parseDcApiRequest(signed(signer, claims), trust), reason);
  });

  it.each<[Record<string, unknown>, string]>([
    [{ typ: undefined }, 'jar_typ_mismatch'],
    [{ typ: 'JWT' }, 'jar_typ_mismatch'],
    [{ alg: 'none' }, 'unsupported_jar_alg'],
    [{ x5c: undefined }, 'missing_x5c'],
  ])('ヘッダ %j を拒否する', async (header, reason) => {
    await expectRejected(parseDcApiRequest(signed(signer, {}, header), trust), reason);
  });

  it('crit を持つ署名を拒否する', async () => {
    await expect(
      parseDcApiRequest(signed(signer, {}, { crit: ['x'], x: 1 }), trust),
    ).rejects.toMatchObject({ code: ErrorCodes.OID4VP_REQUEST_PARSE_FAILED });
  });

  it('payload の改竄を拒否する', async () => {
    const claims = {
      ...jarClaims(),
      ...params({ client_id: x509HashClientId(signer.rp.der), expected_origins: [ORIGIN] }),
    };
    const request = signJar(signer, {
      claims,
      tamperedClaims: { ...claims, expected_origins: ['https://attacker.example'] },
    });
    await expectRejected(
      parseDcApiRequest(
        { protocol: 'openid4vp-v1-signed', data: { request }, origin: ORIGIN },
        trust,
      ),
      'jar_signature_invalid',
    );
  });

  it('Trust Anchor へ到達しない署名者・起点の未設定・不正な now を拒否する', async () => {
    await expectRejected(parseDcApiRequest(signed(other), trust), 'rp_cert_untrusted');
    await expectRejected(parseDcApiRequest(signed(signer)), 'jar_trust_anchors_unconfigured');
    await expectRejected(
      parseDcApiRequest(signed(signer), { ...trust, now: Number.NaN }),
      'invalid_now',
    );
  });

  it('request の無い data を拒否する', async () => {
    await expectRejected(
      parseDcApiRequest({ protocol: 'openid4vp-v1-signed', data: params(), origin: ORIGIN }, trust),
      'missing_request_object',
    );
  });
});

describe('parseDcApiRequest: openid4vp-v1-multisigned', () => {
  it('信頼できる署名を採用し、他の trust framework の署名は読み飛ばす', async () => {
    const request = await parseDcApiRequest(
      multisigned(
        jwsJson([
          { signer: other },
          { signer: other, header: { client_id: 'decentralized_identifier:did:example:1' } },
          { signer },
        ]),
      ),
      trust,
    );
    expect(request.protocol).toBe('openid4vp-v1-multisigned');
    expect(request.clientId).toBe(x509HashClientId(signer.rp.der));
    expect(request.nonce).toBe(NONCE);
  });

  it('使わない署名の crit は要求全体を拒否せず、crit を持つ署名は採用しない', async () => {
    const critical = { crit: ['x'], x: 1 };
    const data = jwsJson([
      { signer: other, header: { client_id: 'openid_federation:https://a.example', ...critical } },
      { signer },
    ]);
    await expect(parseDcApiRequest(multisigned(data), trust)).resolves.toMatchObject({
      clientId: x509HashClientId(signer.rp.der),
    });
    await expectRejected(
      parseDcApiRequest(multisigned(jwsJson([{ signer, header: critical }])), trust),
      'unsupported_critical_header',
    );
  });

  it('expected_origins に無い origin を拒否する', async () => {
    await expectRejected(
      parseDcApiRequest(multisigned(jwsJson([{ signer }]), 'https://attacker.example'), trust),
      'origin_not_expected',
    );
  });

  it('§5.9.3: どれか 1 つの署名が origin prefix なら要求全体を拒否する', async () => {
    await expectRejected(
      parseDcApiRequest(
        multisigned(
          jwsJson([{ signer }, { signer: other, header: { client_id: `origin:${ORIGIN}` } }]),
        ),
        trust,
      ),
      'origin_client_id_prefix',
    );
  });

  it('どの署名も検証できなければ失敗理由を返す', async () => {
    await expectRejected(
      parseDcApiRequest(multisigned(jwsJson([{ signer: other }])), trust),
      'rp_cert_untrusted',
    );
    await expectRejected(
      parseDcApiRequest(
        multisigned(jwsJson([{ signer, header: { client_id: 'x509_san_dns:a.example' } }])),
        trust,
      ),
      'unsupported_client_id_prefix',
    );
    await expectRejected(
      parseDcApiRequest(multisigned(jwsJson([{ signer, header: { typ: undefined } }])), trust),
      'jar_typ_mismatch',
    );
  });

  it('別の payload への署名は通さない', async () => {
    const data = jwsJson([{ signer }]);
    const { payload } = jwsJson([{ signer }], { nonce: 'y'.repeat(32) });
    await expectRejected(
      parseDcApiRequest(multisigned({ ...data, payload }), trust),
      'jar_signature_invalid',
    );
  });

  it('client_id は protected header にだけ置ける', async () => {
    await expectRejected(
      parseDcApiRequest(
        multisigned(jwsJson([{ signer }], { client_id: x509HashClientId(signer.rp.der) })),
        trust,
      ),
      'parameter_outside_protected_header',
    );
    const data = jwsJson([{ signer }]);
    const signatures = [{ ...data.signatures[0], header: { client_id: 'x509_hash:a' } }];
    await expectRejected(
      parseDcApiRequest(multisigned({ ...data, signatures }), trust),
      'parameter_outside_protected_header',
    );
  });

  it('JWS JSON の形でない data を拒否する', async () => {
    const data = jwsJson([{ signer }]);
    const [entry] = data.signatures;
    for (const invalid of [
      { signatures: data.signatures },
      { payload: data.payload },
      { ...data, signatures: [] },
      { ...data, signatures: Array(9).fill(entry) },
      { ...data, payload: '!!!' },
      { ...data, signatures: ['x'] },
      { ...data, signatures: [{ protected: entry?.protected }] },
      { ...data, signatures: [{ ...entry, protected: '!!!' }] },
      // JWS JSON は `data` 自体であり、`data.request` に入れ子にしない。
      { request: data },
    ]) {
      await expectRejected(parseDcApiRequest(multisigned(invalid), trust), 'invalid_jws_json');
    }
  });
});
