/**
 * `submitPresentation` の `walletAttestation`（WUA と WUA-PoP）添付。
 *
 * 値は受領側の `client_assertion` と同じ `<WUA>~<WUA-PoP>`（`buildClientAttestation` の `clientAssertion`）を
 * 1 つの応答パラメータ `wallet_attestation` で運ぶ。`clientAssertionType` は送らない。`direct_post.jwt` では
 * JWE ペイロード内にのみ載り、平文フォームには出ない。`presentation_submission` の送信は従来と変わらない。
 */

import { describe, expect, it } from 'bun:test';
import { withPollutedPrototypeAsync } from '../../../__tests__/prototype-pollution.fixtures.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { type ClientAttestation, WUA_CLIENT_ASSERTION_TYPE } from '../../../eudi/wua/index.js';
import type { SubmitFetchLike } from '../../oid4vp/oid4vp-post-form.js';
import { submitPresentation, WALLET_ATTESTATION_PARAM } from '../../oid4vp/oid4vp-submit.js';
import type { PresentationRequest } from '../../request.js';
import {
  clientMetadata,
  decryptJwe,
  RECIPIENT_SECRET,
  sampleRequest,
} from './direct-post-jwt/direct-post-jwt.fixtures.js';

const ATTESTATION: ClientAttestation = {
  clientAssertion: 'wua.jwt.value~pop.jwt.value',
  clientAssertionType: WUA_CLIENT_ASSERTION_TYPE,
};

const PLAIN_REQUEST: PresentationRequest = {
  responseType: 'vp_token',
  clientId: 'https://verifier.example.com',
  responseMode: 'direct_post',
  responseUri: 'https://verifier.example.com/response',
  nonce: 'n-0S6_WzA2Mj',
  state: 'state-123',
  presentationDefinition: { id: 'pd-1', input_descriptors: [{ id: 'A' }] },
};

async function submitAndCapture(
  request: PresentationRequest,
  options: Parameters<typeof submitPresentation>[2],
): Promise<{ body: string; calls: number }> {
  const seen = { body: '', calls: 0 };
  const fetchImpl: SubmitFetchLike = (_url, init) => {
    seen.body = init.body;
    seen.calls += 1;
    return Promise.resolve(new Response('', { status: 200 }));
  };
  await submitPresentation(request, 'a.b.c', { ...options, fetchImpl });
  return seen;
}

describe('submitPresentation / wallet_attestation', () => {
  it('パラメータ名は wallet_attestation', () => {
    expect(WALLET_ATTESTATION_PARAM).toBe('wallet_attestation');
  });

  it('direct_post: <WUA>~<WUA-PoP> を 1 項目で送り、client_assertion_type は送らない。他の項目は変えない', async () => {
    const plain = new URLSearchParams((await submitAndCapture(PLAIN_REQUEST, {})).body);
    const attested = new URLSearchParams(
      (await submitAndCapture(PLAIN_REQUEST, { walletAttestation: ATTESTATION })).body,
    );

    expect(attested.get('wallet_attestation')).toBe('wua.jwt.value~pop.jwt.value');
    expect(attested.has('client_assertion_type')).toBe(false);
    expect(attested.has('client_assertion')).toBe(false);
    // 添付の有無で、他の項目（vp_token / state / presentation_submission）の値は変わらない。
    expect(plain.has('wallet_attestation')).toBe(false);
    attested.delete('wallet_attestation');
    expect(attested.toString()).toBe(plain.toString());
  });

  it('direct_post.jwt: JWE ペイロード内にのみ載り、平文フォームには response だけ', async () => {
    const request = sampleRequest({ clientMetadata: clientMetadata('ECDH-ES') });
    const { body } = await submitAndCapture(request, { walletAttestation: ATTESTATION });
    const params = new URLSearchParams(body);

    expect([...params.keys()]).toEqual(['response']);
    expect(body).not.toContain('wua.jwt');
    const payload = JSON.parse(
      await decryptJwe(params.get('response') as string, RECIPIENT_SECRET),
    );
    expect(payload.wallet_attestation).toBe('wua.jwt.value~pop.jwt.value');
  });

  it('未指定なら wallet_attestation を送らない（direct_post.jwt も同じ）', async () => {
    const request = sampleRequest({ clientMetadata: clientMetadata('ECDH-ES') });
    const { body } = await submitAndCapture(request, {});
    const payload = JSON.parse(
      await decryptJwe(new URLSearchParams(body).get('response') as string, RECIPIENT_SECRET),
    );
    expect('wallet_attestation' in payload).toBe(false);
  });

  it('clientAssertion が空なら 8035 で、送信しない', async () => {
    const seen = { calls: 0 };
    const fetchImpl: SubmitFetchLike = () => {
      seen.calls += 1;
      return Promise.resolve(new Response('', { status: 200 }));
    };
    const error = await submitPresentation(PLAIN_REQUEST, 'a.b.c', {
      fetchImpl,
      walletAttestation: { ...ATTESTATION, clientAssertion: ' ' },
    }).catch((e: unknown) => e);

    expect(error).toBeInstanceOf(VericertsError);
    expect((error as VericertsError).code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect((error as VericertsError).context).toEqual({ reason: 'invalid_wallet_attestation' });
    expect(seen.calls).toBe(0);
  });

  it('Object.prototype に仕込まれた walletAttestation は添付しない', async () => {
    const { body } = await withPollutedPrototypeAsync(
      { walletAttestation: { clientAssertion: 'attacker~wua', clientAssertionType: 'x' } },
      () => submitAndCapture(PLAIN_REQUEST, {}),
    );
    expect(new URLSearchParams(body).has('wallet_attestation')).toBe(false);
  });
});
