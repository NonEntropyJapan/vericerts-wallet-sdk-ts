/**
 * 受領結果から `credentialReceived` の入力を組み立てる関数のテスト。
 *
 * VC の識別子（`jti`）は SD-JWT VC の Issuer-signed JWT から読み、クレーム値・VC 本体は入力に載せない。
 */

import { describe, expect, it } from 'bun:test';
import { base64urlnopad } from '@scure/base';
import type { ReceivedVerifiableCredential } from '../../internal/auth/index.js';
import { receivedCredentialInput, sdJwtReceivedInput } from '../received-log.js';

function sdJwt(payload: Record<string, unknown>): string {
  const encode = (value: unknown): string =>
    base64urlnopad.encode(new TextEncoder().encode(JSON.stringify(value)));
  return `${encode({ alg: 'ES256' })}.${encode(payload)}.c2ln~WyJzYWx0IiwiZmFtaWx5X25hbWUiLCJEb2UiXQ~`;
}

describe('sdJwtReceivedInput', () => {
  it('iss と jti と vct だけを読み、クレーム値は含めない', () => {
    const input = sdJwtReceivedInput(
      sdJwt({ iss: 'did:web:i.example', jti: 'urn:uuid:7', vct: 'urn:eudi:pid:1', _sd: ['x'] }),
      'urn:eudi:pid:1',
    );
    expect(input).toEqual({
      issuer: 'did:web:i.example',
      vct: 'urn:eudi:pid:1',
      credentialIds: ['urn:uuid:7'],
    });
  });

  it('jti が無ければ credentialIds を省く', () => {
    const input = sdJwtReceivedInput(sdJwt({ iss: 'did:web:i.example' }), 'urn:eudi:pid:1');
    expect(Object.keys(input).sort()).toEqual(['issuer', 'vct']);
  });

  it('iss が無い、または raw が無い VC は組み立てに失敗する（記録側が握りつぶしてロガーへ出す）', () => {
    expect(() => sdJwtReceivedInput(sdJwt({ vct: 'x' }), 'x')).toThrow();
    expect(() => sdJwtReceivedInput(undefined, 'x')).toThrow();
  });
});

describe('receivedCredentialInput', () => {
  const base: ReceivedVerifiableCredential = {
    id: 'vc-1',
    type: ['urn:vct:1'],
    issuer: 'https://issuer.example',
    issuanceDate: '2026-01-01T00:00:00.000Z',
    claims: { family_name: 'Doe' },
    raw: 'secret.raw~',
    format: 'sd-jwt',
  };

  it('SD-JWT VC は type[0] を vct として持ち、claims / raw は含めない', () => {
    expect(receivedCredentialInput(base)).toEqual({
      issuer: 'https://issuer.example',
      credentialIds: ['vc-1'],
      vct: 'urn:vct:1',
    });
  });

  it('JWT-VC は vct を持たず、id が無ければ credentialIds も省く', () => {
    const { id: _id, ...noId } = base;
    expect(receivedCredentialInput({ ...noId, format: 'jwt' })).toEqual({
      issuer: 'https://issuer.example',
    });
  });
});
