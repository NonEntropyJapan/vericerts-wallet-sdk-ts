/**
 * `receivedCredentialInput`（受領ログの入力の組み立て）の `Object.prototype` 汚染耐性テスト。
 *
 * `received.id` / `issuer` / `type[0]` を鎖読みすると、受領結果に無いメンバを汚染値が埋め、
 * 攻撃者が選んだ識別子が署名付きの `credentialReceived` に載る。EUDI 経路（`sdJwtReceivedInput`）と同じく
 * own プロパティとしてだけ読むことを固定する。
 */

import { describe, expect, it } from 'bun:test';
import { withPollutedPrototype } from '../../../internal/__tests__/prototype-pollution.fixtures.js';
import type { ReceivedVerifiableCredential } from '../../../internal/auth/index.js';
import { receivedCredentialInput } from '../../received-log.js';

const received: ReceivedVerifiableCredential = {
  type: ['urn:vct:1'],
  issuer: 'https://issuer.example',
  issuanceDate: '2026-01-01T00:00:00.000Z',
  claims: {},
  raw: 'raw~',
  format: 'sd-jwt',
};

describe('Object.prototype 汚染下の receivedCredentialInput', () => {
  it('id が無い受領は、汚染された id を credentialIds に載せない', () => {
    const input = withPollutedPrototype({ id: 'attacker-id' }, () =>
      receivedCredentialInput(received),
    );
    expect(input).toEqual({ issuer: 'https://issuer.example', vct: 'urn:vct:1' });
  });

  it('own の id・issuer・type[0] は汚染値より優先される', () => {
    const input = withPollutedPrototype(
      { id: 'attacker-id', issuer: 'https://attacker.example', type: ['urn:attacker'] },
      () => receivedCredentialInput({ ...received, id: 'vc-1' }),
    );
    expect(input).toEqual({
      issuer: 'https://issuer.example',
      credentialIds: ['vc-1'],
      vct: 'urn:vct:1',
    });
  });

  it('issuer が own でない受領は、汚染された issuer を採らず組み立てに失敗する', () => {
    const { issuer: _issuer, ...noIssuer } = received;
    expect(() =>
      withPollutedPrototype({ issuer: 'https://attacker.example' }, () =>
        receivedCredentialInput(noIssuer as ReceivedVerifiableCredential),
      ),
    ).toThrow('received credential has no issuer');
  });
});
