/**
 * `credentialReceived` / `pseudonymDerived` / `consentGranted` の Dashboard ログ記録のテスト。
 *
 * 実 `DashboardLog` + `MemoryStorage` + 実鍵を用いる（モック禁止）。
 * - 3 種が署名付きで永続化され、署名を公開鍵で検証できる。
 * - payload に VC 本体・クレーム値を含めない（識別子・属性**名**・Wallet バージョンのみ）。
 * - 任意メンバ未指定時はプロパティ自体を生やさない（正準 payload の安定）。
 * - `LogFilter.rpIdentifier` は RP を持つ 2 種（`pseudonymDerived` / `consentGranted`）にだけ一致し、
 *   Issuer（`credentialReceived`）には一致しない。
 */

import { describe, expect, it } from 'bun:test';
import { MemoryStorage } from '../../../storage/storage.js';
import { decodeCompactJws, verifyWithJwk } from '../../credential/vc/jws.js';
import { DashboardLog } from '../dashboard-log/dashboard-log.js';
import {
  recordConsentGranted,
  recordCredentialReceived,
  recordPseudonymDerived,
} from '../event-log.js';
import { entryMatchesFilter } from '../log-filter.js';
import { fixedNow, testSigner } from './dashboard-log/dashboard-log-helpers.js';

const SIGNER = testSigner();

function newLog(): DashboardLog {
  return new DashboardLog(new MemoryStorage(), fixedNow('2026-12-14T00:00:00.000Z'));
}

describe('recordCredentialReceived', () => {
  it('署名付きで記録し、Issuer・VC ID・vct のみを持つ', async () => {
    const log = newLog();
    const entry = await recordCredentialReceived(
      log,
      { issuer: 'did:web:issuer.example', credentialIds: ['urn:uuid:1'], vct: 'urn:eudi:pid:1' },
      SIGNER,
    );

    expect(entry.type).toBe('credentialReceived');
    expect(entry.recordedAt).toBe('2026-12-14T00:00:00.000Z');
    expect(entry.payload).toEqual({
      issuer: 'did:web:issuer.example',
      credentialIds: ['urn:uuid:1'],
      vct: 'urn:eudi:pid:1',
    });
    expect(verifyWithJwk('ES256K', decodeCompactJws(entry.signature), SIGNER.publicKeyJwk)).toBe(
      true,
    );
    expect(await log.list()).toHaveLength(1);
  });

  it('任意メンバ未指定ならプロパティ自体を生やさない', async () => {
    const entry = await recordCredentialReceived(newLog(), { issuer: 'did:web:i.example' }, SIGNER);
    expect(Object.keys(entry.payload)).toEqual(['issuer']);
  });

  it('入力に余計なメンバ（クレーム値・VC 本体）があっても payload に載せない', async () => {
    const input = {
      issuer: 'did:web:i.example',
      claims: { family_name: 'Doe' },
      raw: 'eyJ.secret~',
    };
    const entry = await recordCredentialReceived(newLog(), input, SIGNER);
    expect(entry.payload).toEqual({ issuer: 'did:web:i.example' });
  });
});

describe('recordPseudonymDerived', () => {
  it('RP と Pseudonym 識別子を署名付きで記録する', async () => {
    const entry = await recordPseudonymDerived(
      newLog(),
      { clientId: 'https://rp.example', pseudonymRef: 'urn:pseudonym:abc' },
      SIGNER,
    );

    expect(entry.type).toBe('pseudonymDerived');
    expect(entry.payload).toEqual({
      clientId: 'https://rp.example',
      pseudonymRef: 'urn:pseudonym:abc',
    });
    expect(verifyWithJwk('ES256K', decodeCompactJws(entry.signature), SIGNER.publicKeyJwk)).toBe(
      true,
    );
  });
});

describe('recordConsentGranted', () => {
  it('RP・目的・VC ID・開示属性名・Wallet バージョンを記録し、値は含まない', async () => {
    const entry = await recordConsentGranted(
      newLog(),
      {
        rpIdentifier: 'https://rp.example',
        purpose: 'age check',
        credentialIds: ['pid-1'],
        disclosedClaims: ['family_name', 'birthdate'],
        walletVersion: '1.2.3',
      },
      SIGNER,
    );

    expect(entry.type).toBe('consentGranted');
    expect(entry.payload).toEqual({
      rpIdentifier: 'https://rp.example',
      purpose: 'age check',
      credentialIds: ['pid-1'],
      disclosedClaims: ['family_name', 'birthdate'],
      walletVersion: '1.2.3',
    });
    expect(verifyWithJwk('ES256K', decodeCompactJws(entry.signature), SIGNER.publicKeyJwk)).toBe(
      true,
    );
  });

  it('任意メンバ未指定ならプロパティ自体を生やさず、Object.prototype の汚染値も拾わない', async () => {
    const proto = Object.prototype as Record<string, unknown>;
    proto.purpose = 'polluted';
    try {
      const entry = await recordConsentGranted(
        newLog(),
        { rpIdentifier: 'https://rp.example', walletVersion: '1.2.3' },
        SIGNER,
      );
      expect(Object.keys(entry.payload).sort()).toEqual(['rpIdentifier', 'walletVersion']);
    } finally {
      delete proto.purpose;
    }
  });
});

describe('LogFilter.rpIdentifier との整合', () => {
  it('RP を持つ 2 種には一致し、Issuer を持つ credentialReceived には一致しない', async () => {
    const log = newLog();
    const rp = 'https://rp.example';
    const pseudonym = await recordPseudonymDerived(
      log,
      { clientId: rp, pseudonymRef: 'urn:pseudonym:abc' },
      SIGNER,
    );
    const consent = await recordConsentGranted(
      log,
      { rpIdentifier: rp, walletVersion: '1.2.3' },
      SIGNER,
    );
    const received = await recordCredentialReceived(log, { issuer: rp }, SIGNER);

    expect(entryMatchesFilter(pseudonym, { rpIdentifier: rp })).toBe(true);
    expect(entryMatchesFilter(consent, { rpIdentifier: rp })).toBe(true);
    expect(entryMatchesFilter(received, { rpIdentifier: rp })).toBe(false);
  });
});
