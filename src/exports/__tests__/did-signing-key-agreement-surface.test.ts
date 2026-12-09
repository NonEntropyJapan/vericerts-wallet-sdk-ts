/**
 * 委任先 DID の `keyAgreement` 確認（`verifyDelegatedKeyAgreement`）の公開エクスポート面。
 *
 * `verifyDelegatedKey` と同じ公開 entry（`src/exports/did-signing.ts`、メインバレル経由）から import できる。
 * 署名用の検証関係の型・既存の委任系の公開関数は変わらない。
 */

import { describe, expect, test } from 'bun:test';
import * as sdk from '../../index.js';
import { verifyDelegatedKeyAgreement as internal } from '../../internal/credential/did-signing/delegation.js';
import * as didSigning from '../did-signing.js';

describe('公開エクスポート: verifyDelegatedKeyAgreement', () => {
  test('did-signing entry とメインバレルから同じ関数として import できる', () => {
    expect(typeof didSigning.verifyDelegatedKeyAgreement).toBe('function');
    expect(didSigning.verifyDelegatedKeyAgreement).toBe(internal);
    expect(sdk.verifyDelegatedKeyAgreement).toBe(didSigning.verifyDelegatedKeyAgreement);
  });

  test('隣の既存の委任系関数は引き続き公開されている', () => {
    expect(sdk.verifyDelegatedKey).toBe(didSigning.verifyDelegatedKey);
    expect(sdk.verifyDelegationControl).toBe(didSigning.verifyDelegationControl);
    expect(sdk.resolveDelegatedSigner).toBe(didSigning.resolveDelegatedSigner);
  });

  test('型 DelegatedKeyAgreementInput / DelegatedKeyAgreementMatch を import できる（SigningRelationship は keyAgreement を含まない）', () => {
    const input: didSigning.DelegatedKeyAgreementInput = {
      delegatedDid: 'did:web:corp.example',
      controllerDid: 'did:key:zPersona',
    };
    const relationship: didSigning.SigningRelationship = 'authentication';
    // @ts-expect-error `keyAgreement` は署名用の検証関係ではない
    const invalid: didSigning.SigningRelationship = 'keyAgreement';
    expect(input.delegatedDid).toBe('did:web:corp.example');
    expect([relationship, invalid]).toHaveLength(2);
  });
});
