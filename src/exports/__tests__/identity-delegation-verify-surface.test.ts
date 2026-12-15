/**
 * 委任の検証関数 3 つ（`verifyDelegatedKey` / `verifyDelegationControl` / `verifyDelegatedKeyAgreement`）の
 * `./identity` entry での公開エクスポート面。
 *
 * `./did-signing` とメインバレルと同じ実体を共有する（ルート entry の公開範囲は変えない）。
 * 型のみの名前は実行時に現れないため、変数の注釈で使い、`bun run typecheck` が欠落を検知できる形にする。
 */

import { describe, expect, test } from 'bun:test';
import * as sdk from '../../index.js';
import * as didSigning from '../did-signing.js';
import * as identity from '../identity.js';

describe('公開エクスポート: ./identity の委任検証', () => {
  test('3 つの関数は ./identity・./did-signing・メインバレルで同じ関数', () => {
    expect(typeof identity.verifyDelegatedKey).toBe('function');
    expect(identity.verifyDelegatedKey).toBe(didSigning.verifyDelegatedKey);
    expect(identity.verifyDelegatedKey).toBe(sdk.verifyDelegatedKey);
    expect(typeof identity.verifyDelegationControl).toBe('function');
    expect(identity.verifyDelegationControl).toBe(didSigning.verifyDelegationControl);
    expect(identity.verifyDelegationControl).toBe(sdk.verifyDelegationControl);
    expect(typeof identity.verifyDelegatedKeyAgreement).toBe('function');
    expect(identity.verifyDelegatedKeyAgreement).toBe(didSigning.verifyDelegatedKeyAgreement);
    expect(identity.verifyDelegatedKeyAgreement).toBe(sdk.verifyDelegatedKeyAgreement);
  });

  test('オプションと戻り値の型を ./identity から import でき、メインバレルの型と互換', () => {
    const keyInput: identity.DelegatedKeyInput = {
      delegatedDid: 'did:web:corp.example',
      controllerDid: 'did:key:zPersona',
      relationship: 'assertionMethod' satisfies identity.SigningRelationship,
    };
    const agreementInput: identity.DelegatedKeyAgreementInput = {
      delegatedDid: keyInput.delegatedDid,
      controllerDid: keyInput.controllerDid,
    };
    const basis: identity.DelegationControlBasis = 'capabilityDelegation';
    const budget: identity.DereferenceBudget = didSigning.createDereferenceBudget();
    const sdkKeyInput: sdk.DelegatedKeyInput = keyInput;
    const sdkAgreementInput: sdk.DelegatedKeyAgreementInput = agreementInput;
    const keyMatchOf = (m: identity.DelegatedKeyMatch): identity.DelegationControl => m;
    const agreementMatchOf = (m: identity.DelegatedKeyAgreementMatch): identity.DelegationControl =>
      m;
    expect([sdkKeyInput.delegatedDid, sdkAgreementInput.controllerDid, basis]).toEqual([
      'did:web:corp.example',
      'did:key:zPersona',
      'capabilityDelegation',
    ]);
    expect(budget).toBeDefined();
    expect([typeof keyMatchOf, typeof agreementMatchOf]).toEqual(['function', 'function']);
  });
});
