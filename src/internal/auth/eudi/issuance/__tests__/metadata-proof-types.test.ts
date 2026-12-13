/**
 * Issuer Metadata の `credential_configurations_supported[id]` の `scope` / `proof_types_supported` の解決
 * （`resolveCredentialScopes` / `resolveCredentialProofTypes`）。
 *
 * 要求対象の id だけを own 限定で読み、告知が無い・形が不正な id は未収載にする（fail-closed にしない）。
 */

import { describe, expect, test } from 'bun:test';
import {
  resolveCredentialProofTypes,
  resolveCredentialScopes,
} from '../metadata-configurations.js';

function metadata(configurations: unknown): object {
  return { credential_configurations_supported: configurations };
}

describe('resolveCredentialScopes', () => {
  test('要求対象の id の scope だけを解決する', () => {
    const resolved = resolveCredentialScopes(
      metadata({ a: { scope: 'scope_a' }, b: { scope: 'scope_b' } }),
      ['a'],
    );
    expect(resolved).toEqual(new Map([['a', 'scope_a']]));
  });

  test.each([
    ['scope が無い', { a: {} }],
    ['scope が非文字列', { a: { scope: 1 } }],
    ['scope が空文字', { a: { scope: '' } }],
    ['id が未収載', {}],
    ['credential_configurations_supported がオブジェクトでない', 'x'],
  ])('%s なら未収載（undefined）', (_label, configurations) => {
    expect(resolveCredentialScopes(metadata(configurations), ['a'])).toBeUndefined();
  });

  test('Object.prototype の汚染値を採らない（own 限定）', () => {
    const proto = Object.prototype as unknown as Record<string, unknown>;
    proto.scope = 'polluted';
    try {
      expect(resolveCredentialScopes(metadata({ a: {} }), ['a'])).toBeUndefined();
    } finally {
      delete proto.scope;
    }
  });
});

describe('resolveCredentialProofTypes', () => {
  test('jwt / attestation の alg と key_attestations_required を読む', () => {
    const resolved = resolveCredentialProofTypes(
      metadata({
        a: {
          proof_types_supported: {
            jwt: {
              proof_signing_alg_values_supported: ['ES256'],
              key_attestations_required: { key_storage: ['iso_18045_high'] },
            },
            attestation: { proof_signing_alg_values_supported: ['ES384'] },
          },
        },
      }),
      ['a'],
    );
    expect(resolved?.get('a')).toEqual({
      jwt: { algs: ['ES256'], keyAttestationsRequired: true },
      attestation: { algs: ['ES384'], keyAttestationsRequired: false },
    });
  });

  test('alg の告知が無い・不正（非配列・非文字列要素・上限超過）なら algs は undefined', () => {
    const resolved = resolveCredentialProofTypes(
      metadata({
        a: { proof_types_supported: { jwt: {} } },
        b: { proof_types_supported: { jwt: { proof_signing_alg_values_supported: 'ES256' } } },
        c: { proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256', 1] } } },
        d: {
          proof_types_supported: {
            jwt: {
              proof_signing_alg_values_supported: Array.from({ length: 33 }, (_, i) => `A${i}`),
            },
          },
        },
      }),
      ['a', 'b', 'c', 'd'],
    );
    for (const id of ['a', 'b', 'c', 'd']) {
      expect(resolved?.get(id)?.jwt).toEqual({ algs: undefined, keyAttestationsRequired: false });
    }
  });

  test('SDK が扱わない proof type は読まない', () => {
    const resolved = resolveCredentialProofTypes(
      metadata({ a: { proof_types_supported: { ldp_vp: {}, jwt: {} } } }),
      ['a'],
    );
    expect(Object.keys(resolved?.get('a') ?? {})).toEqual(['jwt']);
  });

  test('要求対象の id だけを解決し、告知が無い id は未収載', () => {
    const resolved = resolveCredentialProofTypes(
      metadata({
        a: { proof_types_supported: { jwt: {} } },
        b: {},
        c: { proof_types_supported: [] },
      }),
      ['a', 'b', 'c'],
    );
    expect([...(resolved?.keys() ?? [])]).toEqual(['a']);
  });

  test('1 件も解決できなければ undefined', () => {
    expect(resolveCredentialProofTypes(metadata({ a: {} }), ['a'])).toBeUndefined();
    expect(resolveCredentialProofTypes(metadata({ a: {} }), undefined)).toBeUndefined();
  });
});
