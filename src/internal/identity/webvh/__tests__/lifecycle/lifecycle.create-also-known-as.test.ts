/**
 * `createDidWebVh` が `document.alsoKnownAs` を初版 state に引き継ぐことのテスト。
 */

import { describe, expect, it } from 'bun:test';
import { withPollutedPrototype } from '../../../../__tests__/prototype-pollution.fixtures.js';
import { ErrorCodes, VericertsError } from '../../../../errors.js';
import { createDidWebVh } from '../../method-webvh.js';
import { appendSigned, resolveLog, signedGenesis } from '../v1/log-builders.js';
import { generateKey } from '../webvh-fixtures.js';

const ALIASES = ['https://example.org/me', 'did:web:vericerts.io'];
const CONTEXT = ['https://www.w3.org/ns/did/v1'];

describe('createDidWebVh の alsoKnownAs', () => {
  it('指定した alsoKnownAs を順序どおり初版 state に載せ、署名済みログの解決結果にも残る', async () => {
    const { did, genesis } = signedGenesis({
      document: { '@context': CONTEXT, alsoKnownAs: ALIASES } as never,
    });

    expect(genesis.state.alsoKnownAs).toEqual(ALIASES);
    const { document } = await resolveLog(did, [genesis]);
    expect(document.alsoKnownAs).toEqual(ALIASES);
  });

  it('alsoKnownAs 内の {SCID} は他のフィールドと同じく SCID へ置換される', async () => {
    const { did, genesis } = signedGenesis({
      document: {
        '@context': CONTEXT,
        alsoKnownAs: ['did:webvh:{SCID}:alias.example.com'],
      } as never,
    });
    const scid = genesis.parameters.scid;

    expect(genesis.state.alsoKnownAs).toEqual([`did:webvh:${scid}:alias.example.com`]);
    await expect(resolveLog(did, [genesis])).resolves.toBeDefined();
  });

  it('初版の state を引き継いだ更新版も alsoKnownAs を保ったまま解決できる', async () => {
    const { key, did, genesis } = signedGenesis({
      document: { '@context': CONTEXT, alsoKnownAs: ALIASES } as never,
    });
    const second = appendSigned([genesis], key);

    const { document } = await resolveLog(did, [genesis, second]);
    expect(document.alsoKnownAs).toEqual(ALIASES);
  });

  it('alsoKnownAs を指定しなければ state にキーを作らない', () => {
    const key = generateKey();
    for (const document of [undefined, { '@context': CONTEXT } as never]) {
      const { logEntry } = createDidWebVh({
        domain: 'vericerts.io',
        updateKeys: [key.multikey],
        ...(document === undefined ? {} : { document }),
      });
      expect(Object.hasOwn(logEntry.state, 'alsoKnownAs')).toBe(false);
    }
  });

  it('Object.prototype から継承した alsoKnownAs は初版 state に載らない', () => {
    const key = generateKey();
    const { logEntry } = withPollutedPrototype({ alsoKnownAs: ['https://attacker.example'] }, () =>
      createDidWebVh({
        domain: 'vericerts.io',
        updateKeys: [key.multikey],
        document: { '@context': CONTEXT } as never,
      }),
    );
    expect(Object.hasOwn(logEntry.state, 'alsoKnownAs')).toBe(false);
  });

  it.each([
    ['文字列', 'https://example.org/me'],
    ['オブジェクト', { 0: 'https://example.org/me' }],
    ['null', null],
    ['文字列でない要素', ['https://example.org/me', 1]],
    ['null の要素', [null]],
  ])('文字列の配列でない alsoKnownAs（%s）は 2001 で拒否する', (_label, alsoKnownAs) => {
    const key = generateKey();
    expect(() =>
      createDidWebVh({
        domain: 'vericerts.io',
        updateKeys: [key.multikey],
        document: { '@context': CONTEXT, alsoKnownAs } as never,
      }),
    ).toThrow(new VericertsError(ErrorCodes.INVALID_DID));
  });

  it('alsoKnownAs に Art.9 属性を埋め込むと 10601 で止まる', () => {
    const key = generateKey();
    expect(() =>
      createDidWebVh({
        domain: 'vericerts.io',
        updateKeys: [key.multikey],
        document: { '@context': CONTEXT, alsoKnownAs: [{ religion: 'x' }] } as never,
      }),
    ).toThrow(new VericertsError(ErrorCodes.GDPR_SPECIAL_CATEGORY_ON_CHAIN));
  });
});
