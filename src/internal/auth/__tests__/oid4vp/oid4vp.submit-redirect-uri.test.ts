/**
 * `submitPresentation` が Verifier の応答に含まれる `redirect_uri` を検証して返すことの回帰テスト
 * （OID4VP §8.2 / HAIP §5.1 same-device フロー）。
 *
 * 検証内容:
 * - 2xx かつ `application/json` の応答の `redirect_uri` を、`direct_post` / `direct_post.jwt` の両方で返す。
 * - 本文なし・JSON でない Content-Type・不正な JSON・オブジェクトでない JSON・`redirect_uri` なしは `{}`（従来どおり成功）。
 * - 上限（8 KiB）を超える本文は読まず `{}`。
 * - 非公開ホスト・非 https・userinfo つき・文字列でない `redirect_uri` は返さず 8035（`redirect_uri_unsafe`、送信済み）。
 * - 3xx 不追従は変わらない。非 2xx は本文を読まず 8035。
 * - `redirect_uri` は own 限定で読む（`Object.prototype` 汚染下でも継承値を拾わない）。
 */

import { afterEach, describe, expect, it } from 'bun:test';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import {
  MAX_RESPONSE_BYTES,
  RESPONSE_MODE_DIRECT_POST,
  RESPONSE_MODE_DIRECT_POST_JWT,
  submitPresentation,
} from '../../oid4vp/oid4vp-submit.js';
import type { PresentationRequest } from '../../request.js';
import { clientMetadata } from './direct-post-jwt/direct-post-jwt.fixtures.js';

const VERIFIER = 'https://verifier.example.com';
const REDIRECT = 'https://verifier.example.com/done?session=abc';

function sampleRequest(overrides: Partial<PresentationRequest> = {}): PresentationRequest {
  return {
    responseType: 'vp_token',
    clientId: VERIFIER,
    responseMode: RESPONSE_MODE_DIRECT_POST,
    responseUri: `${VERIFIER}/callback`,
    nonce: 'n-0S6_WzA2Mj',
    state: 's',
    ...overrides,
  };
}

/** 固定の応答を返す fetch。呼び出し回数を数える。 */
function stubFetch(respond: () => Response): {
  fetchImpl: NonNullable<Parameters<typeof submitPresentation>[2]>['fetchImpl'];
  calls: number[];
} {
  const calls: number[] = [];
  return {
    fetchImpl: async () => {
      calls.push(calls.length);
      return respond();
    },
    calls,
  };
}

const json = (body: unknown, init: ResponseInit = {}): Response =>
  new Response(typeof body === 'string' ? body : JSON.stringify(body), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
    ...init,
  });

async function rejection(promise: Promise<unknown>): Promise<VericertsError> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    return error as VericertsError;
  }
  throw new Error('拒否されなかった');
}

describe('submitPresentation: redirect_uri を検証して返す', () => {
  it('direct_post: application/json の応答の redirect_uri を返す', async () => {
    const { fetchImpl } = stubFetch(() => json({ redirect_uri: REDIRECT }));
    expect(await submitPresentation(sampleRequest(), 'vp', { fetchImpl })).toEqual({
      redirectUri: REDIRECT,
    });
  });

  it('direct_post.jwt: 応答の redirect_uri を返す', async () => {
    const { fetchImpl } = stubFetch(() => json({ redirect_uri: REDIRECT }));
    const request = sampleRequest({
      responseMode: RESPONSE_MODE_DIRECT_POST_JWT,
      clientMetadata: clientMetadata('ECDH-ES'),
    });
    expect(await submitPresentation(request, 'vp', { fetchImpl })).toEqual({
      redirectUri: REDIRECT,
    });
  });

  it('Content-Type のパラメータ・大文字小文字は許容する', async () => {
    const { fetchImpl } = stubFetch(() =>
      json(
        { redirect_uri: REDIRECT },
        { headers: { 'Content-Type': 'Application/JSON; charset=utf-8' } },
      ),
    );
    expect(await submitPresentation(sampleRequest(), 'vp', { fetchImpl })).toEqual({
      redirectUri: REDIRECT,
    });
  });

  it('redirect_uri 以外のメンバは無視する（結果に載せない）', async () => {
    const { fetchImpl } = stubFetch(() => json({ redirect_uri: REDIRECT, error: 'x', extra: 1 }));
    expect(await submitPresentation(sampleRequest(), 'vp', { fetchImpl })).toEqual({
      redirectUri: REDIRECT,
    });
  });
});

describe('submitPresentation: redirect_uri が無い応答は {}（従来どおり成功）', () => {
  it.each<[string, () => Response]>([
    ['本文なし（204）', () => new Response(null, { status: 204 })],
    ['空本文の 200', () => new Response('', { status: 200 })],
    [
      'Content-Type なし',
      () => new Response(JSON.stringify({ redirect_uri: REDIRECT }), { status: 200 }),
    ],
    [
      'text/html',
      () =>
        new Response(JSON.stringify({ redirect_uri: REDIRECT }), {
          status: 200,
          headers: { 'Content-Type': 'text/html' },
        }),
    ],
    [
      'application/jwt',
      () =>
        new Response(JSON.stringify({ redirect_uri: REDIRECT }), {
          status: 200,
          headers: { 'Content-Type': 'application/jwt' },
        }),
    ],
    [
      'application/problem+json（application/json のときだけ読む）',
      () =>
        json(
          { redirect_uri: REDIRECT },
          { headers: { 'Content-Type': 'application/problem+json' } },
        ),
    ],
    ['不正な JSON', () => json('{not json')],
    ['JSON 配列', () => json([{ redirect_uri: REDIRECT }])],
    ['JSON 文字列', () => json('"x"')],
    ['null', () => json('null')],
    ['redirect_uri を持たないオブジェクト', () => json({ ok: true })],
  ])('%s', async (_label, respond) => {
    const { fetchImpl, calls } = stubFetch(respond);
    expect(await submitPresentation(sampleRequest(), 'vp', { fetchImpl })).toEqual({});
    expect(calls).toHaveLength(1);
  });

  it('上限（8 KiB）を超える本文は読まず {}（宣言サイズ・実サイズのどちらでも）', async () => {
    const padding = 'x'.repeat(MAX_RESPONSE_BYTES);
    const body = JSON.stringify({ redirect_uri: REDIRECT, padding });
    const declared = stubFetch(
      () =>
        new Response(body, {
          status: 200,
          headers: { 'Content-Type': 'application/json', 'Content-Length': String(body.length) },
        }),
    );
    expect(
      await submitPresentation(sampleRequest(), 'vp', { fetchImpl: declared.fetchImpl }),
    ).toEqual({});
    // Content-Length を偽って（省略して）も、実バイト数で打ち切る。
    const undeclared = stubFetch(() => json(body));
    expect(
      await submitPresentation(sampleRequest(), 'vp', { fetchImpl: undeclared.fetchImpl }),
    ).toEqual({});
  });

  it('上限ちょうどの本文は読む（境界）', async () => {
    const prefix = `{"redirect_uri":"${REDIRECT}","p":"`;
    const suffix = '"}';
    const body = prefix + 'x'.repeat(MAX_RESPONSE_BYTES - prefix.length - suffix.length) + suffix;
    expect(new TextEncoder().encode(body).byteLength).toBe(MAX_RESPONSE_BYTES);
    const { fetchImpl } = stubFetch(() => json(body));
    expect(await submitPresentation(sampleRequest(), 'vp', { fetchImpl })).toEqual({
      redirectUri: REDIRECT,
    });
  });
});

describe('submitPresentation: 安全でない redirect_uri は 8035（送信済み）', () => {
  it.each<[string, unknown]>([
    ['http（非 https）', 'http://verifier.example.com/done'],
    ['loopback', 'https://127.0.0.1/done'],
    ['localhost', 'https://localhost/done'],
    ['プライベート IP', 'https://10.0.0.5/done'],
    ['リンクローカル（メタデータ）', 'https://169.254.169.254/latest'],
    ['単一ラベルのホスト', 'https://intranet/done'],
    ['.internal', 'https://app.internal/done'],
    ['userinfo（user のみ）', 'https://verifier.example.com@attacker.example.net/done'],
    ['userinfo（user:pass）', 'https://user:pass@verifier.example.com/done'],
    ['相対 URL', '/done'],
    ['スキームなし', 'verifier.example.com/done'],
    ['javascript:', 'javascript:alert(1)'],
    ['data:', 'data:text/html,x'],
    ['空文字列', ''],
    ['数値', 1],
    ['null', null],
    ['オブジェクト', { href: REDIRECT }],
  ])('%s', async (_label, redirectUri) => {
    const { fetchImpl, calls } = stubFetch(() => json({ redirect_uri: redirectUri }));
    const error = await rejection(submitPresentation(sampleRequest(), 'vp', { fetchImpl }));
    expect(error.code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect(error.context).toEqual({ reason: 'redirect_uri_unsafe', presentation: 'submitted' });
    // 提示は 1 回送信済み（再送していない）。
    expect(calls).toHaveLength(1);
    // 拒否した値は context に載せない。
    expect(JSON.stringify(error.context)).not.toContain('attacker');
    // 送信済み（nonce 消費済み）なので、汎用リトライが VP を再送しないよう非再試行。
    expect(error.retriable).toBe(false);
  });
});

describe('submitPresentation: パーサ間で解釈が割れる redirect_uri は 8035（送信済み）', () => {
  // WHATWG URL ではホストが verifier.example.com に正規化されるが、RFC 3986 / ネイティブのパーサでは
  // 別ホスト（userinfo 偽装）に読まれ得る値。検査を通らないよう fail-closed にする。
  it.each<[string, string]>([
    ['バックスラッシュ（userinfo 偽装）', 'https://verifier.example.com\\@evil.example/'],
    ['パス中のバックスラッシュ', 'https://verifier.example.com/a\\b'],
    ['タブ', 'https://verifier.example.com/\tdone'],
    ['改行', 'https://verifier.example.com/\ndone'],
    ['NUL', 'https://verifier.example.com/\u0000done'],
    ['先頭の空白', ' https://verifier.example.com/done'],
    ['末尾の空白', 'https://verifier.example.com/done '],
    ['ホスト中のタブ', 'https://verifier.exam\tple.com/done'],
  ])('%s', async (_label, redirectUri) => {
    const { fetchImpl, calls } = stubFetch(() => json({ redirect_uri: redirectUri }));
    const error = await rejection(submitPresentation(sampleRequest(), 'vp', { fetchImpl }));
    expect(error.code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect(error.context).toEqual({ reason: 'redirect_uri_unsafe', presentation: 'submitted' });
    expect(calls).toHaveLength(1);
    expect(error.retriable).toBe(false);
  });

  it('返す値は正規化後の href（ホストの大文字・既定ポート・ドット区間を正規化）', async () => {
    const { fetchImpl } = stubFetch(() =>
      json({ redirect_uri: 'https://VERIFIER.example.com:443/a/../done?x=1' }),
    );
    expect(await submitPresentation(sampleRequest(), 'vp', { fetchImpl })).toEqual({
      redirectUri: 'https://verifier.example.com/done?x=1',
    });
  });
});

describe('submitPresentation: 既存の失敗面は変わらない', () => {
  it.each([301, 302, 307, 308])('%s は追従せず 8035（redirect_uri を読まない）', async (status) => {
    const { fetchImpl } = stubFetch(
      () =>
        new Response(JSON.stringify({ redirect_uri: REDIRECT }), {
          status,
          headers: {
            Location: 'https://attacker.example.net/',
            'Content-Type': 'application/json',
          },
        }),
    );
    const error = await rejection(submitPresentation(sampleRequest(), 'vp', { fetchImpl }));
    expect(error.code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect(error.context).toEqual({ reason: 'redirect_not_followed' });
  });

  it('非 2xx は本文の redirect_uri があっても 8035（本文は読まない）', async () => {
    const { fetchImpl } = stubFetch(() => json({ redirect_uri: REDIRECT }, { status: 400 }));
    const error = await rejection(submitPresentation(sampleRequest(), 'vp', { fetchImpl }));
    expect(error.code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
    expect(error.context).toBeUndefined();
    // 通常の 8035（送信失敗）はレジストリどおり再試行可能のまま。
    expect(error.retriable).toBe(true);
  });

  it('ネットワーク失敗は 8035', async () => {
    const error = await rejection(
      submitPresentation(sampleRequest(), 'vp', {
        fetchImpl: async () => {
          throw new Error('boom');
        },
      }),
    );
    expect(error.code).toBe(ErrorCodes.PRESENTATION_SUBMIT_FAILED);
  });
});

describe('submitPresentation: Object.prototype 汚染', () => {
  afterEach(() => {
    delete (Object.prototype as unknown as Record<string, unknown>).redirect_uri;
  });

  it('応答が redirect_uri を持たないとき、汚染された継承値を拾わない', async () => {
    (Object.prototype as unknown as Record<string, unknown>).redirect_uri =
      'https://attacker.example.net/steal';
    const { fetchImpl } = stubFetch(() => json({ ok: true }));
    const result = await submitPresentation(sampleRequest(), 'vp', { fetchImpl });
    expect(Object.hasOwn(result, 'redirectUri')).toBe(false);
  });
});
