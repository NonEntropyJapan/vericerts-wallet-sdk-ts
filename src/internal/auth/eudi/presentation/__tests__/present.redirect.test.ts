/**
 * Verifier の応答に含まれる `redirect_uri` を `onVerifierRedirect` へ渡す（HAIP §5.1 same-device フロー）。
 *
 * 検証内容:
 * - 検証済みの `redirect_uri` を 1 回だけ通知する。通知は送信が成功したあとに呼ぶ。
 * - 未注入でも提示は成功する。`redirect_uri` が無い応答では呼ばない。
 * - 安全でない `redirect_uri` は通知せず 8035（`redirect_uri_unsafe`、送信は 1 回だけ済んでいる）。
 * - `onVerifierRedirect` は関数値の DI として読む（`Object.prototype` 汚染を拾わず、クラスの prototype
 *   メソッドは受理する）。結果の `redirectUri` も own 限定で読む。
 * - `presentEAACredential` でも同じ。
 */

import { afterEach, describe, expect, test } from 'bun:test';
import { VericertsError } from '../../../../errors.js';
import type { SubmitFetchLike } from '../../../oid4vp/oid4vp-post-form.js';
import { presentEAACredential, presentPIDCredential } from '../present.js';
import {
  buildRequestURI,
  EAA_VCT,
  eaaCredential,
  holderSigner,
  pidCredential,
  presentDeps,
  walletAttestationBuilder,
} from './presentation-fixtures.js';

const REDIRECT = 'https://verifier.example.com/done?session=abc';

/** 送信を記録し、`body` を JSON で返す fetch。 */
function respondingFetch(body: unknown): { fetchImpl: SubmitFetchLike; calls: string[] } {
  const calls: string[] = [];
  const fetchImpl: SubmitFetchLike = (url) => {
    calls.push(url);
    return Promise.resolve(
      new Response(JSON.stringify(body), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );
  };
  return { fetchImpl, calls };
}

async function codeAndContext(
  run: () => Promise<unknown>,
): Promise<{ code: string; context: unknown }> {
  try {
    await run();
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    return { code: (error as VericertsError).code, context: (error as VericertsError).context };
  }
  throw new Error('should throw');
}

describe('presentPIDCredential: onVerifierRedirect', () => {
  test('検証済みの redirect_uri を送信後に 1 回だけ通知する', async () => {
    const { fetchImpl, calls } = respondingFetch({ redirect_uri: REDIRECT });
    const seen: { uri: string; submittedBefore: number }[] = [];
    const deps = {
      ...presentDeps(fetchImpl),
      onVerifierRedirect: (uri: string) => {
        seen.push({ uri, submittedBefore: calls.length });
      },
    };
    const vp = await presentPIDCredential(
      buildRequestURI(),
      ['family_name'],
      pidCredential(),
      deps,
    );
    expect(seen).toEqual([{ uri: REDIRECT, submittedBefore: 1 }]);
    expect(vp.verifiableCredential).toHaveLength(1);
  });

  test('非同期の通知を待ってから戻る', async () => {
    const { fetchImpl } = respondingFetch({ redirect_uri: REDIRECT });
    let finished = false;
    const deps = {
      ...presentDeps(fetchImpl),
      onVerifierRedirect: async () => {
        await Promise.resolve();
        finished = true;
      },
    };
    await presentPIDCredential(buildRequestURI(), ['family_name'], pidCredential(), deps);
    expect(finished).toBe(true);
  });

  test('未注入でも提示は成功する（redirect_uri があっても）', async () => {
    const { fetchImpl, calls } = respondingFetch({ redirect_uri: REDIRECT });
    const vp = await presentPIDCredential(
      buildRequestURI(),
      ['family_name'],
      pidCredential(),
      presentDeps(fetchImpl),
    );
    expect(calls).toHaveLength(1);
    expect(vp.holder).toBeString();
  });

  test('redirect_uri の無い応答では通知しない', async () => {
    const { fetchImpl } = respondingFetch({ ok: true });
    let called = 0;
    const deps = {
      ...presentDeps(fetchImpl),
      onVerifierRedirect: () => {
        called += 1;
      },
    };
    await presentPIDCredential(buildRequestURI(), ['family_name'], pidCredential(), deps);
    expect(called).toBe(0);
  });

  test.each([
    'http://verifier.example.com/done',
    'https://10.0.0.1/done',
    'https://user@verifier.example.com/done',
  ])('安全でない redirect_uri（%s）は通知せず 8035（送信は済んでいる）', async (unsafe) => {
    const { fetchImpl, calls } = respondingFetch({ redirect_uri: unsafe });
    let called = 0;
    const deps = {
      ...presentDeps(fetchImpl),
      onVerifierRedirect: () => {
        called += 1;
      },
    };
    const { code, context } = await codeAndContext(() =>
      presentPIDCredential(buildRequestURI(), ['family_name'], pidCredential(), deps),
    );
    expect(code).toBe('8035');
    expect(context).toEqual({ reason: 'redirect_uri_unsafe', presentation: 'submitted' });
    expect(called).toBe(0);
    expect(calls).toHaveLength(1);
  });

  test('クラスの prototype メソッドとして実装された通知は受理し、this は deps になる', async () => {
    const { fetchImpl } = respondingFetch({ redirect_uri: REDIRECT });
    class Host {
      readonly signer = holderSigner();
      readonly buildWalletAttestation = walletAttestationBuilder();
      readonly fetchImpl = fetchImpl;
      readonly seen: string[] = [];
      onVerifierRedirect(uri: string): void {
        this.seen.push(uri);
      }
    }
    const host = new Host();
    await presentPIDCredential(buildRequestURI(), ['family_name'], pidCredential(), host);
    expect(host.seen).toEqual([REDIRECT]);
  });

  test('通知が投げた例外はそのまま伝播する（送信は済んでいる）', async () => {
    const { fetchImpl, calls } = respondingFetch({ redirect_uri: REDIRECT });
    const deps = {
      ...presentDeps(fetchImpl),
      onVerifierRedirect: () => {
        throw new Error('host navigation failed');
      },
    };
    await expect(
      presentPIDCredential(buildRequestURI(), ['family_name'], pidCredential(), deps),
    ).rejects.toThrow('host navigation failed');
    expect(calls).toHaveLength(1);
  });

  describe('Object.prototype 汚染', () => {
    afterEach(() => {
      const proto = Object.prototype as unknown as Record<string, unknown>;
      delete proto.onVerifierRedirect;
      delete proto.redirectUri;
    });

    test('onVerifierRedirect を持たない deps が、汚染された継承値の通知を呼ばない', async () => {
      const polluted: string[] = [];
      (Object.prototype as unknown as Record<string, unknown>).onVerifierRedirect = (uri: string) =>
        polluted.push(uri);
      const { fetchImpl } = respondingFetch({ redirect_uri: REDIRECT });
      await presentPIDCredential(
        buildRequestURI(),
        ['family_name'],
        pidCredential(),
        presentDeps(fetchImpl),
      );
      expect(polluted).toEqual([]);
    });

    test('応答が redirect_uri を持たないとき、汚染された redirectUri へ通知しない', async () => {
      (Object.prototype as unknown as Record<string, unknown>).redirectUri =
        'https://attacker.example.net/steal';
      const { fetchImpl } = respondingFetch({ ok: true });
      const seen: string[] = [];
      const deps = {
        ...presentDeps(fetchImpl),
        onVerifierRedirect: (uri: string) => void seen.push(uri),
      };
      await presentPIDCredential(buildRequestURI(), ['family_name'], pidCredential(), deps);
      expect(seen).toEqual([]);
    });
  });
});

describe('presentEAACredential: onVerifierRedirect', () => {
  test('検証済みの redirect_uri を通知する', async () => {
    const { fetchImpl } = respondingFetch({ redirect_uri: REDIRECT });
    const seen: string[] = [];
    const deps = {
      ...presentDeps(fetchImpl),
      onVerifierRedirect: (uri: string) => void seen.push(uri),
    };
    await presentEAACredential(buildRequestURI(), EAA_VCT, [eaaCredential()], deps);
    expect(seen).toEqual([REDIRECT]);
  });
});
