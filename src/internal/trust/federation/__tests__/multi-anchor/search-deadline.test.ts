/**
 * 探索全体の打ち切り（`deps.timeoutMs` / `deps.signal`）のテスト。
 *
 * 打ち切りの契機は、応答しない取得先（abort されるまで解決しない）で作る。
 */

import { afterEach, describe, expect, it, jest } from 'bun:test';
import { withPollutedPrototypeAsync } from '../../../../__tests__/prototype-pollution.fixtures.js';
import { ErrorCodes, VericertsError } from '../../../../errors.js';
import { createFailOpenWindow } from '../../../../failsafe-policy/index.js';
import { createFederationStatementCache } from '../../cache/statement-cache.js';
import { buildTrustChainWithAnchors } from '../../multi-anchor.js';
import { type BuildTrustChainDeps, buildTrustChain } from '../../trust-chain.js';
import { NOW_SECONDS, nowFn } from '../federation-fixtures.js';
import { anchors, federation, id } from './federation-graph.fixtures.js';

const configUrl = (name: string): string => `${id(name)}/.well-known/openid-federation`;
const subordinateUrl = (parent: string, child: string): string =>
  `${id(parent)}/fetch?sub=${encodeURIComponent(id(child))}`;

/**
 * 打ち切り後に残った処理（すべて microtask）を流し切る。時間を待つのではなく、次の macrotask まで
 * 制御を譲るだけなので結果は実行速度に依存しない。
 */
const drain = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));

/** `leaf` は `i1` / `i2` を経て `a`、`j` を経て `b` に属する。 */
const GRAPH = { leaf: ['i1', 'i2', 'j'], i1: ['a'], i2: ['a'], j: ['b'], a: [], b: [] };

/**
 * `hangAt` の URL だけ abort されるまで応答しない `fetch` にする。`onHang` はその取得の開始時に呼ぶ。
 */
function hanging(hangAt: string, onHang: () => void = () => {}) {
  const base = federation(GRAPH);
  const signals: AbortSignal[] = [];
  const fetchFn = ((input: string, init?: RequestInit) => {
    if (input !== hangAt) {
      return base.deps.fetchFn(input, init);
    }
    base.fetched.push(input);
    const signal = init?.signal as AbortSignal;
    signals.push(signal);
    return new Promise<Response>((_, reject) => {
      signal.addEventListener('abort', () => reject(new Error(hangAt)), { once: true });
      onHang();
    });
  }) as typeof fetch;
  return { deps: { fetchFn, now: nowFn }, fetched: base.fetched, signals, base };
}

async function failureOf(run: Promise<unknown>): Promise<VericertsError> {
  const error = await run.then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(VericertsError);
  return error as VericertsError;
}

/** 打ち切りの失敗が理由の定数だけを持つ（URL・原因を載せない）ことを確かめる。 */
function expectCancelled(error: VericertsError, reason: string): void {
  expect(error.code).toBe(ErrorCodes.FEDERATION_FETCH_FAILED);
  expect(error.context).toEqual({ reason });
  expect(error.cause).toBeUndefined();
}

type Build = (deps: BuildTrustChainDeps) => Promise<unknown>;
const ENTRIES: readonly (readonly [string, Build])[] = [
  ['buildTrustChain', (deps) => buildTrustChain(id('leaf'), id('a'), deps)],
  [
    'buildTrustChainWithAnchors',
    (deps) => buildTrustChainWithAnchors(id('leaf'), anchors('a'), deps),
  ],
];

describe.each(ENTRIES)('%s: 探索全体の打ち切り', (_name, build) => {
  // テストが時間切れになった場合も、偽タイマーを後続へ持ち越さない。
  afterEach(() => {
    jest.useRealTimers();
  });

  it('timeoutMs を超えると進行中の取得を中断して 5011 で終える', async () => {
    // 偽タイマーで、取得が応答待ちになった時点で予算を使い切る（実行速度に依存しない）。予算は
    // 取得 1 件の 10 秒より短くし、打ち切りが探索全体のタイマーから来ることを確かめる。
    jest.useFakeTimers();
    const { deps, fetched, signals } = hanging(subordinateUrl('i1', 'leaf'), () =>
      jest.advanceTimersByTime(8_000),
    );
    expectCancelled(await failureOf(build({ ...deps, timeoutMs: 8_000 })), 'trust_chain_timeout');
    expect(signals.map((signal) => signal.aborted)).toEqual([true]);
    expect(fetched).toEqual([configUrl('leaf'), configUrl('i1'), subordinateUrl('i1', 'leaf')]);
  });

  it('signal の abort で進行中の取得を中断し、残りの authority_hints を取得しない', async () => {
    const controller = new AbortController();
    const { deps, fetched, signals } = hanging(subordinateUrl('i1', 'leaf'), () =>
      controller.abort('https://secret.example.eu'),
    );
    expectCancelled(
      await failureOf(build({ ...deps, signal: controller.signal })),
      'trust_chain_aborted',
    );
    expect(signals.map((signal) => signal.aborted)).toEqual([true]);
    // 中断後の後続処理が残っていれば実行させてから、取得先が増えていないことを確かめる。
    await drain();
    expect(fetched).toEqual([configUrl('leaf'), configUrl('i1'), subordinateUrl('i1', 'leaf')]);
  });

  it('abort を無視する fetchFn でも呼び出しは終了する', async () => {
    const controller = new AbortController();
    const fetchFn = (() => {
      controller.abort();
      return new Promise<Response>(() => {});
    }) as unknown as typeof fetch;
    expectCancelled(
      await failureOf(build({ fetchFn, now: nowFn, signal: controller.signal })),
      'trust_chain_aborted',
    );
  });

  it('abort 済みの signal では何も取得しない', async () => {
    const { deps, fetched } = federation(GRAPH);
    expectCancelled(
      await failureOf(build({ ...deps, signal: AbortSignal.abort() })),
      'trust_chain_aborted',
    );
    expect(fetched).toEqual([]);
  });

  it('タイマーに制御が戻らなくても、予算を超えたら次の取得へ進まない', async () => {
    const { deps, fetched } = federation(GRAPH);
    const fetchFn = ((input: string) => {
      const until = performance.now() + 30;
      while (performance.now() < until) {
        // 同期的に予算を使い切る。
      }
      return deps.fetchFn(input);
    }) as typeof fetch;
    expectCancelled(
      await failureOf(build({ ...deps, fetchFn, timeoutMs: 10 })),
      'trust_chain_timeout',
    );
    await drain();
    expect(fetched).toEqual([configUrl('leaf')]);
  });

  it.each([
    ['timeoutMs', -1],
    ['timeoutMs', 0],
    ['timeoutMs', Number.NaN],
    ['timeoutMs', Number.POSITIVE_INFINITY],
    ['timeoutMs', 2_147_483_648],
    ['timeoutMs', '10'],
    ['timeoutMs', null],
    ['signal', {}],
    ['signal', null],
  ])('不正な %s（%p）は何も取得せず 3002 で拒否する', async (key, value) => {
    const { deps, fetched } = federation(GRAPH);
    const error = await failureOf(build({ ...deps, [key]: value }));
    expect(error.code).toBe(ErrorCodes.VC_SCHEMA_INVALID);
    expect(fetched).toEqual([]);
  });

  it('予算内かつ abort されなければ成立する', async () => {
    const { deps } = federation(GRAPH);
    const chain = await build({
      ...deps,
      timeoutMs: 2_147_483_647,
      signal: new AbortController().signal,
    });
    expect(chain).toMatchObject({ valid: true, trustAnchor: id('a') });
  });

  it('Object.prototype の timeoutMs / signal は読まない', async () => {
    const { deps } = federation(GRAPH);
    const chain = await withPollutedPrototypeAsync(
      { timeoutMs: -1, signal: AbortSignal.abort() },
      () => build(deps),
    );
    expect(chain).toMatchObject({ valid: true });
  });

  it('クラスの getter で公開した signal は効く', async () => {
    const { deps, fetched } = federation(GRAPH);
    class Deps {
      readonly fetchFn = deps.fetchFn;
      readonly now = nowFn;
      get signal(): AbortSignal {
        return AbortSignal.abort();
      }
    }
    expectCancelled(await failureOf(build(new Deps())), 'trust_chain_aborted');
    expect(fetched).toEqual([]);
  });
});

describe('buildTrustChainWithAnchors: 打ち切りと他の失敗', () => {
  it('先の Trust Anchor の失敗に関わらず打ち切りを送出し、後ろの Trust Anchor を探索しない', async () => {
    const controller = new AbortController();
    const { deps, fetched } = hanging(subordinateUrl('b', 'j'), () => controller.abort());
    const error = await failureOf(
      buildTrustChainWithAnchors(id('leaf'), anchors('unrelated', 'b', 'a'), {
        ...deps,
        signal: controller.signal,
      }),
    );
    expectCancelled(error, 'trust_chain_aborted');
    await drain();
    expect(fetched.at(-1)).toBe(subordinateUrl('b', 'j'));
  });
});

describe('打ち切りとキャッシュ・FO-6', () => {
  it('打ち切った取得は negative cache に記憶しない', async () => {
    const statementCache = createFederationStatementCache(() => NOW_SECONDS);
    const controller = new AbortController();
    const { deps, base } = hanging(subordinateUrl('i1', 'leaf'), () => controller.abort());
    await failureOf(
      buildTrustChain(id('leaf'), id('a'), {
        ...deps,
        statementCache,
        signal: controller.signal,
      }),
    );
    await drain();
    const chain = await buildTrustChain(id('leaf'), id('a'), { ...base.deps, statementCache });
    expect(chain.valid).toBe(true);
  });

  it('打ち切りでは stale なキャッシュで通過させず、同意も監査記録も求めない', async () => {
    const statementCache = createFederationStatementCache(() => NOW_SECONDS);
    const controller = new AbortController();
    const { deps, base } = hanging(configUrl('leaf'), () => controller.abort());
    const jwt = base.responses.get(configUrl('leaf')) as string;
    statementCache.set(configUrl('leaf'), jwt, 1, NOW_SECONDS - 100, jwt.length);
    const calls: string[] = [];
    await failureOf(
      buildTrustChain(id('leaf'), id('a'), {
        ...deps,
        statementCache,
        signal: controller.signal,
        failOpenWindow: createFailOpenWindow(),
        requestConsent: () => {
          calls.push('consent');
          return true;
        },
        onPolicyEvent: () => {
          calls.push('audit');
        },
      }),
    );
    await drain();
    expect(calls).toEqual([]);
  });
});
