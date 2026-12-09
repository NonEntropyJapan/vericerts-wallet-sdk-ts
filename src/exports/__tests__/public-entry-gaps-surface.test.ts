/**
 * 公開 entry から名前で取れなかった型・関数の公開エクスポート面の回帰テスト。
 *
 * 利用者が型注釈・引数の組み立てに必要とする名前（`WalletOptions` の注入型、`DidApi`、
 * `importMnemonic` のオプション、`verifyDelegationControl` / `inlineExternalMethods` の `budget`、
 * did:webvh の `nextKeyHashes` の値、`matchCredentials` のオプション）を、記載の entry から import できることを固定する。
 *
 * 型のみの名前は実行時に現れない（`bun test` の transpile は型注釈を消去する）。そのため
 * 型は変数の注釈・`satisfies` で実際に使い、`bun run typecheck`（`tsc --noEmit`、`__tests__` 配下も対象）が
 * `TS2305: Module ... has no exported member ...` で欠落を検知できる形にする。
 */

import { describe, expect, test } from 'bun:test';
import * as sdk from '../../index.js';
import { updateKeyHash as internalUpdateKeyHash } from '../../internal/identity/webvh/codec.js';
import {
  createDereferenceBudget,
  type DereferenceBudget,
  type InlineExternalMethodsOptions,
  inlineExternalMethods,
  MAX_EXTERNAL_DEREFERENCES,
} from '../did-signing.js';
import type { MatchCredentialsOptions } from '../experimental.js';
import { updateKeyHash } from '../identity.js';
import type {
  Attributes,
  AttributeValue,
  Counter,
  DidApi,
  Gauge,
  Histogram,
  ImportMnemonicOptions,
  Labels,
  LogAttributes,
  Logger,
  LogValue,
  Metrics,
  Span,
  SpanOptions,
  Tracer,
  WalletOptions,
} from '../wallet.js';

/** 利用者が書く実装: 注入型を名前で注釈して `WalletOptions` に渡す。呼ばれた順を `calls` に残す。 */
function buildInjectedObservability(
  calls: string[],
): Required<Pick<WalletOptions, 'logger' | 'metrics' | 'tracer'>> {
  const counter: Counter = { inc: () => calls.push('counter.inc') };
  const gauge: Gauge = {
    set: () => calls.push('gauge.set'),
    inc: () => calls.push('gauge.inc'),
    dec: () => calls.push('gauge.dec'),
  };
  const histogram: Histogram = { observe: () => calls.push('histogram.observe') };
  const metrics: Metrics = {
    counter: () => counter,
    gauge: () => gauge,
    histogram: () => histogram,
  };
  const span: Span = {
    setAttribute: () => calls.push('span.setAttribute'),
    addEvent: () => calls.push('span.addEvent'),
    recordException: () => calls.push('span.recordException'),
    setStatus: () => calls.push('span.setStatus'),
    end: () => calls.push('span.end'),
  };
  const tracer: Tracer = { startSpan: () => span };
  const logger: Logger = {
    debug: () => calls.push('logger.debug'),
    info: () => calls.push('logger.info'),
    warn: () => calls.push('logger.warn'),
    error: () => calls.push('logger.error'),
    child: () => logger,
  };
  return { logger, metrics, tracer };
}

describe('公開エクスポート: WalletOptions の注入型（./wallet entry）', () => {
  test('Logger / LogAttributes / LogValue を名前で注釈して WalletOptions.logger に渡せる', () => {
    const calls: string[] = [];
    const { logger } = buildInjectedObservability(calls);
    const value: LogValue = 'sdk.test';
    const attrs: LogAttributes = { component: value, n: 1 };
    logger.child(attrs).info('hello', attrs);
    expect(calls).toEqual(['logger.info']);
  });

  test('Metrics / Counter / Gauge / Histogram / Labels を名前で注釈して WalletOptions.metrics に渡せる', () => {
    const calls: string[] = [];
    const { metrics } = buildInjectedObservability(calls);
    const labels: Labels = { method: 'key' };
    metrics.counter('c', labels).inc();
    metrics.gauge('g', labels).set(1);
    metrics.histogram('h', labels).observe(1);
    expect(calls).toEqual(['counter.inc', 'gauge.set', 'histogram.observe']);
  });

  test('Tracer / Span / SpanOptions / Attributes / AttributeValue を名前で注釈して WalletOptions.tracer に渡せる', () => {
    const calls: string[] = [];
    const { tracer } = buildInjectedObservability(calls);
    const value: AttributeValue = 'v';
    const attributes: Attributes = { k: value };
    const opts: SpanOptions = { attributes };
    const span = tracer.startSpan('sdk.test', opts);
    span.setAttribute('k', value);
    span.end();
    expect(calls).toEqual(['span.setAttribute', 'span.end']);
  });

  test('DidApi を名前で受けられる（Wallet が継承する DID 操作を型で参照できる）', () => {
    const api = {
      createDID: async () => ({ id: 'did:key:z' }),
      resolveDID: async () => ({ id: 'did:key:z' }),
    } as unknown as DidApi;
    expect([typeof api.createDID, typeof api.resolveDID]).toEqual(['function', 'function']);
  });

  test('ImportMnemonicOptions を名前で組み立てられる', () => {
    const opts: ImportMnemonicOptions = { persistPassword: 'pw' };
    expect(opts.persistPassword).toBe('pw');
  });
});

describe('公開エクスポート: DereferenceBudget / createDereferenceBudget（./did-signing entry）', () => {
  test('createDereferenceBudget は MAX_EXTERNAL_DEREFERENCES 件の新しい予算を返し、呼び出しごとに独立する', () => {
    const a = createDereferenceBudget();
    const b = createDereferenceBudget();
    expect(a).toEqual({ remaining: MAX_EXTERNAL_DEREFERENCES });
    a.remaining -= 1;
    expect(b.remaining).toBe(MAX_EXTERNAL_DEREFERENCES);
  });

  test('メインバレルからも同じ実体を取れ、inlineExternalMethods の budget オプションに渡せる', () => {
    expect(sdk.createDereferenceBudget).toBe(createDereferenceBudget);
    const budget: DereferenceBudget = createDereferenceBudget();
    const options: InlineExternalMethodsOptions = { budget };
    expect(options.budget?.remaining).toBe(MAX_EXTERNAL_DEREFERENCES);
  });

  test('外部参照が無い文書では inlineExternalMethods に渡した予算を消費しない', async () => {
    const budget = createDereferenceBudget();
    const resolver = {
      resolve: async () => {
        throw new Error('参照が無ければ解決しない');
      },
    };
    const document = { id: 'did:example:alice', authentication: [] };
    await inlineExternalMethods(resolver as never, document as never, 'authentication', { budget });
    expect(budget.remaining).toBe(MAX_EXTERNAL_DEREFERENCES);
  });
});

describe('公開エクスポート: updateKeyHash（./identity entry）', () => {
  test('nextKeyHashes の値を作る関数として identity entry とメインバレルから同じ実体で取れる', () => {
    expect(typeof updateKeyHash).toBe('function');
    expect(sdk.updateKeyHash).toBe(updateKeyHash);
    expect(updateKeyHash).toBe(internalUpdateKeyHash);
  });

  test('同じ Multikey には同じハッシュ、異なる Multikey には異なるハッシュを返す', () => {
    const k1 = 'z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
    const k2 = 'z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH';
    const h1 = updateKeyHash(k1);
    expect(h1.length).toBeGreaterThan(0);
    expect(updateKeyHash(k1)).toBe(h1);
    expect(updateKeyHash(k2)).not.toBe(h1);
  });
});

describe('公開エクスポート: MatchCredentialsOptions（./experimental entry）', () => {
  test('PresentationRequestOptions の別名として名前で組み立てられる', () => {
    const opts: MatchCredentialsOptions = {};
    expect(opts).toEqual({});
  });
});
