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
import type {
  EvmSendRequest as SdkEvmSendRequest,
  EvmTxEstimate as SdkEvmTxEstimate,
  EvmTxParams as SdkEvmTxParams,
} from '../../index.js';
import * as sdk from '../../index.js';
import { updateKeyHash as internalUpdateKeyHash } from '../../internal/identity/webvh/codec.js';
import type { EvmCallSource, EvmSendRequest, EvmTxEstimate, EvmTxParams } from '../asset.js';
import type { SubmitPresentationOptions } from '../auth.js';
import type { LimitDisclosure, TypeMetadataSchemaSource } from '../credential.js';
import {
  createDereferenceBudget,
  type DereferenceBudget,
  type InlineExternalMethodsOptions,
  inlineExternalMethods,
  MAX_EXTERNAL_DEREFERENCES,
} from '../did-signing.js';
import type { UnpackMessageOptions } from '../didcomm.js';
import type { JarFederationTrustAnchorOption as EudiJarFederationTrustAnchorOption } from '../experimental/eudi.js';
import type {
  DpopProofContext,
  DpopProofFactory,
  JarFederationTrustAnchorOption,
  MatchCredentialsOptions,
} from '../experimental.js';
import type { DashboardLogTailAnchor } from '../gdpr.js';
import type {
  AttributeChangeEvent,
  DidPkhAccount,
  Erc1056EventSource,
  Erc1056Events,
  IpidGatewayConfig,
  IpidIdKind,
  MethodEthrOptions,
  OwnerChangeEvent,
  RelationshipKey,
  WebVhCreateDocument,
  WebVhCreateOptions,
  WebVhCreateResult,
  WebVhLogEntry,
  WebVhParameters,
  WebVhProof,
  WebVhUpdateOptions,
  WebVhWitnessParameter,
} from '../identity.js';
import { updateKeyHash } from '../identity.js';
import type { RandomBytes } from '../issuer.js';
import type {
  AltNames,
  CaConstraints,
  NameConstraints,
  NamingConstraints,
  StatementConstraints,
  Subtrees,
} from '../trust.js';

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

// ---- 突合（`dist/**/*.d.ts` の機械走査）で見つかった、公開シグネチャに現れるのに名前で取れなかった型 ----
//
// 型は実際の値の注釈・実装の戻り値として使い、`bun run typecheck` が欠落を `TS2305` で検知する。
// 型が公開 entry から取れないと、利用者は注入点（`EvmCallSource` / `Erc1056EventSource` / `StatusListManager.restore`）の
// 実装や、オプション引数・戻り値の注釈を書けない。

describe('公開エクスポート: シグネチャに現れる型（突合で追加）', () => {
  test('./asset: EvmCallSource の実装を EvmSendRequest / EvmTxParams / EvmTxEstimate で注釈して書ける（メインバレルからも取れる）', async () => {
    const estimate: SdkEvmTxEstimate = { to: '0x'.padEnd(42, '0'), data: '0x', value: 0n };
    const params: EvmTxParams = { nonce: 1, gasLimit: 21_000n, gasPrice: 1n };
    const sameParams: SdkEvmTxParams = params;
    const sent: SdkEvmSendRequest[] = [];
    const source: Pick<EvmCallSource, 'send' | 'fetchTxParams'> = {
      fetchTxParams: async (_chainId: number, _from: string, tx: EvmTxEstimate) => {
        expect(tx).toEqual(estimate);
        return params;
      },
      send: async (request: EvmSendRequest) => {
        sent.push(request);
        return '0xhash';
      },
    };
    expect(await source.fetchTxParams(1, '0xfrom', estimate)).toBe(sameParams);
    await source.send({ chainId: 1, rawTransaction: '0x01' } satisfies EvmSendRequest);
    expect(sent).toEqual([{ chainId: 1, rawTransaction: '0x01' }]);
  });

  test('./identity: Erc1056EventSource の戻り値を Erc1056Events / OwnerChangeEvent / AttributeChangeEvent で組み立てられる', async () => {
    const owner: OwnerChangeEvent = { owner: '0xowner', blockNumber: 1, logIndex: 0 };
    const attribute: AttributeChangeEvent = {
      name: 'did/pub/Secp256k1/veriKey/hex',
      value: '0x00',
      validTo: 0,
      blockNumber: 2,
      logIndex: 1,
    };
    const events: Erc1056Events = { ownerChanges: [owner], attributeChanges: [attribute] };
    const source: Erc1056EventSource = { fetchEvents: async () => events } as Erc1056EventSource;
    expect(await source.fetchEvents(1, '0xidentity')).toEqual(events);
  });

  test('./identity: did:pkh / did:ipid / did:ethr / did:webvh の入力・出力型を名前で注釈できる', () => {
    const account: DidPkhAccount = { chainId: '1', address: `0x${'a'.repeat(40)}` };
    const kind: IpidIdKind = 'cid';
    const relationship: RelationshipKey = 'assertionMethod';
    const ethrOptions: MethodEthrOptions | undefined = undefined;
    const ipidConfig: IpidGatewayConfig | undefined = undefined;
    const webvh: [
      WebVhCreateOptions | undefined,
      WebVhCreateDocument | undefined,
      WebVhCreateResult | undefined,
      WebVhUpdateOptions | undefined,
      WebVhLogEntry | undefined,
      WebVhParameters | undefined,
      WebVhWitnessParameter | undefined,
      WebVhProof | undefined,
    ] = [undefined, undefined, undefined, undefined, undefined, undefined, undefined, undefined];
    expect([account.chainId, kind, relationship, ethrOptions, ipidConfig, webvh.length]).toEqual([
      '1',
      'cid',
      'assertionMethod',
      undefined,
      undefined,
      8,
    ]);
  });

  test('./credential: LimitDisclosure / TypeMetadataSchemaSource を名前で注釈できる', () => {
    const limit: LimitDisclosure = 'required';
    const sources: TypeMetadataSchemaSource[] = [];
    expect([limit, sources]).toEqual(['required', []]);
  });

  test('./issuer: RandomBytes で StatusListManager.restore に注入する乱数源を注釈できる', () => {
    const randomBytes: RandomBytes = (length) => new Uint8Array(length).fill(7);
    expect(randomBytes(3)).toEqual(new Uint8Array([7, 7, 7]));
  });

  test('./trust: X.509 / OIDF 制約型（ParsedCertificate / EntityStatement の構成要素）を名前で注釈できる', () => {
    const subtrees: Subtrees | undefined = undefined;
    const typed: [
      CaConstraints | undefined,
      NameConstraints | undefined,
      AltNames | undefined,
      StatementConstraints | undefined,
      NamingConstraints | undefined,
    ] = [undefined, undefined, undefined, undefined, undefined];
    expect([subtrees, typed.length]).toEqual([undefined, 5]);
  });

  test('./auth・./didcomm・./gdpr・./experimental: オプション・コールバック型を名前で注釈できる', () => {
    const optionTypes: [
      SubmitPresentationOptions | undefined,
      UnpackMessageOptions | undefined,
      DashboardLogTailAnchor | undefined,
      DpopProofContext | undefined,
      DpopProofFactory | undefined,
      JarFederationTrustAnchorOption | undefined,
      EudiJarFederationTrustAnchorOption | undefined,
    ] = [undefined, undefined, undefined, undefined, undefined, undefined, undefined];
    expect(optionTypes).toHaveLength(7);
  });
});
