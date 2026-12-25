/**
 * Trust Chain 探索全体の打ち切り（`BuildTrustChainDeps.timeoutMs` / `signal`）。
 *
 * - 打ち切りは `FEDERATION_FETCH_FAILED`（5011）。`context.reason` は `trust_chain_timeout` か
 *   `trust_chain_aborted` だけで、URL・JWT・`signal.reason` などの入力由来の値は載せない。
 * - 打ち切りは別の経路・Trust Anchor を試す失敗ではなく、そのまま送出する（`keepFailure`）。
 * - 取得先の状態を表さないため、negative cache にも FO-6 の入力にもしない（`statement-cache.ts`）。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { nonObjectPrototypeProperty, ownProperty } from '../../prototype-safety/own-property.js';
import type { BuildTrustChainDeps } from './fail-open/trust-chain-anchor-deps.js';

const TIMEOUT_REASON = 'trust_chain_timeout';
const ABORTED_REASON = 'trust_chain_aborted';

/** `setTimeout` が扱える遅延の上限（超える値は即時発火になるため受け付けない）。 */
const MAX_TIMER_DELAY_MS = 2_147_483_647;

/** 探索 1 回の打ち切り状態。 */
export interface SearchDeadline {
  /** 打ち切りで abort される（`timeoutMs` も `signal` も未指定なら `undefined`）。 */
  readonly signal: AbortSignal | undefined;
  /** 打ち切り済み、または予算を使い切っていれば 5011 を送出する。 */
  throwIfCancelled(): void;
}

const NO_DEADLINE: SearchDeadline = { signal: undefined, throwIfCancelled: () => {} };

function cancellation(reason: string): VericertsError {
  return new VericertsError(ErrorCodes.FEDERATION_FETCH_FAILED, { context: { reason } });
}

/** 打ち切りで中断した取得が送出する失敗。 */
export function abortedFetchFailure(): VericertsError {
  return cancellation(ABORTED_REASON);
}

/** 探索全体の打ち切りによる失敗か判定する。 */
export function isSearchCancellation(error: unknown): boolean {
  if (!(error instanceof VericertsError)) {
    return false;
  }
  const context = ownProperty<Record<string, unknown>>(error, 'context');
  if (context === undefined) {
    return false;
  }
  const reason = ownProperty<unknown>(context, 'reason');
  return reason === TIMEOUT_REASON || reason === ABORTED_REASON;
}

/** `AbortSignal` として使える形か（別 realm / polyfill の signal も受け付ける）。 */
function isAbortSignal(value: unknown): value is AbortSignal {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof nonObjectPrototypeProperty(value, 'aborted') === 'boolean' &&
    typeof nonObjectPrototypeProperty(value, 'addEventListener') === 'function' &&
    typeof nonObjectPrototypeProperty(value, 'removeEventListener') === 'function'
  );
}

/**
 * `deps.timeoutMs` / `deps.signal` の打ち切りを課して探索を実行する。
 *
 * 打ち切り時は `run` の完了を待たずに失敗するため、abort を無視する `fetchFn`・キャッシュ・同意
 * コールバックがあっても呼び出し元の待機は延びない。残った `run` は次の `throwIfCancelled` か
 * 次の取得で止まる。予算は単調時計で測り、`deps.now`（Statement の検証時刻）とは独立である。
 *
 * @throws `timeoutMs` が 0 より大きく 2147483647 以下の数でない、または `signal` が `AbortSignal`
 *         でない場合（VericertsError、VC_SCHEMA_INVALID、3002。何も取得しない）。打ち切った場合
 *         （FEDERATION_FETCH_FAILED、5011）。
 */
export async function runWithSearchDeadline<T>(
  deps: BuildTrustChainDeps,
  run: (deadline: SearchDeadline) => Promise<T>,
): Promise<T> {
  // 継承した `timeoutMs` / `signal` で正当な呼び出しが打ち切られないようにする。
  // `signal` はクラスの getter で公開され得るため `Object.prototype` 由来だけを弾く。
  const timeoutMs = ownProperty<unknown>(deps, 'timeoutMs');
  const external = nonObjectPrototypeProperty<unknown>(deps, 'signal');
  if (timeoutMs === undefined && external === undefined) {
    return run(NO_DEADLINE);
  }
  // `NaN` はどちらの比較も false、`Infinity` は上限を超えるため拒否される。
  if (
    timeoutMs !== undefined &&
    !(typeof timeoutMs === 'number' && timeoutMs > 0 && timeoutMs <= MAX_TIMER_DELAY_MS)
  ) {
    throw new VericertsError(ErrorCodes.VC_SCHEMA_INVALID);
  }
  if (external !== undefined && !isAbortSignal(external)) {
    throw new VericertsError(ErrorCodes.VC_SCHEMA_INVALID);
  }
  if (external?.aborted) {
    throw cancellation(ABORTED_REASON);
  }

  const controller = new AbortController();
  const deadlineAt = timeoutMs === undefined ? undefined : performance.now() + timeoutMs;
  let failure: VericertsError | undefined;
  let cancel!: (reason: string) => void;
  const cancelled = new Promise<never>((_, reject) => {
    cancel = (reason) => {
      if (failure !== undefined) {
        return;
      }
      failure = cancellation(reason);
      // 中断された取得の失敗より先に、打ち切りの理由で呼び出し元を失敗させる。
      reject(failure);
      controller.abort();
    };
  });
  const onAbort = (): void => cancel(ABORTED_REASON);
  external?.addEventListener('abort', onAbort, { once: true });
  const timer =
    timeoutMs === undefined ? undefined : setTimeout(() => cancel(TIMEOUT_REASON), timeoutMs);
  const deadline: SearchDeadline = {
    signal: controller.signal,
    throwIfCancelled() {
      // キャッシュ命中だけの探索はタイマーへ制御が戻らないため、時計も直接見る。
      if (deadlineAt !== undefined && performance.now() >= deadlineAt) {
        cancel(TIMEOUT_REASON);
      }
      if (failure !== undefined) {
        throw failure;
      }
    },
  };
  try {
    const result = await Promise.race([run(deadline), cancelled]);
    deadline.throwIfCancelled();
    return result;
  } finally {
    clearTimeout(timer);
    external?.removeEventListener('abort', onAbort);
  }
}
