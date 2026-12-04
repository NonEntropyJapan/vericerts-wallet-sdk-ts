/**
 * Status index の割当（`StatusListManager.allocate`）を決定的にテストするための乱数源。
 *
 * 本番は CSPRNG（`crypto.getRandomValues`）。テストは `randomBytes` の注入口へ、あらかじめ決めた
 * 値を 1 つずつ返す関数を渡す（枯渇したら投げる。棄却サンプリングが止まらない不具合を検出するため）。
 */

/** 要求バイト数の big-endian で、`values` の次の値を返す乱数源を作る。 */
export function sequenceRandom(values: readonly number[]): (length: number) => Uint8Array {
  let next = 0;
  return (length) => {
    const value = values[next];
    if (value === undefined) {
      throw new Error('注入した乱数列を使い切った');
    }
    next += 1;
    const out = new Uint8Array(length);
    let rest = value;
    for (let i = length - 1; i >= 0; i--) {
      out[i] = rest & 0xff;
      rest = Math.floor(rest / 256);
    }
    return out;
  };
}

/** 呼ばれるたびに 0 を返す乱数源（常に「未割当スロットの先頭」を選ぶ）。 */
export const ZERO_RANDOM = (length: number): Uint8Array => new Uint8Array(length);

/** 決定的な疑似乱数源（LCG。枯渇しない。棄却サンプリングで消費数が変わるテスト用。暗号用途ではない）。 */
export function seededRandom(seed: number): (length: number) => Uint8Array {
  let state = seed >>> 0;
  return (length) => {
    const out = new Uint8Array(length);
    for (let i = 0; i < length; i++) {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      out[i] = state >>> 24;
    }
    return out;
  };
}
