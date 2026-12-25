/**
 * `value` が穴（自身の添字を持たない要素）のある配列かどうかを返す。配列でなければ `false`。
 *
 * 穴を添字で読むと `Object.prototype` の汚染値が返るため、信頼の起点の一覧のように
 * 要素を読む前に拒否したい入力で使う。
 */
export function hasArrayHole(value: unknown): boolean {
  if (!Array.isArray(value)) {
    return false;
  }
  for (let index = 0; index < value.length; index++) {
    if (!Object.hasOwn(value, index)) {
      return true;
    }
  }
  return false;
}
