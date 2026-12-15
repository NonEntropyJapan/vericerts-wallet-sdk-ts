/**
 * `credentialReceived` の記録はバックグラウンドで走る（受領結果は記録の完了を待たずに返る）。
 * テストは固定時間の待ちではなく、条件が満たされるまでの上限付きポーリングで記録を待つ。
 */

import type { Wallet } from '../types.js';

const POLL_INTERVAL_MS = 5;
const POLL_LIMIT_MS = 5000;

/** `read` の結果が `isReady` を満たすまで（上限つきで）繰り返し、満たした値を返す。上限を超えたら最後の値を返す。 */
export async function pollUntil<T>(
  read: () => Promise<T>,
  isReady: (value: T) => boolean,
): Promise<T> {
  const deadline = Date.now() + POLL_LIMIT_MS;
  let value = await read();
  while (!isReady(value) && Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, POLL_INTERVAL_MS));
    value = await read();
  }
  return value;
}

/** エクスポートした Dashboard ログのエントリ（末尾の Merkle ルート行を除く）。 */
export async function exportedEntries(wallet: Wallet): Promise<Record<string, unknown>[]> {
  const text = await (await wallet.exportDashboardLog()).text();
  const lines = text.split('\n').map((line) => JSON.parse(line) as Record<string, unknown>);
  return lines.slice(0, -1);
}

/** エントリが `count` 件に届くまで待って返す（バックグラウンドの記録待ち）。 */
export function entriesAfterRecording(
  wallet: Wallet,
  count: number,
): Promise<Record<string, unknown>[]> {
  return pollUntil(
    () => exportedEntries(wallet),
    (entries) => entries.length >= count,
  );
}
