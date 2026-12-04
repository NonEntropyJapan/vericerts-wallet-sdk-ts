/** Status index のテスト共通ヘルパー（snapshot の組み立て・エラーコード取り出し）。 */

import { expect } from 'bun:test';
import { VericertsError } from '../../../errors.js';
import { compressBitstring, StatusBitstring } from '../../bitstring.js';
import type { StatusListSnapshot } from '../../status-list-types.js';
import { StatusListManager } from '../../token-status-list.js';
import { ZERO_RANDOM } from '../fixed-random.js';

export const URI = 'https://issuer.example/status/1';
export const ISSUER = 'did:web:issuer.example';

export function make(size: number, randomBytes = ZERO_RANDOM): StatusListManager {
  return new StatusListManager({ uri: URI, issuer: ISSUER, size, bits: 1, randomBytes });
}

export function codeOf(run: () => unknown): string | undefined {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    return (error as VericertsError).code;
  }
  return undefined;
}

export async function rejectionCode(promise: Promise<unknown>): Promise<string | undefined> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    return (error as VericertsError).code;
  }
  return undefined;
}

/** bits=1・size 分のビット列に、`indices` の位置だけ 1 を立てた圧縮文字列を作る。 */
export async function allocatedOf(size: number, indices: readonly number[]): Promise<string> {
  const bitstring = new StatusBitstring(size, 1);
  for (const idx of indices) {
    bitstring.set(idx, 1);
  }
  return compressBitstring(bitstring.toBytes());
}

/** 旧形式（`nextIndex` のみ）の snapshot を作る。 */
export async function legacySnapshot(size: number, nextIndex: number): Promise<StatusListSnapshot> {
  const lst = await compressBitstring(new StatusBitstring(size, 1).toBytes());
  return { uri: URI, issuer: ISSUER, size, bits: 1, purpose: 'revocation', nextIndex, lst };
}
