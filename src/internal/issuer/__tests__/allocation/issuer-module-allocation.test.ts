/**
 * `IssuerModule` の Status index 割当（#4087）。
 *
 * - `issueVC` が払い出す idx は乱数（注入）で選ばれ、連番にならず、重複しない。
 * - リスト満杯の `issueVC` は `3007` で、他リストの割当も `entries` も変えない（アトミック）。
 * - `importEntries` は「割当済みスロットであること」を検査する（未割当スロットの idx は `3002`）。
 */

import { describe, expect, it } from 'bun:test';
import { createPrivateKeySigner } from '../../../credential/vc/signer.js';
import { ErrorCodes, VericertsError } from '../../../errors.js';
import { compressBitstring, StatusBitstring } from '../../bitstring.js';
import { IssuerModule } from '../../module/issuer-module.js';
import type { StatusListSnapshot } from '../../status-list-types.js';
import { StatusListManager } from '../../token-status-list.js';
import { sequenceRandom, ZERO_RANDOM } from '../fixed-random.js';

const ISSUER = 'did:key:z6MkIssuerAlloc';
const HOLDER = 'did:key:z6MkHolderAlloc';
const URI = 'https://issuer.example/status/alloc';

function module(
  statusLists: ConstructorParameters<typeof IssuerModule>[0]['statusLists'],
): IssuerModule {
  return new IssuerModule({
    issuer: ISSUER,
    signer: createPrivateKeySigner(new Uint8Array(32).fill(61), 'ES256'),
    statusLists,
  });
}

function list(
  size: number,
  randomBytes = ZERO_RANDOM,
  purpose: 'revocation' | 'suspension' = 'revocation',
) {
  return new StatusListManager({
    uri: `${URI}/${purpose}`,
    issuer: ISSUER,
    size,
    purpose,
    randomBytes,
  });
}

async function errorCode(promise: Promise<unknown> | (() => unknown)): Promise<string | undefined> {
  try {
    await (typeof promise === 'function' ? promise() : promise);
  } catch (error) {
    expect(error).toBeInstanceOf(VericertsError);
    return (error as VericertsError).code;
  }
  return undefined;
}

describe('IssuerModule.issueVC の idx 割当', () => {
  it('乱数（注入）で選んだ idx が status に載り、連番にならない', async () => {
    const issuer = module({ revocation: list(16, sequenceRandom([10, 0, 5])) });
    const idx: number[] = [];
    for (let i = 0; i < 3; i++) {
      const vc = await issuer.issueVC(HOLDER, { n: i }, { id: `urn:uuid:vc-${i}` });
      idx.push(vc.status?.status_list.idx as number);
    }
    expect(idx).toEqual([10, 0, 6]);
  });

  it('リスト満杯では 3007 で、既存の対応も他リストの割当も変えない', async () => {
    const revocation = list(2);
    const suspension = list(1, ZERO_RANDOM, 'suspension');
    const issuer = module({ revocation, suspension });
    // suspension（容量 1）を先に使い切る。
    await issuer.issueVC(HOLDER, {}, { id: 'urn:uuid:a' });
    expect(suspension.remaining).toBe(0);
    expect(revocation.nextIndex).toBe(1);
    // suspension が満杯なので、revocation に空きがあっても何も確保しない。
    expect(await errorCode(issuer.issueVC(HOLDER, {}, { id: 'urn:uuid:b' }))).toBe(
      ErrorCodes.STATUS_LIST_INDEX_EXHAUSTED,
    );
    expect(revocation.nextIndex).toBe(1);
    expect(issuer.exportEntries().map((e) => e.vcId)).toEqual(['urn:uuid:a']);
  });

  it('単独リストの枯渇まで払い出し、その後は 3007', async () => {
    const issuer = module({ revocation: list(3) });
    const seen = new Set<number>();
    for (let i = 0; i < 3; i++) {
      const vc = await issuer.issueVC(HOLDER, {}, { id: `urn:uuid:v${i}` });
      seen.add(vc.status?.status_list.idx as number);
    }
    expect(seen.size).toBe(3);
    expect(await errorCode(issuer.issueVC(HOLDER, {}, { id: 'urn:uuid:v3' }))).toBe(
      ErrorCodes.STATUS_LIST_INDEX_EXHAUSTED,
    );
    expect(issuer.exportEntries()).toHaveLength(3);
  });
});

describe('IssuerModule.importEntries は割当済みスロットだけを受理する', () => {
  /** idx 2 と 5 だけが割当済みの新形式 snapshot から復元したリスト。 */
  async function listWithAllocated2And5(): Promise<StatusListManager> {
    const m = list(8, sequenceRandom([2, 4]));
    m.allocate(); // 2
    m.allocate(); // 空きの 5 番目（0,1,3,4,5 → 5）
    const snapshot = await m.snapshot();
    return StatusListManager.restore(snapshot);
  }

  it('割当済みの idx は取り込める（nextIndex 未満でなくてもよい）', async () => {
    const issuer = module({ revocation: await listWithAllocated2And5() });
    issuer.importEntries([{ vcId: 'urn:uuid:x', indices: { revocation: 5 } }]);
    expect(issuer.exportEntries()).toEqual([{ vcId: 'urn:uuid:x', indices: { revocation: 5 } }]);
  });

  it('未割当スロットの idx は nextIndex 未満でも 3002（取り込みは何も残さない）', async () => {
    const issuer = module({ revocation: await listWithAllocated2And5() });
    // 件数は 2 なので、旧実装（idx < nextIndex）なら idx 1 は通っていた。
    for (const idx of [0, 1, 3, 4, 6, 7, 8, -1]) {
      expect(
        await errorCode(() =>
          issuer.importEntries([
            { vcId: 'urn:uuid:ok', indices: { revocation: 2 } },
            { vcId: 'urn:uuid:bad', indices: { revocation: idx } },
          ]),
        ),
      ).toBe(ErrorCodes.VC_SCHEMA_INVALID);
    }
    expect(issuer.exportEntries()).toEqual([]);
  });

  it('旧形式 snapshot から復元したリストでは nextIndex 未満が割当済みとして取り込める', async () => {
    const lst = await compressBitstring(new StatusBitstring(8, 1).toBytes());
    const legacy: StatusListSnapshot = {
      uri: URI,
      issuer: ISSUER,
      size: 8,
      bits: 1,
      purpose: 'revocation',
      nextIndex: 3,
      lst,
    };
    const issuer = module({ revocation: await StatusListManager.restore(legacy) });
    issuer.importEntries([{ vcId: 'urn:uuid:old', indices: { revocation: 2 } }]);
    expect(
      await errorCode(() =>
        issuer.importEntries([{ vcId: 'urn:uuid:new', indices: { revocation: 3 } }]),
      ),
    ).toBe(ErrorCodes.VC_SCHEMA_INVALID);
  });
});
