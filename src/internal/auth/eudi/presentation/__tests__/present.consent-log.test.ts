/**
 * `presentPIDCredential` / `presentEAACredential` の Transaction Data 同意ログ記録（fail-closed）のテスト。
 *
 * 記録は照合成功・`buildVPToken` の後、`vp_token` 送信の前に行う。記録先が無い・記録に失敗した提示は
 * `10403` で拒否し、何も送らない。記録する hash は提示 KB-JWT の `transaction_data_hashes` と同じ。
 */

import { describe, expect, test } from 'bun:test';
import { base64urlnopad } from '@scure/base';
import { parseSdJwt } from '../../../../credential/sdjwt/sdjwt.js';
import { type ErrorCode, ErrorCodes, VericertsError } from '../../../../errors.js';
import { recordTransactionDataConsent } from '../../../../eudi/transaction-data/consent-log.js';
import type { DashboardLog } from '../../../../gdpr/dashboard-log/dashboard-log.js';
import { presentEAACredential, presentPIDCredential } from '../present.js';
import type { PresentDeps } from '../types.js';
import {
  createSubmitStub,
  EAA_VCT,
  eaaCredential,
  holderSigner,
  pidCredential,
  RESPONSE_URI,
  submittedVpToken,
  VERIFIER_CLIENT_ID,
  walletAttestationBuilder,
} from './presentation-fixtures.js';

const NONCE = 'n-0S6_WzA2Mj-0123456789';

function encodeTx(value: Record<string, unknown>): string {
  return base64urlnopad.encode(new TextEncoder().encode(JSON.stringify(value)));
}

const PAYMENT = encodeTx({
  type: 'payment',
  credential_ids: ['pid'],
  amount: '9999.00',
  payee: 'attacker',
});
const APPROVAL = encodeTx({ type: 'approval', credential_ids: ['pid'], note: 'ok' });

function requestURI(transactionData?: readonly string[]): string {
  const params = new URLSearchParams({
    response_type: 'vp_token',
    client_id: VERIFIER_CLIENT_ID,
    response_mode: 'direct_post',
    response_uri: RESPONSE_URI,
    nonce: NONCE,
    state: 'state-123',
    dcql_query: JSON.stringify({ credentials: [{ id: 'pid', format: 'dc+sd-jwt' }] }),
  });
  if (transactionData !== undefined) {
    params.set('transaction_data', JSON.stringify(transactionData));
  }
  return `openid4vp://?${params.toString()}`;
}

function kbPayload(vpToken: string): Record<string, unknown> {
  const kb = parseSdJwt(vpToken).keyBinding as string;
  return JSON.parse(
    new TextDecoder().decode(base64urlnopad.decode(kb.split('.')[1] as string)),
  ) as Record<string, unknown>;
}

async function rejection(promise: Promise<unknown>): Promise<VericertsError> {
  try {
    await promise;
  } catch (e) {
    expect(e).toBeInstanceOf(VericertsError);
    return e as VericertsError;
  }
  throw new Error('should reject');
}

function expectCode(error: VericertsError, code: ErrorCode): void {
  expect(error.code).toBe(code);
}

/** 追記を記録する `DashboardLog` の代役（署名・chain は `DashboardLog` 自身のテストの責務）。 */
function appendRecorder(events: string[]): {
  log: Pick<DashboardLog, 'append'>;
  appended: { type: string; payload: Readonly<Record<string, unknown>> }[];
} {
  const appended: { type: string; payload: Readonly<Record<string, unknown>> }[] = [];
  const log: Pick<DashboardLog, 'append'> = {
    append: (type, payload) => {
      events.push('record');
      appended.push({ type, payload });
      return Promise.resolve({
        id: 'e-1',
        type,
        recordedAt: '2026-01-01T00:00:00.000Z',
        payload,
        prevHash: null,
        signature: 'x.y.z',
      });
    },
  };
  return { log, appended };
}

function depsWith(
  fetchImpl: PresentDeps['fetchImpl'],
  extra: Partial<PresentDeps> & { consentedTransactionData?: readonly string[] },
): PresentDeps {
  return {
    signer: holderSigner(),
    buildWalletAttestation: walletAttestationBuilder(),
    fetchImpl,
    ...extra,
  };
}

describe('transaction_data の同意ログ記録（送信前・fail-closed）', () => {
  test('記録は送信より前に 1 回行われ、payload は 5 項目だけで hash は KB-JWT と一致する', async () => {
    const events: string[] = [];
    const { log, appended } = appendRecorder(events);
    const stub = createSubmitStub();
    const fetchImpl: PresentDeps['fetchImpl'] = (url, init) => {
      events.push('submit');
      return stub.fetchImpl(url, init);
    };
    await presentPIDCredential(
      requestURI([PAYMENT, APPROVAL]),
      ['family_name'],
      pidCredential(),
      depsWith(fetchImpl, {
        consentedTransactionData: [PAYMENT, APPROVAL],
        recordTransactionDataConsent: (input) =>
          recordTransactionDataConsent(log, input, holderSigner()).then(() => undefined),
      }),
    );

    expect(events).toEqual(['record', 'submit']);
    expect(appended).toHaveLength(1);
    const entry = appended[0];
    expect(entry?.type).toBe('transactionDataConsent');
    expect(Object.keys(entry?.payload ?? {}).sort()).toEqual([
      'clientId',
      'hashAlgorithm',
      'nonce',
      'transactionDataHashes',
      'transactionDataTypes',
    ]);
    expect(entry?.payload.clientId).toBe(VERIFIER_CLIENT_ID);
    expect(entry?.payload.nonce).toBe(NONCE);
    expect(entry?.payload.transactionDataTypes).toEqual(['payment', 'approval']);
    // 本文（金額・相手方）は記録しない。
    expect(JSON.stringify(entry?.payload)).not.toContain('9999.00');
    expect(JSON.stringify(entry?.payload)).not.toContain('attacker');
    // 記録した hash は、送信した KB-JWT に束縛された hash と一致する。
    const kb = kbPayload(submittedVpToken(stub.calls[0]));
    expect(entry?.payload.transactionDataHashes).toEqual(kb.transaction_data_hashes);
  });

  test('presentEAA も同じく送信前に記録する', async () => {
    const events: string[] = [];
    const stub = createSubmitStub();
    await presentEAACredential(requestURI([PAYMENT]), EAA_VCT, [eaaCredential()], {
      signer: holderSigner(),
      buildWalletAttestation: walletAttestationBuilder(),
      fetchImpl: (url, init) => {
        events.push('submit');
        return stub.fetchImpl(url, init);
      },
      consentedTransactionData: [PAYMENT],
      recordTransactionDataConsent: () => {
        events.push('record');
      },
    });
    expect(events).toEqual(['record', 'submit']);
  });

  test('記録先が無ければ 10403（consent_log_not_configured）で、何も送らない', async () => {
    const stub = createSubmitStub();
    const error = await rejection(
      presentPIDCredential(
        requestURI([PAYMENT]),
        [],
        pidCredential(),
        depsWith(stub.fetchImpl, { consentedTransactionData: [PAYMENT] }),
      ),
    );
    expectCode(error, ErrorCodes.TRANSACTION_DATA_CONSENT_LOG_FAILED);
    expect(error.context).toEqual({ reason: 'consent_log_not_configured' });
    // 記録先が渡されていないのは設定の不足。同じ依存では何度送っても通らない。
    expect(error.retriable).toBe(false);
    expect(stub.calls).toHaveLength(0);
  });

  test('記録が失敗したら（非同期・同期とも）10403（consent_log_append_failed）で、原因を載せず何も送らない', async () => {
    const secret = 'storage-secret-quota-detail';
    const failures: PresentDeps['recordTransactionDataConsent'][] = [
      () => Promise.reject(new VericertsError(ErrorCodes.SIGN_FAILED)),
      () => Promise.reject(new Error(secret)),
      () => {
        throw new Error(secret);
      },
    ];
    for (const record of failures) {
      const stub = createSubmitStub();
      const error = await rejection(
        presentPIDCredential(
          requestURI([PAYMENT]),
          [],
          pidCredential(),
          depsWith(stub.fetchImpl, {
            consentedTransactionData: [PAYMENT],
            recordTransactionDataConsent: record,
          }),
        ),
      );
      expectCode(error, ErrorCodes.TRANSACTION_DATA_CONSENT_LOG_FAILED);
      expect(error.context).toEqual({ reason: 'consent_log_append_failed' });
      expect(JSON.stringify(error.context) + error.message).not.toContain(secret);
      expect(stub.calls).toHaveLength(0);
    }
  });

  test('照合に失敗（10402）・同意未指定の提示は記録せず、署名前に拒否する', async () => {
    let recorded = 0;
    const record = (): void => {
      recorded += 1;
    };
    const mismatch = createSubmitStub();
    expectCode(
      await rejection(
        presentPIDCredential(
          requestURI([PAYMENT]),
          [],
          pidCredential(),
          depsWith(mismatch.fetchImpl, {
            consentedTransactionData: [APPROVAL],
            recordTransactionDataConsent: record,
          }),
        ),
      ),
      ErrorCodes.TRANSACTION_DATA_HASH_MISMATCH,
    );
    const missing = createSubmitStub();
    expectCode(
      await rejection(
        presentPIDCredential(
          requestURI([PAYMENT]),
          [],
          pidCredential(),
          depsWith(missing.fetchImpl, { recordTransactionDataConsent: record }),
        ),
      ),
      ErrorCodes.TRANSACTION_DATA_HASH_MISMATCH,
    );
    expect(recorded).toBe(0);
    expect(mismatch.calls).toHaveLength(0);
    expect(missing.calls).toHaveLength(0);
  });

  test('transaction_data を持たない提示は記録を試みず従来どおり送る', async () => {
    let recorded = 0;
    const stub = createSubmitStub();
    await presentPIDCredential(
      requestURI(),
      ['family_name'],
      pidCredential(),
      depsWith(stub.fetchImpl, {
        consentedTransactionData: [],
        recordTransactionDataConsent: () => {
          recorded += 1;
        },
      }),
    );
    expect(recorded).toBe(0);
    expect(stub.calls).toHaveLength(1);
  });

  test('transaction_data を持たない提示は記録先が無くても送る', async () => {
    const stub = createSubmitStub();
    await presentPIDCredential(
      requestURI(),
      ['family_name'],
      pidCredential(),
      depsWith(stub.fetchImpl, {}),
    );
    expect(stub.calls).toHaveLength(1);
  });
});
