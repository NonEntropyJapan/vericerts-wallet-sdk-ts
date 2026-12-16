/**
 * `Wallet.presentPID` / `Wallet.presentEAA` の `opts.onVerifierRedirect`（HAIP §5.1 same-device フロー）。
 *
 * `createWallet` 経由（実 storage / 実鍵 / アクティブペルソナ）で、Verifier の応答に含まれた検証済みの
 * `redirect_uri` が呼び出しごとの `opts.onVerifierRedirect` へ渡ること、未指定でも提示が成功すること、
 * `Object.prototype` 汚染の通知を拾わないことを確かめる。
 */

import { afterEach, describe, expect, it } from 'bun:test';
import { VericertsError } from '../../../internal/errors.js';
import { createRecordCatalogueSource, PID_VCT } from '../../../internal/eudi/pid/index.js';
import {
  buildSdJwtVc,
  CATALOGUE_ENTRY,
  createStub,
  EAA_CLAIMS,
  EAA_VCT,
  offerURI,
  RESPONSE_URI,
  requestURI,
  VALID_PID_CLAIMS,
} from './eudi-fixtures.js';
import { setupWalletWithWua } from './wua-fixtures.js';

const REDIRECT = 'https://verifier.example.eu/done?session=abc';

/** `RESPONSE_URI` への送信だけ `body` を JSON で返すよう包んだ fetch。 */
function withVerifierResponse(
  stub: ReturnType<typeof createStub>,
  body: unknown,
): ReturnType<typeof createStub>['fetchImpl'] {
  return (url, init) =>
    url === RESPONSE_URI
      ? (stub.fetchImpl(url, init).then(
          () =>
            new Response(JSON.stringify(body), {
              status: 200,
              headers: { 'Content-Type': 'application/json' },
            }),
        ) as ReturnType<typeof stub.fetchImpl>)
      : stub.fetchImpl(url, init);
}

describe('Wallet.presentPID: opts.onVerifierRedirect', () => {
  afterEach(() => {
    delete (Object.prototype as unknown as Record<string, unknown>).onVerifierRedirect;
  });

  it('Verifier が返した redirect_uri を通知する', async () => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
    const wallet = await setupWalletWithWua({
      eudiFetchImpl: withVerifierResponse(stub, { redirect_uri: REDIRECT }),
    });
    await wallet.receivePID(offerURI());
    const seen: string[] = [];
    await wallet.presentPID(requestURI(), ['family_name'], {
      onVerifierRedirect: (uri) => {
        seen.push(uri);
      },
    });
    expect(seen).toEqual([REDIRECT]);
  });

  it('opts.onVerifierRedirect を省略しても提示は成功する', async () => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
    const wallet = await setupWalletWithWua({
      eudiFetchImpl: withVerifierResponse(stub, { redirect_uri: REDIRECT }),
    });
    await wallet.receivePID(offerURI());
    const vp = await wallet.presentPID(requestURI(), ['family_name']);
    expect(vp.holder.startsWith('did:key:')).toBe(true);
  });

  it('安全でない redirect_uri は 8035（通知しない）', async () => {
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
    const wallet = await setupWalletWithWua({
      eudiFetchImpl: withVerifierResponse(stub, { redirect_uri: 'http://verifier.example.eu/x' }),
    });
    await wallet.receivePID(offerURI());
    let called = 0;
    try {
      await wallet.presentPID(requestURI(), ['family_name'], {
        onVerifierRedirect: () => {
          called += 1;
        },
      });
      throw new Error('should throw');
    } catch (error) {
      expect(error).toBeInstanceOf(VericertsError);
      expect((error as VericertsError).code).toBe('8035');
      expect((error as VericertsError).context).toEqual({
        reason: 'redirect_uri_unsafe',
        presentation: 'submitted',
      });
    }
    expect(called).toBe(0);
  });

  it('opts を持たない呼び出しは、汚染された Object.prototype.onVerifierRedirect を呼ばない', async () => {
    const polluted: string[] = [];
    const stub = createStub(buildSdJwtVc(PID_VCT, VALID_PID_CLAIMS));
    const wallet = await setupWalletWithWua({
      eudiFetchImpl: withVerifierResponse(stub, { redirect_uri: REDIRECT }),
    });
    await wallet.receivePID(offerURI());
    (Object.prototype as unknown as Record<string, unknown>).onVerifierRedirect = (uri: string) =>
      polluted.push(uri);
    await wallet.presentPID(requestURI(), ['family_name'], {});
    await wallet.presentPID(requestURI(), ['family_name']);
    expect(polluted).toEqual([]);
  });
});

describe('Wallet.presentEAA: opts.onVerifierRedirect', () => {
  it('Verifier が返した redirect_uri を通知する', async () => {
    const stub = createStub(buildSdJwtVc(EAA_VCT, EAA_CLAIMS));
    const wallet = await setupWalletWithWua({
      eudiCatalogue: createRecordCatalogueSource({ [EAA_VCT]: CATALOGUE_ENTRY }),
      eudiFetchImpl: withVerifierResponse(stub, { redirect_uri: REDIRECT }),
    });
    await wallet.receiveEAA(offerURI(EAA_VCT));
    const seen: string[] = [];
    await wallet.presentEAA(requestURI(), EAA_VCT, {
      onVerifierRedirect: (uri) => {
        seen.push(uri);
      },
    });
    expect(seen).toEqual([REDIRECT]);
  });

  it('opts を省略しても提示は成功する', async () => {
    const stub = createStub(buildSdJwtVc(EAA_VCT, EAA_CLAIMS));
    const wallet = await setupWalletWithWua({
      eudiCatalogue: createRecordCatalogueSource({ [EAA_VCT]: CATALOGUE_ENTRY }),
      eudiFetchImpl: withVerifierResponse(stub, { redirect_uri: REDIRECT }),
    });
    await wallet.receiveEAA(offerURI(EAA_VCT));
    const vp = await wallet.presentEAA(requestURI(), EAA_VCT);
    expect(vp.verifiableCredential).toHaveLength(1);
  });
});
