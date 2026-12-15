/**
 * 既存の did:plc に wallet 認証鍵（P-256）を `verificationMethods.vericerts` として足す。
 *
 * 流れ（書き込みは最後の 1 回だけで、それまでに 1 つでも満たさなければ何も送らない）:
 * 1. 監査ログを検証して tip（`prev` と現在の状態データ）を得る（未検証の `/data` は使わない）。
 * 2. wallet 認証鍵が `rotationKeys` と一致していないこと。`vericerts` に同じ鍵が既にあれば何も書かず（冪等）再解決の確認だけ、
 *    別の鍵があれば拒否する。
 * 3. 署名の主体が tip の `rotationKeys` の 1 つであること（`signer` 経路。署名済み操作の経路は 5 で署名から確かめる）。
 * 4. 利用者の明示承認（差分・鍵の指紋・確定までの 72 時間）。承認なしには署名も書き込みもしない。
 * 5. 署名: `PlcSigner`（SDK が署名を検証する）か、署名済み操作（PDS の `signPlcOperation`。期待値と全項目一致し、
 *    署名が `rotationKeys` のいずれかで検証できたものだけ）。
 * 6. 公開（`submitPlcOperation`）し、`MethodPlc.resolve` で再解決して wallet 認証鍵が両方の検証関係に載ったことを確かめる。
 *
 * rotation key は受け取らず保存しない（署名は呼び出し側）。wallet 認証鍵では PLC の操作を署名しない。72 時間の回復窓の間も、
 * 追加した鍵での署名は有効（確定待ちで止めない）。
 *
 * セキュリティ上の注意: 例外メッセージや `context` に DID・鍵・操作の内容を含めない。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import type { PublicKeyJwk } from '../did.js';
import { RECOVERY_WINDOW_MS } from './audit-log.js';
import { assertPlcDid } from './did.js';
import { type PlcSigner, submitPlcOperation, updateDidPlc } from './lifecycle.js';
import { MethodPlc } from './method-plc.js';
import type { PlcOperationData, PlcSignedOperation } from './operation.js';
import { acceptSignedOperation } from './signed-operation.js';
import { fetchVerifiedTip } from './tip.js';
import {
  assertWalletKeyNotRotationKey,
  assertWalletKeyPublished,
  DEFAULT_PLC_RELATIONSHIPS,
  type PlcWalletKey,
  WALLET_KEY_RELATIONSHIPS,
  walletKeyFromJwk,
  withWalletKey,
} from './wallet-key.js';

/** 署名済み操作を求める依頼（PDS の `signPlcOperation` へ渡す内容。`prev` も PDS が付けるが、SDK は期待値と照合する）。 */
export interface PlcOperationRequest {
  readonly did: string;
  /** tip の CID（監査ログ検証済み）。 */
  readonly prev: string;
  /** 署名してほしい状態データ。 */
  readonly data: PlcOperationData;
}

/** 署名の取得方法。どちらか 1 つだけ指定する。 */
export type PlcOperationSource =
  | {
      /** 署名器（sig を除く操作の DAG-CBOR → 署名）。 */
      readonly signer: PlcSigner;
      /** 署名に使う鍵（tip の `rotationKeys` の 1 つ。`did:key`）。 */
      readonly signerKey: string;
    }
  | {
      /** 署名済み操作を返す（例: PDS の `signPlcOperation`）。SDK が期待値と全項目照合し、署名を検証する。 */
      readonly signOperation: (request: PlcOperationRequest) => Promise<unknown>;
    };

/** 承認ダイアログに出す内容。 */
export interface PlcWalletKeyApprovalRequest {
  readonly did: string;
  /** 追加する wallet 認証鍵（`did:key` と指紋）。 */
  readonly walletKey: PlcWalletKey;
  /** 付与する検証関係。 */
  readonly relationships: readonly ('authentication' | 'assertionMethod')[];
  /** 更新前（tip）の状態データ。 */
  readonly before: PlcOperationData;
  /** 更新後の状態データ。`before` との差は `verificationMethods.vericerts` の追加だけ。 */
  readonly after: PlcOperationData;
  /** `signer` 経路の署名鍵（`signOperation` 経路では `undefined`）。 */
  readonly signerKey?: string;
  /** 確定までの時間（ミリ秒、72 時間）。この間は上位の rotation key で巻き戻され得る。署名はこの間も有効。 */
  readonly recoveryWindowMs: number;
}

/** {@link addWalletKeyToDidPlc} の入力。 */
export interface AddWalletKeyToDidPlcOptions {
  readonly did: string;
  /** 追加する wallet 認証鍵の公開鍵 JWK（P-256）。 */
  readonly walletPublicKeyJwk: PublicKeyJwk;
  /** 明示承認。`true` を返したときだけ署名・書き込みへ進む。 */
  readonly approve: (request: PlcWalletKeyApprovalRequest) => Promise<boolean> | boolean;
  readonly sign: PlcOperationSource;
  /** ディレクトリ（既定 `https://plc.directory`。`https:` のみ）。 */
  readonly directoryUrl?: string;
  readonly fetchFn?: typeof fetch;
}

/** {@link addWalletKeyToDidPlc} の結果。 */
export interface AddWalletKeyToDidPlcResult {
  readonly did: string;
  /** 検証メソッドの DID URL（`<did>#vericerts`）。 */
  readonly kid: string;
  /** `added` = 操作を公開した、`unchanged` = 同じ鍵が既にあり何も書いていない。 */
  readonly status: 'added' | 'unchanged';
  /** 公開した署名済み操作（`status: 'added'` のとき）。 */
  readonly operation?: PlcSignedOperation;
}

function copyData(data: PlcOperationData): PlcOperationData {
  return {
    rotationKeys: [...data.rotationKeys],
    verificationMethods: { ...data.verificationMethods },
    alsoKnownAs: [...data.alsoKnownAs],
    services: Object.fromEntries(
      Object.entries(data.services).map(([name, service]) => [name, { ...service }]),
    ),
  };
}

function notAuthorized(reason: string): VericertsError {
  return new VericertsError(ErrorCodes.CONTROLLER_NOT_AUTHORIZED, { context: { reason } });
}

/** `sign` を 1 度だけ own 限定で読んで検査する（どちらか一方だけ）。 */
function readSource(sign: unknown): PlcOperationSource {
  const invalid = new VericertsError(ErrorCodes.INVALID_DID, {
    context: { reason: 'plc_operation_invalid' },
  });
  if (typeof sign !== 'object' || sign === null) {
    throw invalid;
  }
  const signer = ownProperty<PlcSigner>(sign, 'signer');
  const signerKey = ownProperty<string>(sign, 'signerKey');
  const signOperation = ownProperty<(request: PlcOperationRequest) => Promise<unknown>>(
    sign,
    'signOperation',
  );
  if (
    typeof signer === 'function' &&
    typeof signerKey === 'string' &&
    signOperation === undefined
  ) {
    return { signer, signerKey };
  }
  if (typeof signOperation === 'function' && signer === undefined && signerKey === undefined) {
    return { signOperation };
  }
  throw invalid;
}

/**
 * 既存の did:plc に wallet 認証鍵を `<did>#vericerts` として追加する（上記の流れ）。
 *
 * 公開（submit）の後に再解決の確認（`verify()`）が例外を投げたときは、**公開されたかどうか不明**（公開済みで確認だけ失敗した
 * 場合も、公開自体が反映されていない場合もある）。同じ入力での再実行は安全: 公開済みなら既に `vericerts` が載っているので
 * 書き込まずに `unchanged` へ進み、再解決の確認だけをやり直す（冪等）。
 *
 * @returns 追加した（または既にあった）検証メソッドの DID URL。
 * @throws wallet 認証鍵が P-256 でない（code `1030`）、`rotationKeys` と共有・別の鍵が `vericerts` にある・失効済み・
 *         署名済み操作が期待値と不一致（code `2001`）、署名主体が rotation key でない・承認されなかった（code `2006`、
 *         `context.reason`: `plc_not_rotation_key` / `plc_approval_denied`）、署名が不正・再解決で鍵が載っていない
 *         （code `2010`）、取得・公開の失敗（code `2003`）。
 */
export async function addWalletKeyToDidPlc(
  options: AddWalletKeyToDidPlcOptions,
): Promise<AddWalletKeyToDidPlcResult> {
  const did = ownProperty<string>(options, 'did');
  assertPlcDid(did);
  const walletKey = walletKeyFromJwk(
    ownProperty<PublicKeyJwk>(options, 'walletPublicKeyJwk') as PublicKeyJwk,
  );
  const approve = ownProperty<AddWalletKeyToDidPlcOptions['approve']>(options, 'approve');
  const source = readSource(ownProperty<unknown>(options, 'sign'));
  if (typeof approve !== 'function') {
    throw notAuthorized('plc_approval_denied');
  }
  const directoryUrl = ownProperty<string>(options, 'directoryUrl');
  const fetchFn = ownProperty<typeof fetch>(options, 'fetchFn');
  const directory = {
    ...(directoryUrl !== undefined && { directoryUrl }),
    ...(fetchFn !== undefined && { fetchFn }),
  };

  const tip = await fetchVerifiedTip(did, directory);
  assertWalletKeyNotRotationKey(tip.data, walletKey);
  const { data: after, added } = withWalletKey(tip.data, walletKey);
  const verify = async (): Promise<string> =>
    assertWalletKeyPublished(
      await new MethodPlc({
        ...directory,
        relationshipsForKeys: DEFAULT_PLC_RELATIONSHIPS,
      }).resolve(did),
      did,
      walletKey,
    );
  if (!added) {
    return { did, kid: await verify(), status: 'unchanged' };
  }

  const signerKey = 'signer' in source ? source.signerKey : undefined;
  if (signerKey !== undefined && !tip.data.rotationKeys.includes(signerKey)) {
    throw notAuthorized('plc_not_rotation_key');
  }
  const approved = await approve({
    did,
    walletKey,
    relationships: [...WALLET_KEY_RELATIONSHIPS],
    before: copyData(tip.data),
    after: copyData(after),
    ...(signerKey !== undefined && { signerKey }),
    recoveryWindowMs: RECOVERY_WINDOW_MS,
  });
  if (approved !== true) {
    throw notAuthorized('plc_approval_denied');
  }

  const operation =
    'signer' in source
      ? await updateDidPlc({
          did,
          prev: tip.cid,
          data: after,
          signer: source.signer,
          signerKey: source.signerKey,
        })
      : acceptSignedOperation(
          await source.signOperation({ did, prev: tip.cid, data: copyData(after) }),
          { prev: tip.cid, data: after },
          tip.data.rotationKeys,
        );
  await submitPlcOperation(did, operation, directory);
  return { did, kid: await verify(), status: 'added', operation };
}
