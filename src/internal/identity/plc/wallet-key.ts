/**
 * did:plc の wallet 認証鍵（P-256）の共通部品。既存 DID への追加（`add-wallet-key.ts`）と、新規作成（別 Issue）が共有する。
 *
 * - wallet 認証鍵は固定名 `vericerts` の `verificationMethods` に載せ、`authentication` / `assertionMethod` の両方から
 *   参照させる（PLC 自体は検証関係を持たないため、検証側の既定として {@link DEFAULT_PLC_RELATIONSHIPS} を渡す）。
 *   `#atproto` はどの関係にも載せない。
 * - wallet 認証鍵は `rotationKeys` と共有しない（PLC の操作を署名する鍵と、VC / VP を署名する鍵を分ける）。
 * - 書き込み後は再解決した DID Document に、鍵と両方の検証関係が載っていることを確かめる。
 *
 * セキュリティ上の注意: 例外メッセージや `context` に DID・鍵を含めない。
 */

import { p256 } from '@noble/curves/nist.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hex } from '@scure/base';
import { ErrorCodes, VericertsError } from '../../errors.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import type { DIDDocument, PublicKeyJwk } from '../did.js';
import { jwkToUncompressedPublicKey } from '../jwt/jwk-key.js';
import { createDidKey } from '../method-key.js';
import type { PlcRelationship } from './document.js';
import type { PlcOperationData } from './operation.js';

/** wallet 認証鍵の `verificationMethods` 上の名前（DID URL のフラグメント）。 */
export const WALLET_KEY_NAME = 'vericerts';

/** wallet 認証鍵に付与する検証関係。 */
export const WALLET_KEY_RELATIONSHIPS: readonly PlcRelationship[] = Object.freeze([
  'authentication',
  'assertionMethod',
]);

/** `MethodPlc` の `relationshipsForKeys` の既定（`vericerts` だけが署名用の関係を持つ。`atproto` は載せない）。 */
export const DEFAULT_PLC_RELATIONSHIPS: Readonly<Record<string, readonly PlcRelationship[]>> =
  Object.freeze({ [WALLET_KEY_NAME]: WALLET_KEY_RELATIONSHIPS });

/** wallet 認証鍵（P-256）の `did:key` 表記と、承認ダイアログに出す指紋。 */
export interface PlcWalletKey {
  /** `did:key:z...`（`verificationMethods.vericerts` の値）。 */
  readonly didKey: string;
  /** 圧縮公開鍵（33 バイト）の SHA-256（小文字 16 進 64 文字）。 */
  readonly fingerprint: string;
}

/**
 * P-256 の公開鍵 JWK から wallet 認証鍵を作る。
 *
 * @throws P-256 の EC 公開鍵でない・座標が曲線上にない（VericertsError、code `1030`）。
 */
export function walletKeyFromJwk(publicKeyJwk: PublicKeyJwk): PlcWalletKey {
  try {
    const uncompressed = jwkToUncompressedPublicKey(publicKeyJwk, {
      expectedCrv: 'P-256',
      errorCode: ErrorCodes.UNSUPPORTED_ALGORITHM,
    });
    const compressed = p256.Point.fromBytes(uncompressed).toBytes(true);
    return {
      didKey: ownProperty<string>(createDidKey('P-256', compressed), 'id') as string,
      fingerprint: hex.encode(sha256(compressed)),
    };
  } catch {
    throw new VericertsError(ErrorCodes.UNSUPPORTED_ALGORITHM);
  }
}

/** wallet 認証鍵を `rotationKeys` と共有していないこと。 */
export function assertWalletKeyNotRotationKey(
  data: PlcOperationData,
  walletKey: PlcWalletKey,
): void {
  if (data.rotationKeys.includes(walletKey.didKey)) {
    throw new VericertsError(ErrorCodes.INVALID_DID, {
      context: { reason: 'plc_wallet_key_is_rotation_key' },
    });
  }
}

/**
 * 状態データに wallet 認証鍵（`vericerts`）を足した写しを返す（元は変えない）。
 *
 * @returns `added`: 足したか（同じ鍵が既にあれば `false` で、`data` は元のまま）。
 * @throws 別の鍵が既に `vericerts` にある（VericertsError、code `2001`、`context.reason: 'plc_wallet_key_conflict'`）。
 */
export function withWalletKey(
  data: PlcOperationData,
  walletKey: PlcWalletKey,
): { data: PlcOperationData; added: boolean } {
  const existing = Object.hasOwn(data.verificationMethods, WALLET_KEY_NAME)
    ? data.verificationMethods[WALLET_KEY_NAME]
    : undefined;
  if (existing === walletKey.didKey) {
    return { data, added: false };
  }
  if (existing !== undefined) {
    throw new VericertsError(ErrorCodes.INVALID_DID, {
      context: { reason: 'plc_wallet_key_conflict' },
    });
  }
  return {
    data: {
      ...data,
      verificationMethods: { ...data.verificationMethods, [WALLET_KEY_NAME]: walletKey.didKey },
    },
    added: true,
  };
}

function references(entries: DIDDocument['authentication'], id: string): boolean {
  return entries.some(
    (entry) => (typeof entry === 'string' ? entry : ownProperty<string>(entry, 'id')) === id,
  );
}

/**
 * 再解決した DID Document に wallet 認証鍵が載っていることを確かめる（`<did>#vericerts` の鍵が一致し、
 * `authentication` と `assertionMethod` の両方が参照する）。
 *
 * @returns 検証メソッドの DID URL（`<did>#vericerts`）。
 * @throws 載っていない（VericertsError、code `2010`、`context.reason: 'plc_wallet_key_not_published'`）。
 */
export function assertWalletKeyPublished(
  document: DIDDocument,
  did: string,
  walletKey: PlcWalletKey,
): string {
  const kid = `${did}#${WALLET_KEY_NAME}`;
  const published =
    ownProperty<string>(document, 'id') === did &&
    ownProperty<DIDDocument['verificationMethod']>(document, 'verificationMethod')?.some(
      (method) =>
        ownProperty<string>(method, 'id') === kid &&
        ownProperty<string>(method, 'controller') === did &&
        ownProperty<string>(method, 'publicKeyMultibase') ===
          walletKey.didKey.slice('did:key:'.length),
    ) === true &&
    references(ownProperty<DIDDocument['authentication']>(document, 'authentication') ?? [], kid) &&
    references(ownProperty<DIDDocument['assertionMethod']>(document, 'assertionMethod') ?? [], kid);
  if (!published) {
    throw new VericertsError(ErrorCodes.DID_DOC_INVALID, {
      context: { reason: 'plc_wallet_key_not_published' },
    });
  }
  return kid;
}
