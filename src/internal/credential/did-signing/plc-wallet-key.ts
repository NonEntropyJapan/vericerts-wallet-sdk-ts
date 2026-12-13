/**
 * did:plc に wallet 認証鍵（`<did>#vericerts`）を足し、その DID をペルソナとして保存する。
 *
 * PLC への書き込み（`identity/plc/add-wallet-key.ts`）と、保存（`importPersonaFromDid`）を 1 つにつなぐ層。保存は書き込みと
 * 再解決の確認が済んだ**後**に限り、書き込みか確認が失敗すれば何も保存しない。保存する前に取り込み側も DID を解決し直し、
 * 保持鍵が `authentication`（`vericerts`）に載っていることを確かめる。新規作成（別 Issue）は {@link importPlcWalletPersona}
 * を再利用する。
 *
 * セキュリティ上の注意: 例外メッセージや `context` に DID・鍵を含めない。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import {
  type AddWalletKeyToDidPlcOptions,
  type AddWalletKeyToDidPlcResult,
  addWalletKeyToDidPlc,
} from '../../identity/plc/add-wallet-key.js';
import type { PersonaMetadata } from '../../persona/types.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import {
  heldKey,
  type ImportedKeySource,
  type ImportPersonaDeps,
  importPersonaFromDid,
} from './import-persona.js';

/** {@link addWalletKeyToDidPlcPersona} の入力（`walletPublicKeyJwk` は `key` から決める）。 */
export interface AddWalletKeyToDidPlcPersonaInput
  extends Omit<AddWalletKeyToDidPlcOptions, 'walletPublicKeyJwk'> {
  /** wallet 認証鍵（P-256）。外部鍵（秘密鍵 JWK）またはシード導出。 */
  readonly key: ImportedKeySource;
  /** 表示用ラベル。 */
  readonly label?: string;
  /** 外部鍵の並び順用 index。 */
  readonly index?: number;
}

/** 書き込み・確認済みの did:plc（`<did>#vericerts` が両方の検証関係に載っている）をペルソナとして保存する。 */
export async function importPlcWalletPersona(
  deps: ImportPersonaDeps,
  input: {
    readonly did: string;
    readonly kid: string;
    readonly key: ImportedKeySource;
    readonly label?: string;
    readonly index?: number;
  },
): Promise<PersonaMetadata> {
  const label = ownProperty<string>(input, 'label');
  const index = ownProperty<number>(input, 'index');
  return importPersonaFromDid(deps, {
    did: input.did,
    key: input.key,
    kid: input.kid,
    relationship: 'authentication',
    ...(label !== undefined && { label }),
    ...(index !== undefined && { index }),
  });
}

/**
 * 既存の did:plc に wallet 認証鍵（P-256）を追加し、成功したらその DID をペルソナとして保存する。
 *
 * 同じ DID のペルソナが既にあれば、PLC へ書き込む**前**に `2008` を投げる（書き込んだ後で保存が `2008` になり、
 * 公開だけ済んで保存されない状態を作らない）。
 *
 * @throws 同じ DID のペルソナが既にある（`2008`。PLC への書き込みは行わない）。`addWalletKeyToDidPlc` と同じ
 *         （書き込みなし・失敗では何も保存しない）。加えて保存の失敗（`importPersonaFromDid`）。
 */
export async function addWalletKeyToDidPlcPersona(
  deps: ImportPersonaDeps,
  input: AddWalletKeyToDidPlcPersonaInput,
): Promise<{ readonly persona: PersonaMetadata; readonly plc: AddWalletKeyToDidPlcResult }> {
  const key = ownProperty<ImportedKeySource>(input, 'key') as ImportedKeySource;
  const { publicKeyJwk } = await heldKey(deps, { did: input.did, key });
  if ((await deps.personas.getPersona(input.did)) !== null) {
    throw new VericertsError(ErrorCodes.PERSONA_ALREADY_EXISTS);
  }
  const plc = await addWalletKeyToDidPlc({ ...input, walletPublicKeyJwk: publicKeyJwk });
  const label = ownProperty<string>(input, 'label');
  const index = ownProperty<number>(input, 'index');
  const persona = await importPlcWalletPersona(deps, {
    did: plc.did,
    kid: plc.kid,
    key,
    ...(label !== undefined && { label }),
    ...(index !== undefined && { index }),
  });
  return { persona, plc };
}
