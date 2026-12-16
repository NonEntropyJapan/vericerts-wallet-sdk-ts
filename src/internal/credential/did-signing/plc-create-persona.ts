/**
 * did:plc の新規作成（`createPlcPersona`）。利用者が用意した rotation 公開鍵で genesis を署名し、wallet 認証鍵
 * （`vericerts`、P-256）を最初から含む DID を公開して、ペルソナとして保存する。
 *
 * 流れ（公開（POST）の前に 1 つでも満たさなければ、何も送らず・何も保存しない）:
 * 1. 入力の検証（`rotationKeys` は 1〜5 件・重複なし・secp256k1 / P-256、`signerKey` は `rotationKeys` の 1 つ）。
 * 2. 採番から保存までの排他区間に入る（同時実行は待たずに `2008` で拒否。`PersonaManager.withExclusiveCreation`）。
 * 3. seed から wallet 認証鍵を導出する（seed 未設定は `1041`）。同じ導出パスのペルソナがあれば `2008`。wallet 認証鍵が
 *    `rotationKeys` に含まれていれば拒否。genesis の状態データを検査する（GDPR Art.9 キー・サイズ）。
 * 4. 利用者の明示承認（署名前に 1 回）。
 * 5. 署名（`PlcSigner`）。署名済み operation はメモリに保持し、**再署名しない**。
 * 6. 公開。送達状態が不明な失敗（ネットワーク失敗・タイムアウト・5xx・408・429）は、同じ operation を上限付きで再送する。
 *    ディレクトリが 408・429 以外の 4xx で拒否した場合（`2018`）は再送しない。
 *    再送の前に DID を解決し、既に載っていれば再送せずに次へ進む。
 * 7. 事後検証: 再解決した DID Document の `<did>#vericerts` が追加した鍵で、`authentication` / `assertionMethod` の双方に
 *    載ること。監査ログ（`verifyAuditLog`）の tip の `rotationKeys` が入力と、`verificationMethods` が `{ vericerts }`
 *    と一致すること（`alsoKnownAs` / `services` は空）。送信直後に解決できないときは、上限付き（回数・総時間）で待つ。
 * 8. ペルソナ保存（`importPlcWalletPersona`）。保持鍵と DID の照合は取り込み側がもう一度行う。
 *
 * wallet は rotation key を生成・保存しない（署名は `PlcSigner` だけ）。`alsoKnownAs` / `services` / 追加の検証メソッドは
 * 受け取らず、常に空（`label` は PLC に載せない。ローカルのみ）。
 *
 * 公開した可能性がある失敗（送達不明・事後検証の不一致・保存の失敗）は、エラーの `context` に `did` と `index` を含める
 * （復旧は同じ index の seed 鍵で `importPersonaFromDid`。冪等）。公開の前の失敗には DID は無い。
 *
 * 公開（6.）を始めた後に失敗したら、その index は二度と使わない（保存済みペルソナとは別に「使用済みの最大 index」を記録し、
 * 次の作成は次の番号・別の wallet 鍵へ進む）。**再作成の前に、復旧の import（同じ index の seed 鍵で `importPersonaFromDid`）を
 * 済ませる**こと。再作成しても失敗した DID は保存されず、wallet は公開済みの DID を見失う。公開の前の失敗（入力不正・承認拒否・
 * 署名失敗など）は index を消費せず、次の作成は同じ index を再利用する。
 *
 * セキュリティ上の注意: 公開した可能性がある失敗の `context` だけが DID を含む（公開済みの識別子）。鍵・署名・操作の内容は含めない。
 */

import { ErrorCodes, VericertsError } from '../../errors.js';
import type { PublicKeyJwk } from '../../identity/did.js';
import {
  createDidPlc,
  type PlcSigner,
  snapshotData,
  submitPlcOperation,
} from '../../identity/plc/lifecycle.js';
import { MethodPlc } from '../../identity/plc/method-plc.js';
import {
  assertRotationKeys,
  type PlcOperationData,
  type PlcSignedOperation,
} from '../../identity/plc/operation.js';
import { fetchVerifiedTip } from '../../identity/plc/tip.js';
import {
  assertWalletKeyNotRotationKey,
  assertWalletKeyPublished,
  DEFAULT_PLC_RELATIONSHIPS,
  type PlcWalletKey,
  WALLET_KEY_NAME,
  WALLET_KEY_RELATIONSHIPS,
  walletKeyFromJwk,
} from '../../identity/plc/wallet-key.js';
import { personaFields } from '../../persona/persona-fields.js';
import { personaKeyPath } from '../../persona/persona-key.js';
import type { PersonaMetadata } from '../../persona/types.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import type { ImportPersonaDeps } from './import-persona.js';
import { importPlcWalletPersona } from './plc-wallet-key.js';

/** 承認ダイアログに出す内容（署名の前に 1 回）。 */
export interface CreatePlcPersonaApprovalRequest {
  /** wallet 認証鍵の導出に使う index（失敗時の復旧に使う）。 */
  readonly index: number;
  /** wallet 認証鍵（`did:key` と指紋）。 */
  readonly walletKey: PlcWalletKey;
  /** wallet 認証鍵に付与する検証関係。 */
  readonly relationships: readonly ('authentication' | 'assertionMethod')[];
  /** 署名して公開する genesis の状態データ（`alsoKnownAs` / `services` は空）。 */
  readonly data: PlcOperationData;
  /** genesis を署名する鍵（`rotationKeys` の 1 つ）。 */
  readonly signerKey: string;
}

/** {@link createPlcPersona} の入力。`alsoKnownAs` / `services` / 追加の検証メソッドを受け取る入口は無い。 */
export interface CreatePlcPersonaInput {
  /** 利用者が用意した rotation 公開鍵（`did:key`。1〜5 件・重複なし・secp256k1 / P-256）。wallet は rotation key を持たない。 */
  readonly rotationKeys: readonly string[];
  /** genesis を署名する鍵（`rotationKeys` の 1 つ）。 */
  readonly signerKey: string;
  /** 署名器（sig を除く操作の DAG-CBOR → 署名）。 */
  readonly signer: PlcSigner;
  /** 表示用ラベル（ローカルのみ。PLC には載せない）。 */
  readonly label?: string;
  /** 明示承認。`true` を返したときだけ署名・公開へ進む。 */
  readonly approve: (request: CreatePlcPersonaApprovalRequest) => Promise<boolean> | boolean;
  /** ディレクトリ（既定 `https://plc.directory`。`https:` のみ）。 */
  readonly directoryUrl?: string;
  readonly fetchFn?: typeof fetch;
}

/** {@link createPlcPersona} の結果。 */
export interface CreatePlcPersonaResult {
  /** 保存したペルソナ（`method: 'plc'`、`kid` = `<did>#vericerts`、`relationships` は `authentication` / `assertionMethod`）。 */
  readonly persona: PersonaMetadata;
  readonly plc: {
    readonly did: string;
    /** 検証メソッドの DID URL（`<did>#vericerts`）。 */
    readonly kid: string;
    /** 公開した署名済み genesis。 */
    readonly operation: PlcSignedOperation;
  };
}

/** 再送・事後検証の待ち方。回数と総時間に上限がある。テストでは短い間隔・偽の時計を渡す。 */
export interface CreatePlcPersonaTiming {
  /** 公開（POST）の最大回数。 */
  readonly submitAttempts: number;
  /** 事後検証の最大回数。 */
  readonly verifyAttempts: number;
  /** 再送・再検証の間隔（ミリ秒）。 */
  readonly intervalMs: number;
  /** 事後検証を待つ総時間の上限（ミリ秒）。 */
  readonly verifyTotalMs: number;
  readonly sleep: (ms: number) => Promise<void>;
  readonly now: () => number;
}

const DEFAULT_TIMING: CreatePlcPersonaTiming = {
  submitAttempts: 3,
  verifyAttempts: 8,
  intervalMs: 1_000,
  verifyTotalMs: 15_000,
  sleep: (ms) => {
    const { promise, resolve } = Promise.withResolvers<void>();
    setTimeout(resolve, ms);
    return promise;
  },
  now: Date.now,
};

interface Directory {
  directoryUrl?: string;
  fetchFn?: typeof fetch;
}

interface ValidInput {
  readonly rotationKeys: readonly string[];
  readonly signerKey: string;
  readonly signer: PlcSigner;
  readonly label: string | undefined;
  readonly approve: CreatePlcPersonaInput['approve'];
  readonly directory: Directory;
}

function invalidInput(reason: string): VericertsError {
  return new VericertsError(ErrorCodes.INVALID_DID, { context: { reason } });
}

/** 入力を own 限定で 1 度だけ読んで検査し、写しを返す（検査した値と署名・公開する値を一致させる）。 */
function readInput(input: unknown): ValidInput {
  if (typeof input !== 'object' || input === null) {
    throw invalidInput('plc_operation_invalid');
  }
  const rotationKeys = ownProperty<unknown>(input, 'rotationKeys');
  assertRotationKeys(rotationKeys);
  const signerKey = ownProperty<unknown>(input, 'signerKey');
  const signer = ownProperty<unknown>(input, 'signer');
  if (
    typeof signerKey !== 'string' ||
    !rotationKeys.includes(signerKey) ||
    typeof signer !== 'function'
  ) {
    throw invalidInput('plc_operation_invalid');
  }
  const label = ownProperty<unknown>(input, 'label');
  if (label !== undefined && typeof label !== 'string') {
    throw invalidInput('invalid_label');
  }
  const approve = ownProperty<CreatePlcPersonaInput['approve']>(input, 'approve');
  if (typeof approve !== 'function') {
    throw new VericertsError(ErrorCodes.CONTROLLER_NOT_AUTHORIZED, {
      context: { reason: 'plc_approval_denied' },
    });
  }
  const directoryUrl = ownProperty<string>(input, 'directoryUrl');
  const fetchFn = ownProperty<typeof fetch>(input, 'fetchFn');
  return {
    rotationKeys: [...rotationKeys],
    signerKey,
    signer: signer as PlcSigner,
    label,
    approve,
    directory: {
      ...(directoryUrl !== undefined && { directoryUrl }),
      ...(fetchFn !== undefined && { fetchFn }),
    },
  };
}

/** index の wallet 認証鍵を導出する。同じ導出パスのペルソナがあれば公開前に `2008`。 */
async function deriveWalletKey(deps: ImportPersonaDeps, index: number): Promise<PlcWalletKey> {
  const keyPair = await deps.keymanager.deriveP256Key(personaKeyPath('P-256', index));
  const inUse = (await deps.personas.listPersonas()).some(
    (persona) => personaFields(persona).derivationPath === keyPair.derivationPath,
  );
  if (inUse) {
    throw new VericertsError(ErrorCodes.PERSONA_ALREADY_EXISTS, {
      context: { reason: 'plc_wallet_key_in_use' },
    });
  }
  return walletKeyFromJwk(
    deps.keymanager.getCredentialSigner(keyPair.id).publicKeyJwk as PublicKeyJwk,
  );
}

/** 公開した可能性がある失敗に DID と index を載せて返す（コードは元のエラーのまま。元のエラーは `cause`）。 */
function publishedError(
  error: unknown,
  reason: string,
  did: string,
  index: number,
): VericertsError {
  const original = error instanceof VericertsError ? error : undefined;
  return new VericertsError(original?.code ?? ErrorCodes.DID_DOC_INVALID, {
    cause: error,
    context: { ...original?.context, reason, did, index },
  });
}

/** 公開（POST）の失敗のうち、届いたかどうか分からないもの（ネットワーク失敗・タイムアウト・非 2xx）。 */
function isDeliveryUnknown(error: unknown): boolean {
  return (
    error instanceof VericertsError &&
    error.code === ErrorCodes.DID_NOT_FOUND &&
    error.context?.reason === 'plc_submit_failed'
  );
}

/** ディレクトリが DID を既に返すか（再送するかどうかの判断。取得できなければ載っていないものとして扱う）。 */
async function isOnDirectory(did: string, directory: Directory): Promise<boolean> {
  try {
    await fetchVerifiedTip(did, directory);
    return true;
  } catch {
    return false;
  }
}

/** 同じ署名済み operation を上限付きで公開する。 */
async function deliver(
  did: string,
  operation: PlcSignedOperation,
  directory: Directory,
  timing: CreatePlcPersonaTiming,
  index: number,
): Promise<void> {
  let sent = false;
  let lastError: unknown;
  for (let attempt = 0; attempt < timing.submitAttempts; attempt += 1) {
    if (attempt > 0) {
      await timing.sleep(timing.intervalMs);
      if (await isOnDirectory(did, directory)) {
        return;
      }
    }
    try {
      await submitPlcOperation(did, operation, directory);
      return;
    } catch (error) {
      // 先の送信が失われたように見えて実は届いていた場合、次の送信は「既に有る」として 4xx（2018）で拒否される。
      // その拒否は届かなかった証拠ではないので、投げずに最後の解決へ進む（載っていれば成功にする）。
      const rejectedAfterSend =
        sent && error instanceof VericertsError && error.code === ErrorCodes.PLC_OPERATION_REJECTED;
      if (rejectedAfterSend) {
        lastError = error;
        break;
      }
      if (!isDeliveryUnknown(error)) {
        throw sent ? publishedError(error, 'plc_submit_unconfirmed', did, index) : error;
      }
      sent = true;
      lastError = error;
    }
  }
  // 最後の送信が届いていた可能性があるので、諦める前にもう一度見る。
  await timing.sleep(timing.intervalMs);
  if (!(await isOnDirectory(did, directory))) {
    throw publishedError(lastError, 'plc_submit_unconfirmed', did, index);
  }
}

/** 監査ログの tip の状態が、入力どおり（`rotationKeys` と `{ vericerts }`、`alsoKnownAs` / `services` は空）か。 */
function matchesCreated(
  data: PlcOperationData,
  rotationKeys: readonly string[],
  walletKey: PlcWalletKey,
): boolean {
  const methods = Object.keys(data.verificationMethods);
  return (
    data.rotationKeys.length === rotationKeys.length &&
    data.rotationKeys.every((key, position) => key === rotationKeys[position]) &&
    methods.length === 1 &&
    data.verificationMethods[WALLET_KEY_NAME] === walletKey.didKey &&
    data.alsoKnownAs.length === 0 &&
    Object.keys(data.services).length === 0
  );
}

/** 再解決と監査ログの tip で、作成した DID が入力どおりに載っていることを 1 回確かめる。 */
async function verifyOnce(
  did: string,
  walletKey: PlcWalletKey,
  rotationKeys: readonly string[],
  directory: Directory,
): Promise<string> {
  const document = await new MethodPlc({
    ...directory,
    relationshipsForKeys: DEFAULT_PLC_RELATIONSHIPS,
  }).resolve(did);
  const kid = assertWalletKeyPublished(document, did, walletKey);
  const tip = await fetchVerifiedTip(did, directory);
  if (!matchesCreated(tip.data, rotationKeys, walletKey)) {
    throw new VericertsError(ErrorCodes.DID_DOC_INVALID, {
      context: { reason: 'plc_created_state_mismatch' },
    });
  }
  return kid;
}

/** 解決できない（取得失敗）・まだ載っていない（検証不一致）間は、回数と総時間の上限まで待って検証する。 */
async function verifyPublished(
  did: string,
  walletKey: PlcWalletKey,
  rotationKeys: readonly string[],
  directory: Directory,
  timing: CreatePlcPersonaTiming,
): Promise<string> {
  const deadline = timing.now() + timing.verifyTotalMs;
  for (let attempt = 1; ; attempt += 1) {
    try {
      return await verifyOnce(did, walletKey, rotationKeys, directory);
    } catch (error) {
      const retryable =
        error instanceof VericertsError &&
        (error.code === ErrorCodes.DID_NOT_FOUND || error.code === ErrorCodes.DID_DOC_INVALID);
      if (
        !retryable ||
        attempt >= timing.verifyAttempts ||
        timing.now() + timing.intervalMs > deadline
      ) {
        throw error;
      }
      await timing.sleep(timing.intervalMs);
    }
  }
}

/**
 * {@link createPlcPersona} の本体。待ち方（`timing`）だけテストから差し替えられる。
 *
 * @internal
 */
export async function createPlcPersonaWith(
  deps: ImportPersonaDeps,
  input: CreatePlcPersonaInput,
  timing: CreatePlcPersonaTiming,
): Promise<CreatePlcPersonaResult> {
  const { rotationKeys, signerKey, signer, label, approve, directory } = readInput(input);
  return deps.personas.withExclusiveCreation(async (index, markIndexUsed) => {
    const walletKey = await deriveWalletKey(deps, index);
    const genesis: PlcOperationData = {
      rotationKeys,
      verificationMethods: { [WALLET_KEY_NAME]: walletKey.didKey },
      alsoKnownAs: [],
      services: {},
    };
    assertWalletKeyNotRotationKey(genesis, walletKey);
    const data = snapshotData(genesis);
    const approved = await approve({
      index,
      walletKey,
      relationships: [...WALLET_KEY_RELATIONSHIPS],
      data: {
        rotationKeys: [...data.rotationKeys],
        verificationMethods: { ...data.verificationMethods },
        alsoKnownAs: [],
        services: {},
      },
      signerKey,
    });
    if (approved !== true) {
      throw new VericertsError(ErrorCodes.CONTROLLER_NOT_AUTHORIZED, {
        context: { reason: 'plc_approval_denied' },
      });
    }

    const { did, operation } = await createDidPlc({ data, signer, signerKey });
    // 公開を始める前に index を使用済みにする。以後の失敗（送達不明・事後検証・保存）では、この index を二度と使わない。
    await markIndexUsed();
    await deliver(did, operation, directory, timing, index);
    let kid: string;
    try {
      kid = await verifyPublished(did, walletKey, rotationKeys, directory, timing);
    } catch (error) {
      throw publishedError(error, 'plc_post_verification_failed', did, index);
    }
    try {
      const persona = await importPlcWalletPersona(deps, {
        did,
        kid,
        key: { seed: { keyType: 'P-256', index } },
        ...(label !== undefined && { label }),
      });
      return { persona, plc: { did, kid, operation } };
    } catch (error) {
      throw publishedError(error, 'plc_persona_not_saved', did, index);
    }
  });
}

/**
 * 利用者が用意した rotation 公開鍵で、wallet 認証鍵（`vericerts`、P-256）を含む did:plc を新規作成して公開し、
 * ペルソナとして保存する（上記の流れ）。
 *
 * @returns 保存したペルソナと、公開した DID・`kid`・署名済み genesis。
 * @throws 入力不正・署名鍵が `rotationKeys` にない・wallet 認証鍵が `rotationKeys` にある・サイズ超過（code `2001`）、
 *         seed 未設定（`1041`）、ディレクトリが操作を拒否した（`2018`、`context.status`。再送しない）、
 *         同じ導出パスのペルソナがある・同時に別の作成が進行中（`2008`、`context.reason`:
 *         `plc_wallet_key_in_use` / `plc_creation_in_progress`）、承認されなかった（`2006`、`plc_approval_denied`）、
 *         GDPR Art.9 属性を含む（`10601`）、署名が不正・事後検証の不一致（`2010`）、取得・公開の失敗（`2003`）、
 *         保存・照合の失敗（`2017` ほか）。公開した可能性がある失敗（`context.reason`: `plc_submit_unconfirmed` /
 *         `plc_post_verification_failed` / `plc_persona_not_saved`）は `context.did` と `context.index` を含み、
 *         復旧は同じ index の seed 鍵で `importPersonaFromDid`（冪等）。公開後に失敗したら、再作成の前に復旧の import を行う
 *         （その index は以後使われず、再作成は次の index になる）。
 */
export function createPlcPersona(
  deps: ImportPersonaDeps,
  input: CreatePlcPersonaInput,
): Promise<CreatePlcPersonaResult> {
  return createPlcPersonaWith(deps, input, DEFAULT_TIMING);
}
