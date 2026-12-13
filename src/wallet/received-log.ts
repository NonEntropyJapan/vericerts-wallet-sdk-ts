/**
 * Wallet の受領経路から `credentialReceived` を Dashboard ログへ記録する（best-effort）。
 *
 * 受領（`receivePID` / `receiveEAA` / `receiveCredential`）は Issuer 署名の検証を通った時点で成立している。
 * その後のログ記録の失敗（アクティブペルソナ未設定・署名・storage）で、受領済みの VC を失敗として返さない
 * （`AaFacade.appendRevokeLog` と同じ規則）。失敗は PII マスキングを通す構造化ロガーへ出す。
 */

import type { ReceivedVerifiableCredential } from '../internal/auth/index.js';
import { parseSdJwt } from '../internal/credential/sdjwt/sdjwt.js';
import { decodeCompactJws } from '../internal/credential/vc/jws.js';
import type { DashboardLog } from '../internal/gdpr/index.js';
import { type CredentialReceivedInput, recordCredentialReceived } from '../internal/gdpr/index.js';
import type { KeyManager } from '../internal/keymanager/keymanager.js';
import { errorLogAttributes, type Logger } from '../internal/observability/logger.js';
import { safeEmit } from '../internal/observability/safe-emit.js';
import type { PersonaManager } from '../internal/persona/persona.js';
import { ownProperty } from '../internal/prototype-safety/own-property.js';
import { type ActiveSignerOptions, resolveActiveSigner } from './setup.js';

/**
 * 受領の記録関数。入力は関数で受け、組み立て（VC の解釈）の失敗も記録失敗として同じ経路で扱う。
 * 解決しない（reject しない）ことを契約とする。
 */
export type RecordCredentialReceived = (build: () => CredentialReceivedInput) => Promise<void>;

/**
 * 受領記録関数を作る。署名鍵はアクティブペルソナのもの（`resolveActiveSigner`）。
 *
 * @param log 記録先の Dashboard ログ。
 * @param logger 記録失敗の出力先。
 */
export function createCredentialReceivedRecorder(
  log: Pick<DashboardLog, 'append'>,
  personas: PersonaManager,
  keymanager: KeyManager,
  signing: ActiveSignerOptions | undefined,
  logger: Logger,
): RecordCredentialReceived {
  return async (build) => {
    try {
      const { signer } = await resolveActiveSigner(personas, keymanager, signing);
      await recordCredentialReceived(log, build(), signer);
    } catch (error) {
      // 受領は完了済み。ログ sink の失敗で受領結果を reject に変えない。
      safeEmit(() =>
        logger.error('failed to append credentialReceived dashboard log', {
          component: 'sdk.wallet',
          ...errorLogAttributes(error),
        }),
      );
    }
  };
}

/**
 * 受領した SD-JWT VC（PID / (Q)EAA）から記録の入力を組み立てる。VC の `iss` と `jti` だけを読む
 * （クレーム値・Disclosure は読まない）。
 *
 * @param raw 受領した SD-JWT VC コンパクト表現。
 * @param vct 受領した VC の `vct`。
 * @throws `raw` が解釈できない、または `iss` が無い場合。
 */
export function sdJwtReceivedInput(raw: string | undefined, vct: string): CredentialReceivedInput {
  if (raw === undefined) {
    throw new Error('received credential has no raw form');
  }
  const { payload } = decodeCompactJws(parseSdJwt(raw).issuerJwt);
  const issuer = ownProperty<unknown>(payload, 'iss');
  if (typeof issuer !== 'string') {
    throw new Error('received credential has no issuer');
  }
  const jti = ownProperty<unknown>(payload, 'jti');
  return { issuer, vct, ...(typeof jti === 'string' ? { credentialIds: [jti] } : {}) };
}

/** `receiveCredential` の受領結果から記録の入力を組み立てる（`vct` は SD-JWT VC の `type[0]` のみ）。 */
export function receivedCredentialInput(
  received: ReceivedVerifiableCredential,
): CredentialReceivedInput {
  const vct = received.format === 'sd-jwt' ? received.type[0] : undefined;
  return {
    issuer: received.issuer,
    ...(received.id !== undefined ? { credentialIds: [received.id] } : {}),
    ...(vct !== undefined ? { vct } : {}),
  };
}
