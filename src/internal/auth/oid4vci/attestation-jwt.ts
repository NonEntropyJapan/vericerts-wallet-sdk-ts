/**
 * Key Attestation（`key-attestation.ts`）と Client Attestation（`client-attestation.ts`）が共有する、
 * 注入された attestation JWT の**構造検査の部品**（署名は検証しない。署名の検証は Issuer / AS の責務）。
 *
 * 不合格のときに投げる例外（コードと `reason`）は用途ごとに違うので、呼び出し側が `invalid` で渡す。
 * 例外の `context` は固定識別子のみで、JWT・証明書・鍵素材は載せない。
 */

import { base64urlnopad } from '@scure/base';
import type { VericertsError } from '../../errors.js';
import { isNonBlankString } from '../../prototype-safety/non-empty-string.js';
import { parseJsonWithoutPrototype } from '../../prototype-safety/parse-json.js';
import { parseCertificate } from '../../trust/etsi-tsl/x509.js';
import { isSelfSignedCertificateSync } from '../../trust/x509/self-signed-sync.js';
import { extractX5cChain } from '../../trust/x509/x5c-chain.js';

/** attestation JWT 1 本の長さの上限（`x5c` を含めても十分な範囲。巨大値を署名入力・送信へ回さない）。 */
const MAX_ATTESTATION_JWT_LENGTH = 64 * 1024;

/** コンパクト JWT のセグメントを JSON オブジェクトへ読む（配列・非オブジェクトは不正）。 */
function readSegment(segment: string, invalid: () => VericertsError): object {
  let parsed: unknown;
  try {
    parsed = parseJsonWithoutPrototype(new TextDecoder().decode(base64urlnopad.decode(segment)));
  } catch {
    throw invalid();
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw invalid();
  }
  return parsed;
}

/**
 * コンパクト JWT（3 セグメント）のヘッダと payload を読む。
 *
 * @throws 非空文字列でない・長すぎる・3 セグメントでない・JSON オブジェクトとして読めない場合（`invalid()` の例外）。
 */
export function decodeAttestationJwt(
  jwt: unknown,
  invalid: () => VericertsError,
): { readonly header: object; readonly payload: object } {
  if (!isNonBlankString(jwt) || jwt.length > MAX_ATTESTATION_JWT_LENGTH) {
    throw invalid();
  }
  const segments = jwt.split('.');
  if (segments.length !== 3 || segments.some((segment) => segment.length === 0)) {
    throw invalid();
  }
  return {
    header: readSegment(segments[0] as string, invalid),
    payload: readSegment(segments[1] as string, invalid),
  };
}

/**
 * ヘッダ `x5c` があり、その末尾（Trust Anchor 側）の証明書が自己署名でないこと
 * （HAIP: Trust Anchor を含めない。判定は `trust/x509/self-signed-sync.ts` の共通関数）。
 *
 * @throws `x5c` が無い・読めない・DER として解釈できない・末尾が自己署名の場合（`invalid()` の例外）。
 */
export function assertLastCertificateNotSelfSigned(
  header: object,
  invalid: () => VericertsError,
): void {
  const chain = extractX5cChain(header);
  if (chain === undefined) {
    throw invalid();
  }
  const last = chain.intermediatesDer.at(-1) ?? chain.leafDer;
  let selfSigned: boolean;
  try {
    parseCertificate(last);
    selfSigned = isSelfSignedCertificateSync(last);
  } catch {
    throw invalid();
  }
  if (selfSigned) {
    throw invalid();
  }
}
