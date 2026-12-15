/**
 * `processPresentationRequestV2`: 提示要求 URI を取得・検証し、`PresentationRequestV2` として返す。
 *
 * 取得・JAR の署名と Trust Anchor の検証・必須パラメータの検証は `parsePresentationRequest`
 * （`jar/presentation-request.ts`）の経路をそのまま使い、複製しない。本モジュールはその結果に対して
 *
 * 1. 失敗コードを V2 向けに割り当て直す（`error-mapping.ts`。`8030` → `4005` / `4006`）
 * 2. 要求が載せた `spec_version` を照合する（`4007`）
 * 3. `presentation_definition` の構造検証と `vp_formats` の受け入れ可否を判定する（`4005` / `8050`）
 * 4. `toPresentationRequestV2` で V2 へ写像する（`request_uri` / `request` / `extensions` を含む）
 *
 * を行う。`presentation_definition` / `dcql_query` の**評価**（保持 VC との照合）は行わない。
 * 保持 VC を要さない構文検証と、SDK が扱える VC フォーマットが 1 つも無い場合の拒否までが本関数の範囲で、
 * 戻り値の型は `toPresentationRequestV2` と同じである。
 *
 * セキュリティ上の注意:
 * - `spec_version` は署名検証を通った Request Object（JAR 形式）の値だけを読む。署名前のペイロードは読まない。
 * - 例外の `context` には固定の識別子（`reason`）だけを載せ、Request 本文・`request_uri`・`spec_version` の値は載せない。
 */

import { decodeCompactJws } from '../../credential/vc/jws.js';
import { ErrorCodes, VericertsError } from '../../errors.js';
import { parsePresentationDefinition } from '../../presentation-exchange/definition.js';
import { ownProperty } from '../../prototype-safety/own-property.js';
import { isSupportedDcqlFormat } from '../dcql/dcql.js';
import { type PresentationRequestOptions, parsePresentationRequest } from '../jar/index.js';
import { extractQuery, requestUriReferenceOf } from '../oid4vp/oid4vp-request-query.js';
import type { PresentationRequest } from '../request.js';
import {
  PRESENTATION_REQUEST_V2_SPEC_VERSION,
  type PresentationRequestV2,
  toPresentationRequestV2,
} from '../request-v2.js';
import { assignV2ErrorCode, rejectAsInvalidSchema } from './error-mapping.js';

/** 要求が載せた `spec_version`（直接形式はクエリ、JAR 形式は署名検証済みのクレーム）。未指定は `undefined`。 */
function declaredSpecVersion(requestURI: string, request: PresentationRequest): unknown {
  const requestObject = ownProperty<string>(request, 'requestObject');
  if (requestObject !== undefined) {
    // 署名検証を通った JAR 本体（`parseVerifiedJarRequest` だけが載せる）。形式は検証済みなので再デコードできる。
    return ownProperty<unknown>(decodeCompactJws(requestObject).payload, 'spec_version');
  }
  return extractQuery(requestURI).get('spec_version') ?? undefined;
}

/** 載せられた `spec_version` が既定値と一致することを確認する。 */
function assertSpecVersion(requestURI: string, request: PresentationRequest): void {
  const declared = declaredSpecVersion(requestURI, request);
  if (declared === undefined) {
    return;
  }
  if (typeof declared !== 'string') {
    throw new VericertsError(ErrorCodes.PRES_REQ_V2_SCHEMA_INVALID, {
      context: { reason: 'spec_version_not_string' },
    });
  }
  if (declared !== PRESENTATION_REQUEST_V2_SPEC_VERSION) {
    throw new VericertsError(ErrorCodes.PRES_REQ_SPEC_VERSION_UNSUPPORTED);
  }
}

/** `presentation_definition` の構造を検証する（評価はしない）。 */
function assertPresentationDefinitionShape(v2: PresentationRequestV2): void {
  const definition = ownProperty<PresentationRequestV2['presentation_definition']>(
    v2,
    'presentation_definition',
  );
  if (definition === undefined) {
    return;
  }
  try {
    parsePresentationDefinition(definition as Record<string, unknown>);
  } catch (error) {
    throw rejectAsInvalidSchema(error);
  }
}

/**
 * Verifier の `vp_formats` が、SDK の扱える VC フォーマットを 1 つも含まないとき拒否する。
 *
 * `vp_formats` が空（要求側が制約を置いていない）なら制約なしとして通す。
 *
 * @throws 受け入れ可能なフォーマットが無い場合（VericertsError、code `8050`）。
 */
function assertAcceptableFormat(v2: PresentationRequestV2): void {
  const offered = Object.keys(v2.vp_formats);
  if (offered.length > 0 && !offered.some(isSupportedDcqlFormat)) {
    throw new VericertsError(ErrorCodes.FORMAT_NEGOTIATION_FAILED, {
      context: { reason: 'no_acceptable_vp_format' },
    });
  }
}

/**
 * 提示要求 URI（直接形式 / `request_uri` 参照形式）を取得・検証し、`PresentationRequestV2` を返す。
 *
 * 参照形式の JAR は `options.trustAnchors` に対して必ず署名・信頼を検証する。Trust Anchor が無ければ検証を省略せず
 * `8030`（`reason: "jar_trust_anchors_unconfigured"`）で拒否する。直接形式には署名対象が無いので Trust Anchor を要さない。
 *
 * @param requestURI Wallet が受け取った提示要求 URI（`openid4vp://?…`）。
 * @param options Trust Anchor・突き合わせ材料・HTTP 差し替えシーム（`parsePresentationRequest` と同じ）。
 * @returns `PresentationRequestV2`。`request_uri` は参照形式のとき受け取った参照 URL、`request` は検証済みの JAR 本体。
 * @throws 取得失敗・Trust Anchor 未設定・空クエリ・非 HTTPS の `request_uri`（VericertsError、code `8030`）、
 *         JAR の署名・信頼検証の失敗（`4006`）、要求の構造不正（`4005`）、未対応の `spec_version`（`4007`）、
 *         受け入れ可能な VC フォーマットが無い場合（`8050`）。
 */
export async function processPresentationRequestV2(
  requestURI: string,
  options?: PresentationRequestOptions,
): Promise<PresentationRequestV2> {
  let request: PresentationRequest;
  try {
    request = await parsePresentationRequest(requestURI, options);
  } catch (error) {
    throw assignV2ErrorCode(error);
  }
  assertSpecVersion(requestURI, request);
  const reference = requestUriReferenceOf(extractQuery(requestURI));
  const v2 = toPresentationRequestV2(request, {
    ...(reference !== undefined ? { requestUri: reference } : {}),
  });
  assertPresentationDefinitionShape(v2);
  assertAcceptableFormat(v2);
  return v2;
}
