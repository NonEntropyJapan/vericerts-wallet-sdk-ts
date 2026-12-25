/**
 * DC API 提示要求の解析（OpenID4VP 1.0 Appendix A.2 / A.3）。
 *
 * 認識しないパラメータは無視する（A.2）。unsigned 要求の `client_id` / `expected_origins` も無視するが、
 * `origin:` prefix の `client_id` は §5.9.3 により拒否する。署名付き要求は署名済み payload の値だけを使い、
 * `data` に併記されたパラメータは読まない（RFC 9101）。
 */

import { ownProperty } from '../../prototype-safety/own-property.js';
import { parseJsonWithoutPrototype } from '../../prototype-safety/parse-json.js';
import { parseDcqlQuery } from '../dcql/dcql.js';
import { assertRequestNonceLength, parsePurpose, parseRequiredLoA } from '../request-common.js';
import { parseTransactionDataClaim } from '../request-v2.js';
import {
  rejectOriginClientId,
  type VerifiedDcApiRequestObject,
  verifyMultiSignedDcApiRequest,
  verifySignedDcApiRequest,
} from './signed.js';
import {
  type DcApiPresentationRequest,
  type DcApiProtocol,
  type DcApiRequestInput,
  type DcApiRequestOptions,
  dcApiFailure,
} from './types.js';

/** 値が配列でない JSON object か。 */
function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * 呼び出し元 Origin を検査する。`null`（opaque origin）は audience が呼び出し元を特定しないので拒否し、
 * `http(s)` は origin の直列化そのものに限る（URL 全体を渡す誤りを通すと audience が Verifier と食い違う）。
 */
function requireOrigin(origin: unknown): string {
  if (typeof origin !== 'string' || origin === '' || origin === 'null' || /\s/.test(origin)) {
    throw dcApiFailure('invalid_origin');
  }
  if (/^https?:/i.test(origin)) {
    let serialized: string | undefined;
    try {
      serialized = new URL(origin).origin;
    } catch {
      serialized = undefined;
    }
    if (serialized !== origin) {
      throw dcApiFailure('invalid_origin');
    }
  }
  return origin;
}

/**
 * `data` を null プロトタイプの JSON へ写す。プラットフォームから来る任意の object を 1 度だけ読み、
 * 以降の検査と利用が同じ値を見るようにする（継承値・getter を持ち込まない）。
 */
function copyRequestData(data: unknown): Record<string, unknown> {
  let copy: unknown;
  try {
    copy = parseJsonWithoutPrototype(JSON.stringify(data));
  } catch {
    throw dcApiFailure('invalid_request_data');
  }
  if (!isJsonObject(copy)) {
    throw dcApiFailure('invalid_request_data');
  }
  return copy;
}

/** 認可パラメータ（unsigned の `data` / 署名済み payload）を検証して要求を組み立てる。 */
function buildDcApiRequest(
  protocol: DcApiProtocol,
  origin: string,
  claims: Record<string, unknown>,
  signer?: VerifiedDcApiRequestObject,
): DcApiPresentationRequest {
  const claim = (name: string): unknown => ownProperty<unknown>(claims, name);
  if (claim('response_type') !== 'vp_token') {
    throw dcApiFailure('unsupported_response_type');
  }
  const responseMode = claim('response_mode');
  if (responseMode !== 'dc_api' && responseMode !== 'dc_api.jwt') {
    throw dcApiFailure('unsupported_response_mode');
  }
  const nonce = claim('nonce');
  if (typeof nonce !== 'string') {
    throw dcApiFailure('missing_nonce');
  }
  assertRequestNonceLength(nonce);
  const dcql = claim('dcql_query');
  if (!isJsonObject(dcql)) {
    throw dcApiFailure('missing_dcql_query');
  }
  const clientMetadata = claim('client_metadata');
  if (clientMetadata !== undefined && !isJsonObject(clientMetadata)) {
    throw dcApiFailure('invalid_client_metadata');
  }
  const transactionData = parseTransactionDataClaim(claim('transaction_data'));
  const requiredLoA = parseRequiredLoA(claim('required_loa'));
  const purpose = parsePurpose(claim('purpose'));
  return {
    protocol,
    origin,
    responseType: 'vp_token',
    responseMode,
    nonce,
    dcqlQuery: parseDcqlQuery(dcql),
    ...(clientMetadata !== undefined ? { clientMetadata } : {}),
    ...(transactionData !== undefined ? { transactionData } : {}),
    ...(requiredLoA !== undefined ? { requiredLoA } : {}),
    ...(purpose !== undefined ? { purpose } : {}),
    ...(signer !== undefined
      ? {
          clientId: signer.clientId,
          verifier: signer.verifier,
          ...(signer.rpAuthorizedScope !== undefined
            ? { rpAuthorizedScope: signer.rpAuthorizedScope }
            : {}),
        }
      : {}),
  };
}

/**
 * DC API の提示要求を解析・検証する。
 *
 * 署名付き要求は `x509_hash` の Verifier に限り、`options` の Trust Anchor で署名を検証したうえで、
 * `expected_origins` が `input.origin` を含むことを要求する。unsigned 要求は Origin だけが Verifier を示す。
 *
 * @param input プラットフォームが渡した `protocol` / `data` / Origin。
 * @param options 署名付き要求の信頼の起点。
 * @returns 検証済みの要求。応答は `buildDcApiVPToken` → `createDcApiResponse` で作る。
 * @throws 未対応プロトコル・不正な要求・署名や信頼の不備・Origin 不一致（VericertsError、code `8030`。
 *         `context.reason` は固定識別子）。Verifier へ返す場合は `createDcApiErrorResponse` を使う。
 *
 * @experimental 挙動・シグネチャが変わり得る（v1.0 で `@stable` 昇格予定）。
 */
export async function parseDcApiRequest(
  input: DcApiRequestInput,
  options: DcApiRequestOptions = {},
): Promise<DcApiPresentationRequest> {
  const protocol = ownProperty<unknown>(input, 'protocol');
  const origin = requireOrigin(ownProperty<unknown>(input, 'origin'));
  const data = copyRequestData(ownProperty<unknown>(input, 'data'));
  switch (protocol) {
    case 'openid4vp-v1-unsigned': {
      if (ownProperty<unknown>(data, 'request') !== undefined) {
        throw dcApiFailure('unexpected_request_object');
      }
      rejectOriginClientId(ownProperty<unknown>(data, 'client_id'));
      return buildDcApiRequest(protocol, origin, data);
    }
    case 'openid4vp-v1-signed': {
      const signed = await verifySignedDcApiRequest(data, origin, options);
      return buildDcApiRequest(protocol, origin, signed.claims, signed);
    }
    case 'openid4vp-v1-multisigned': {
      const signed = await verifyMultiSignedDcApiRequest(data, origin, options);
      return buildDcApiRequest(protocol, origin, signed.claims, signed);
    }
    default:
      throw dcApiFailure('unsupported_protocol');
  }
}
